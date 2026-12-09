//! One enclave and the policy that its attestation is verified against.
//!
//! An [`Enclave`] keeps no state between verifications. The
//! [`Transport`](super::transport::Transport) caches what it verifies and
//! binds traffic to the keys that the verification endorses.

use std::error::Error as StdError;
use std::fmt;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use crate::error::{Error, ErrorKind};
use crate::internal::transport::base_url::authority_url;
use crate::internal::{BoxFuture, Clock, fetch};
use crate::options::{Check, Notify, OnVerificationAttempt, VerificationCheck};
use crate::verifier::{
    BoxError, CRYPTO_MATERIAL_ID_HPKE, CRYPTO_MATERIAL_ID_HPKE_PQ, CRYPTO_MATERIAL_ID_TLS,
    CryptoMaterialItem, HPKE_KEY_FORMATS, KEY_MLKEM768_X25519_HPKE_V1_FORMAT,
    KEY_SPKI_FP_SHA256_V1_FORMAT, NONCE_SIZE, Pin, VerificationReport, VerifiedFacts, Verifier,
    random_nonce,
};

/// The pause before the one retry of a failed verification.
pub(crate) const RETRY_DELAY: Duration = Duration::from_secs(1);

/// What the transports read from a verification: the keys to bind traffic
/// to and the time until which it authorizes requests, and the facts that
/// the caller's veto judges.
///
/// The clients use a [`VerificationReport`], whose verified facts hold
/// those keys. The trait exists so that the tests of this crate's state
/// handling can run on a record of their own, since only the verifier can
/// build a report.
pub(crate) trait Evidence: Clone + Send + Sync + 'static {
    /// What the caller's veto is given.
    type Facts: 'static;
    /// The facts of evidence that passed the verifier. `None` for evidence
    /// that holds none, which is not a verification.
    fn facts(&self) -> Option<&Self::Facts>;
    /// The endorsed TLS key fingerprint.
    fn tls_public_key_fp(&self) -> Option<&str>;
    /// The endorsed HPKE public key, with its format.
    fn hpke_public_key(&self) -> Option<HpkeKey<'_>>;
    /// The endorsed post-quantum HPKE public key, in the MLKEM768-X25519
    /// format.
    fn hpke_pq_public_key(&self) -> Option<&str>;
    /// When the evidence stops authorizing requests. `None` is evidence
    /// without a deadline, which a client does not accept: it is treated as
    /// expired.
    fn freshness_expires_at(&self) -> Option<SystemTime>;
}

/// An endorsed HPKE public key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct HpkeKey<'a> {
    /// The key format, which names the KEM that requests are sealed with.
    pub(crate) format: &'a str,
    /// The raw key, in hex.
    pub(crate) key: &'a str,
}

/// The keys and the deadline come from the verified facts alone; a report
/// without them has no keys and no deadline, so that it never authorizes a
/// request.
impl Evidence for VerificationReport {
    type Facts = VerifiedFacts;

    fn facts(&self) -> Option<&VerifiedFacts> {
        self.verified_facts()
    }

    fn tls_public_key_fp(&self) -> Option<&str> {
        self.verified_facts()?.tls_public_key_fp()
    }

    fn hpke_public_key(&self) -> Option<HpkeKey<'_>> {
        let facts = self.verified_facts()?;
        Some(HpkeKey {
            format: facts.hpke_public_key_format()?,
            key: facts.hpke_public_key()?,
        })
    }

    fn hpke_pq_public_key(&self) -> Option<&str> {
        self.verified_facts()?.hpke_pq_public_key()
    }

    fn freshness_expires_at(&self) -> Option<SystemTime> {
        self.verified_facts()?.freshness_expires_at()
    }
}

/// Whether `evidence` authorizes a request at `now`: it has a deadline, and
/// `now` is before it.
pub(crate) fn fresh_at(evidence: &impl Evidence, now: SystemTime) -> bool {
    evidence
        .freshness_expires_at()
        .is_some_and(|deadline| now < deadline)
}

/// One attempt to obtain evidence: fetch a document and verify it.
pub(crate) type Source<V> = Arc<dyn Fn() -> BoxFuture<Result<V, Error>> + Send + Sync + 'static>;

/// Verifies a document that someone else obtained, as the enclave's
/// document for a nonce: one attempt of [`Source`] without the fetch.
pub(crate) type VerifyDocument<V> =
    Arc<dyn Fn(&[u8], &[u8; NONCE_SIZE]) -> Result<V, Error> + Send + Sync + 'static>;

/// Fetches the attestation document of a host for a nonce. The clients
/// use [`fetch::document`].
pub(crate) type Fetch = Arc<
    dyn Fn(String, [u8; NONCE_SIZE]) -> BoxFuture<Result<Vec<u8>, Error>> + Send + Sync + 'static,
>;

/// What describes an [`Enclave`].
pub(crate) struct Config {
    /// The enclave: a host with an optional port.
    pub(crate) host: String,
    /// What the enclave is verified against.
    pub(crate) pin: Pin,
    /// The policy; `None` selects the default verifier.
    pub(crate) verifier: Option<Arc<Verifier>>,
    /// The caller's veto.
    pub(crate) verification_check: Option<VerificationCheck>,
    /// The caller's observer of each attempt.
    pub(crate) on_verification_attempt: Option<OnVerificationAttempt>,
}

/// One enclave and the policy that its attestation is verified against.
pub(crate) struct Enclave<V: Evidence = VerificationReport> {
    host: String,
    #[cfg(test)]
    verifier: Option<Arc<Verifier>>,
    source: Source<V>,
    verify_document: VerifyDocument<V>,
    check: Option<Check<V::Facts>>,
    on_verification_attempt: Option<Notify<V>>,
    clock: Clock,
}

/// A [`Config`] that passed its checks, with the verifier that it selects.
pub(crate) struct Checked {
    host: String,
    pin: Pin,
    verifier: Arc<Verifier>,
    verification_check: Option<VerificationCheck>,
    on_verification_attempt: Option<OnVerificationAttempt>,
}

impl Checked {
    /// The enclave's host.
    pub(crate) fn host(&self) -> &str {
        &self.host
    }

    /// The caller's veto, if there is one.
    pub(crate) fn verification_check(&self) -> Option<&VerificationCheck> {
        self.verification_check.as_ref()
    }

    /// The caller's observer of each attempt, if there is one.
    pub(crate) fn on_verification_attempt(&self) -> Option<&OnVerificationAttempt> {
        self.on_verification_attempt.as_ref()
    }

    /// The verification policy: the configured one, or the default
    /// verifier, which was built for the checks and is the one that the
    /// enclave then verifies with.
    pub(crate) fn verifier(&self) -> &Arc<Verifier> {
        &self.verifier
    }
}

impl Config {
    /// The checks of an enclave's description. They do no I/O, and they are
    /// the only such checks: a client builder and [`Enclave::with_fetch`]
    /// both go through here. Each failure is a configuration error, in this
    /// order:
    ///
    /// 1. the host is not a host with an optional port;
    /// 2. a part of the pin is `Some("")` ([`check_pin`]);
    /// 3. the verifier cannot verify against the pin
    ///    (`Verifier::check_pin_verifiability`): a part of the pin is not
    ///    a reference, or the verifier's own configuration rules it out.
    ///    The verifier's usage error is the source.
    pub(crate) fn check(self) -> Result<Checked, Error> {
        authority_url(&self.host)?;
        check_pin(&self.pin)?;
        let verifier = self
            .verifier
            .unwrap_or_else(|| Arc::new(Verifier::default()));
        verifier
            .check_pin_verifiability(&self.pin)
            .map_err(from_verifier)?;
        Ok(Checked {
            host: self.host,
            pin: self.pin,
            verifier,
            verification_check: self.verification_check,
            on_verification_attempt: self.on_verification_attempt,
        })
    }
}

/// Fetches attestation documents over the network ([`fetch::document`]).
pub(crate) fn network_fetch() -> Fetch {
    Arc::new(|host, nonce| Box::pin(async move { fetch::document(&host, &nonce).await }))
}

impl Enclave<VerificationReport> {
    /// An enclave whose documents come from `fetch`. It does no I/O; the
    /// failures are those of [`Config::check`].
    #[cfg(test)]
    pub(crate) fn with_fetch(config: Config, clock: Clock, fetch: Fetch) -> Result<Self, Error> {
        Ok(Self::from_checked(config.check()?, clock, fetch))
    }

    /// The enclave of a description that was checked already.
    ///
    /// One attempt to obtain a verification is, in order: a fresh random
    /// nonce; `fetch` for the host and the nonce;
    /// `Verifier::verify_v3` on the document with the nonce and the pin
    /// (a usage error is a configuration error, any other rejection is an
    /// attestation error, and the verifier's error is the source either
    /// way, with the report of a rejection); and
    /// [`validate_transport_keys`] on the report's verified facts. The
    /// report, of a success or of a rejection, names the host
    /// ([`with_host`]), so that every report that a client hands out does.
    ///
    /// A document that someone else obtained
    /// ([`verify_document`](Enclave::verify_document)) goes through the
    /// same steps after the fetch, with the nonce that it answers.
    pub(crate) fn from_checked(checked: Checked, clock: Clock, fetch: Fetch) -> Self {
        let verifier = checked.verifier;
        let verify_document: VerifyDocument<VerificationReport> = {
            let (host, pin) = (checked.host.clone(), checked.pin.clone());
            let verifier = Arc::clone(&verifier);
            Arc::new(move |document, nonce| {
                let report = with_host(verifier.verify_v3(document, nonce, &pin), &host)
                    .map_err(from_verifier)?;
                if let Some(facts) = report.verified_facts() {
                    validate_transport_keys(facts)?;
                }
                Ok(report)
            })
        };
        let source: Source<VerificationReport> = {
            let host = checked.host.clone();
            let verify = Arc::clone(&verify_document);
            Arc::new(move || {
                let host = host.clone();
                let (verify, fetch) = (Arc::clone(&verify), Arc::clone(&fetch));
                Box::pin(async move {
                    let nonce =
                        random_nonce().map_err(|error| Error::wrap(ErrorKind::Network, error))?;
                    let document = fetch(host, nonce).await?;
                    verify(&document, &nonce)
                })
            })
        };
        Self {
            host: checked.host,
            #[cfg(test)]
            verifier: Some(verifier),
            source,
            verify_document,
            check: checked.verification_check,
            on_verification_attempt: checked.on_verification_attempt,
            clock,
        }
    }

    /// The verification policy, which several enclaves can share.
    #[cfg(test)]
    pub(crate) fn verifier(&self) -> Option<&Arc<Verifier>> {
        self.verifier.as_ref()
    }
}

impl<V: Evidence> Enclave<V> {
    /// An enclave whose evidence comes from `source`, for the tests of the
    /// code that is built on an enclave. Nothing is checked.
    #[cfg(test)]
    pub(crate) fn from_source(
        host: &str,
        source: Source<V>,
        check: Option<Check<V::Facts>>,
        clock: Clock,
    ) -> Self {
        Self {
            host: host.to_owned(),
            #[cfg(test)]
            verifier: None,
            source,
            verify_document: Arc::new(|_, _| {
                Err(Error::configuration(
                    "this test's enclave verifies no document that it is given",
                ))
            }),
            check,
            on_verification_attempt: None,
            clock,
        }
    }

    /// This enclave, with `verify` in place of the verification of a
    /// document that it is given.
    #[cfg(test)]
    pub(crate) fn verifying_documents(mut self, verify: VerifyDocument<V>) -> Self {
        self.verify_document = verify;
        self
    }

    /// This enclave, with `notify` as the observer of each attempt.
    #[cfg(test)]
    pub(crate) fn notifying(mut self, notify: Notify<V>) -> Self {
        self.on_verification_attempt = Some(notify);
        self
    }

    /// The enclave's host.
    pub(crate) fn host(&self) -> &str {
        &self.host
    }

    /// The clock that the enclave judges freshness by.
    pub(crate) fn clock(&self) -> &Clock {
        &self.clock
    }

    /// Obtains evidence and checks it, and tries once more after
    /// [`RETRY_DELAY`] when the first attempt fails with a network or
    /// attestation error.
    ///
    /// One attempt, in order:
    ///
    /// 1. the source: for a client, a fresh nonce, the document fetch and
    ///    the verifier, under no caller's deadline, since one verification
    ///    serves every request that waits for it;
    /// 2. the freshness deadline against the clock. Evidence with no
    ///    deadline counts as expired: a client accepts no verification
    ///    that nothing limits in time;
    /// 3. the caller's veto, given the evidence; a rejection is an
    ///    attestation error that names the host and has the caller's error
    ///    in its source chain, and a veto that panics is a rejection;
    /// 4. the freshness deadline again, since the veto may have run past
    ///    it.
    ///
    /// A configuration error and a veto are never retried. When the retry
    /// fails too, its error is returned with the first attempt's error
    /// attached ([`Error::earlier_attempt`]).
    ///
    /// The first attempt is an attempt of its own: when it fails and is
    /// retried, its error is passed to `retried` before the pause. The
    /// outcome of the last attempt is the result, which the caller reports.
    ///
    /// Dropping the future abandons the attempt; nothing is kept.
    pub(crate) async fn verify(&self, retried: impl FnOnce(&Error)) -> Result<V, Error> {
        let first = match self.attempt().await {
            Ok(evidence) => return Ok(evidence),
            Err(error) => error,
        };
        if !retryable(&first) {
            return Err(first);
        }
        retried(&first);
        tokio::time::sleep(RETRY_DELAY).await;
        self.attempt().await.map_err(|error| error.after(first))
    }

    /// As [`verify`](Self::verify) without the retry, so that a caller that
    /// tries several enclaves moves on quickly.
    pub(crate) async fn verify_once(&self) -> Result<V, Error> {
        self.attempt().await
    }

    /// Verifies `document`, the enclave's attestation document for `nonce`,
    /// which the caller obtained, such as a router that discovery fetched
    /// together with its document. It runs the steps of one attempt of
    /// [`verify`](Self::verify) on it in place of a fetched document, and
    /// makes that one attempt only, since a retry would need a new document
    /// that answers a new nonce. The caller reports the outcome.
    pub(crate) fn verify_document(
        &self,
        document: &[u8],
        nonce: &[u8; NONCE_SIZE],
    ) -> Result<V, Error> {
        self.checked((self.verify_document)(document, nonce)?)
    }

    async fn attempt(&self) -> Result<V, Error> {
        self.checked((self.source)().await?)
    }

    /// Steps 2 to 4 of an attempt, on the evidence that step 1 obtained.
    fn checked(&self, evidence: V) -> Result<V, Error> {
        let Some(facts) = evidence.facts() else {
            return Err(Error::attestation(
                "verification passed without verified facts",
            ));
        };
        self.check_freshness(&evidence)?;
        if let Some(check) = &self.check {
            // The check is the caller's code. If it panics, the panic ends
            // here as a rejection: it must not unwind through a
            // verification that other callers share, each of whom would
            // otherwise panic too.
            let verdict = catch_unwind(AssertUnwindSafe(|| check(facts)))
                .unwrap_or_else(|_| Err(Box::new(Panicked)));
            verdict.map_err(|source| {
                Error::wrap(
                    ErrorKind::Attestation,
                    Rejected {
                        host: self.host.clone(),
                        source,
                    },
                )
            })?;
        }
        self.check_freshness(&evidence)?;
        Ok(evidence)
    }

    /// Tells the caller's observer, if there is one, the outcome of an
    /// attempt. The caller holds no lock. The observer is the caller's
    /// code: a panic ends here, so that it never unwinds through a
    /// verification that other callers share, and it changes nothing.
    pub(crate) fn notify(&self, outcome: Result<&V, &Error>) {
        if let Some(notify) = &self.on_verification_attempt {
            let _ = catch_unwind(AssertUnwindSafe(|| notify(&self.host, outcome)));
        }
    }

    fn check_freshness(&self, evidence: &V) -> Result<(), Error> {
        if fresh_at(evidence, (self.clock)()) {
            Ok(())
        } else {
            Err(freshness_expired())
        }
    }
}

/// The error for evidence whose freshness deadline has passed, or that has
/// none.
pub(crate) fn freshness_expired() -> Error {
    Error::attestation(
        "attestation freshness witnesses have expired; retry verification with fresh evidence",
    )
}

/// A rejection by the caller's veto. It is a decision about the evidence,
/// so it is not retried.
#[derive(Debug)]
struct Rejected {
    host: String,
    source: BoxError,
}

impl fmt::Display for Rejected {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "verification check rejected {}: {}",
            self.host, self.source
        )
    }
}

impl StdError for Rejected {
    fn source(&self) -> Option<&(dyn StdError + 'static)> {
        Some(self.source.as_ref())
    }
}

/// What stands in for the caller's error when the caller's veto panicked
/// instead of answering. Evidence that the check did not accept is
/// rejected.
#[derive(Debug)]
struct Panicked;

impl fmt::Display for Panicked {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("the check panicked")
    }
}

impl StdError for Panicked {}

/// Whether a failed attempt is worth one more: a network or attestation
/// error that is not the caller's veto.
fn retryable(error: &Error) -> bool {
    let vetoed = error.source().is_some_and(|source| source.is::<Rejected>());
    !vetoed && matches!(error.kind(), ErrorKind::Network | ErrorKind::Attestation)
}

/// Refuses an empty part of a pin. An unset part is `None`; `Some("")` is
/// a configuration error, so that an empty string from a caller's own
/// configuration never silently removes the pin.
pub(crate) fn check_pin(pin: &Pin) -> Result<(), Error> {
    if pin.repo.as_deref() == Some("") {
        return Err(Error::configuration(
            "the repository pin is empty; leave it unset to verify without a repository pin",
        ));
    }
    if pin.project.as_deref() == Some("") {
        return Err(Error::configuration(
            "the project pin is empty; leave it unset to verify without a project pin",
        ));
    }
    Ok(())
}

/// Requires the keys that a transport binds traffic to. An attestation
/// error when:
///
/// - the document endorses a `tls` item in a format other than the SPKI
///   SHA-256 fingerprint;
/// - it endorses no TLS key at all, which is required in every transport
///   mode;
/// - it endorses an `hpke` item in a format other than the
///   [`HPKE_KEY_FORMATS`]: X25519 or MLKEM768-X25519 HPKE;
/// - it endorses no `hpke` item at all, which is required in every
///   transport mode;
/// - it endorses an `hpke-pq` item in a format other than MLKEM768-X25519
///   HPKE.
///
/// Whether a hybrid key passes the ML-KEM key check is left to the
/// sealed-body transport, which checks each key that it would seal to.
pub(crate) fn validate_transport_keys(facts: &VerifiedFacts) -> Result<(), Error> {
    check_transport_keys(facts.crypto_material(), facts.tls_public_key_fp().is_some())
}

/// The checks of [`validate_transport_keys`], on the endorsed items and on
/// whether the verification reports a TLS key.
fn check_transport_keys(items: &[CryptoMaterialItem], has_tls_key: bool) -> Result<(), Error> {
    check_key_format(
        items,
        CRYPTO_MATERIAL_ID_TLS,
        &[KEY_SPKI_FP_SHA256_V1_FORMAT],
    )?;
    if !has_tls_key {
        return Err(Error::attestation(format!(
            "document endorses no {CRYPTO_MATERIAL_ID_TLS:?} key"
        )));
    }
    check_key_format(items, CRYPTO_MATERIAL_ID_HPKE, &HPKE_KEY_FORMATS)?;
    if !items.iter().any(|item| item.id == CRYPTO_MATERIAL_ID_HPKE) {
        return Err(Error::attestation(format!(
            "document endorses no {CRYPTO_MATERIAL_ID_HPKE:?} key"
        )));
    }
    check_key_format(
        items,
        CRYPTO_MATERIAL_ID_HPKE_PQ,
        &[KEY_MLKEM768_X25519_HPKE_V1_FORMAT],
    )
}

/// An attestation error for an endorsed `id` item whose format is not one
/// of `formats`.
fn check_key_format(items: &[CryptoMaterialItem], id: &str, formats: &[&str]) -> Result<(), Error> {
    match items
        .iter()
        .find(|item| item.id == id && !formats.contains(&item.format.as_str()))
    {
        Some(item) => Err(Error::attestation(format!(
            "crypto_material item {id:?} has format {:?}, want one of {formats:?}",
            item.format
        ))),
        None => Ok(()),
    }
}

/// The outcome of the verifier on a document of `host`, with the host named
/// in its report: the report of a success, or the report that a rejection
/// carries. The verifier does not know where the document came from. A
/// usage error has no report.
fn with_host(
    outcome: Result<VerificationReport, crate::verifier::Error>,
    host: &str,
) -> Result<VerificationReport, crate::verifier::Error> {
    match outcome {
        Ok(report) => Ok(report.with_host(host)),
        Err(crate::verifier::Error::Verification(rejected)) => Err(rejected.with_host(host).into()),
        Err(error) => Err(error),
    }
}

/// A verifier error in the client's categories, by its outermost type: a
/// usage error is the caller's configuration error, and any rejection is an
/// attestation error. The verifier's error stays the source.
pub(crate) fn from_verifier(error: crate::verifier::Error) -> Error {
    match error {
        crate::verifier::Error::Usage(_) => Error::wrap(ErrorKind::Configuration, error),
        _ => Error::wrap(ErrorKind::Attestation, error),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::error::ErrorKind;

    #[test]
    fn a_usage_error_is_a_configuration_error_and_keeps_its_source() {
        let usage = Verifier::default()
            .check_pin_verifiability(&Pin::repo("not a reference"))
            .expect_err("an invalid reference is refused");
        let error = from_verifier(usage);
        assert_eq!(error.kind(), ErrorKind::Configuration);
        let source = std::error::Error::source(&error).expect("the verifier's error");
        assert!(source.is::<crate::verifier::Error>());
    }

    #[test]
    fn the_verifiers_report_names_the_host_on_success_and_on_rejection() {
        use crate::internal::testing::json_host;

        let nonce = crate::verifier::random_nonce().unwrap();
        let outcome = Verifier::default().verify_v3(b"{}", &nonce, &Pin::repo("owner/name"));
        let crate::verifier::Error::Verification(rejected) = outcome.expect_err("rejected") else {
            panic!("a rejection");
        };
        let report = rejected.report().clone();
        assert_eq!(json_host(&report), None, "the verifier names no host");

        // A report that passed: any report stands for one here, since only
        // the verifier builds a report.
        let passed = with_host(Ok(report), "enclave.example.com:8443").unwrap();
        assert_eq!(
            json_host(&passed).as_deref(),
            Some("enclave.example.com:8443")
        );

        let error = with_host(Err(rejected.into()), "enclave.example.com:8443")
            .expect_err("still rejected");
        let crate::verifier::Error::Verification(rejected) = &error else {
            panic!("still a rejection");
        };
        assert_eq!(
            json_host(rejected.report()).as_deref(),
            Some("enclave.example.com:8443")
        );
        assert_eq!(from_verifier(error).kind(), ErrorKind::Attestation);

        // A usage error has no report, and passes through.
        let usage = Verifier::default()
            .check_pin_verifiability(&Pin::repo("not a reference"))
            .expect_err("refused");
        let usage = with_host(Err(usage), "enclave.example.com").expect_err("refused");
        assert!(matches!(usage, crate::verifier::Error::Usage(_)));
    }

    #[test]
    fn an_empty_pin_is_refused_and_an_absent_one_is_not() {
        for (pin, part) in [
            (Pin::repo(""), "repository pin is empty"),
            (Pin::project(""), "project pin is empty"),
            (
                Pin::repo("owner/name").with_project(""),
                "project pin is empty",
            ),
            (
                Pin::project("org/project").with_repo(""),
                "repository pin is empty",
            ),
        ] {
            let error = check_pin(&pin).expect_err("an empty pin is refused");
            assert_eq!(error.kind(), ErrorKind::Configuration);
            assert!(error.to_string().contains(part), "{error}");
        }
        assert!(check_pin(&Pin::none()).is_ok());
        assert!(check_pin(&Pin::repo("owner/name")).is_ok());
        assert!(check_pin(&Pin::project("org/project")).is_ok());
    }

    use std::sync::Mutex;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use crate::internal::testing::{Record, Script, Step, record, tokio_clock};

    const HOUR: Duration = Duration::from_secs(3600);

    fn enclave(
        script: &Arc<Script>,
        clock: &Clock,
        check: Option<Check<Record>>,
    ) -> Enclave<Record> {
        Enclave::from_source(
            "enclave.example.com",
            script.source(),
            check,
            Arc::clone(clock),
        )
    }

    #[test]
    fn evidence_is_fresh_strictly_before_its_deadline_and_never_without_one() {
        let now = SystemTime::UNIX_EPOCH + Duration::from_secs(1_000);
        let with = |expires| Record {
            name: "r",
            tls: None,
            hpke: None,
            hpke_format: crate::verifier::KEY_X25519_HPKE_V1_FORMAT,
            hpke_pq: None,
            expires,
        };
        assert!(fresh_at(&with(Some(now + Duration::from_micros(1))), now));
        assert!(!fresh_at(&with(Some(now)), now));
        assert!(!fresh_at(&with(Some(now - Duration::from_secs(1))), now));
        assert!(!fresh_at(&with(None), now));
    }

    #[tokio::test(start_paused = true)]
    async fn a_first_attempt_that_succeeds_is_the_only_attempt() {
        let clock = tokio_clock();
        let evidence = record("a", &clock, HOUR);
        let script = Script::new([Step::Ready(Ok(evidence.clone()))]);
        let started = tokio::time::Instant::now();
        assert_eq!(
            enclave(&script, &clock, None)
                .verify(|_| ())
                .await
                .expect("verified"),
            evidence
        );
        assert_eq!(script.calls(), 1);
        assert_eq!(started.elapsed(), Duration::ZERO);
    }

    #[tokio::test(start_paused = true)]
    async fn a_network_failure_is_tried_once_more_after_one_second() {
        let clock = tokio_clock();
        let evidence = record("a", &clock, HOUR);
        let script = Script::new([
            Step::Ready(Err(Error::network("connection reset"))),
            Step::Ready(Ok(evidence.clone())),
        ]);
        let started = tokio::time::Instant::now();
        assert_eq!(
            enclave(&script, &clock, None)
                .verify(|_| ())
                .await
                .expect("verified"),
            evidence
        );
        assert_eq!(script.calls(), 2);
        assert_eq!(started.elapsed(), RETRY_DELAY);
    }

    #[tokio::test(start_paused = true)]
    async fn a_second_failure_is_returned_with_the_first_attached_and_there_is_no_third_attempt() {
        let clock = tokio_clock();
        let script = Script::new([
            Step::Ready(Err(Error::network("first"))),
            Step::Ready(Err(Error::attestation("second"))),
            Step::Ready(Ok(record("never", &clock, HOUR))),
        ]);
        let error = enclave(&script, &clock, None)
            .verify(|_| ())
            .await
            .expect_err("fails twice");
        assert_eq!(error.to_string(), "attestation error: second");
        assert_eq!(
            error.earlier_attempt().map(Error::to_string).as_deref(),
            Some("network error: first")
        );
        assert_eq!(script.calls(), 2);
    }

    #[tokio::test(start_paused = true)]
    async fn a_configuration_error_is_not_tried_again() {
        let clock = tokio_clock();
        let script = Script::new([
            Step::Ready(Err(Error::configuration("bad pin"))),
            Step::Ready(Ok(record("never", &clock, HOUR))),
        ]);
        let started = tokio::time::Instant::now();
        let error = enclave(&script, &clock, None)
            .verify(|_| ())
            .await
            .expect_err("fails");
        assert_eq!(error.kind(), ErrorKind::Configuration);
        assert!(error.earlier_attempt().is_none());
        assert_eq!(script.calls(), 1);
        assert_eq!(started.elapsed(), Duration::ZERO);
    }

    #[tokio::test(start_paused = true)]
    async fn a_single_attempt_is_never_tried_again() {
        let clock = tokio_clock();
        let script = Script::new([
            Step::Ready(Err(Error::network("down"))),
            Step::Ready(Ok(record("never", &clock, HOUR))),
        ]);
        let error = enclave(&script, &clock, None)
            .verify_once()
            .await
            .expect_err("fails");
        assert_eq!(error.kind(), ErrorKind::Network);
        assert_eq!(script.calls(), 1);
    }

    #[tokio::test(start_paused = true)]
    async fn a_veto_is_an_attestation_error_that_names_the_host_and_is_not_tried_again() {
        let clock = tokio_clock();
        let script = Script::new([
            Step::Ready(Ok(record("a", &clock, HOUR))),
            Step::Ready(Ok(record("b", &clock, HOUR))),
        ]);
        let seen = Arc::new(Mutex::new(Vec::new()));
        let check: Check<Record> = {
            let seen = Arc::clone(&seen);
            Arc::new(move |evidence: &Record| {
                seen.lock().unwrap().push(evidence.name);
                Err(std::io::Error::other("unknown measurement").into())
            })
        };
        let started = tokio::time::Instant::now();
        let error = enclave(&script, &clock, Some(check))
            .verify(|_| ())
            .await
            .expect_err("vetoed");
        assert_eq!(error.kind(), ErrorKind::Attestation);
        assert_eq!(
            error.to_string(),
            "attestation error: verification check rejected enclave.example.com: unknown measurement"
        );
        let caller = error
            .source()
            .and_then(StdError::source)
            .expect("the caller's error");
        assert!(caller.is::<std::io::Error>());
        assert!(error.earlier_attempt().is_none());
        assert_eq!(*seen.lock().unwrap(), ["a"]);
        assert_eq!(script.calls(), 1);
        assert_eq!(started.elapsed(), Duration::ZERO);
    }

    #[tokio::test(start_paused = true)]
    async fn a_veto_that_panics_is_a_rejection_that_is_not_tried_again() {
        let clock = tokio_clock();
        let script = Script::new([
            Step::Ready(Ok(record("a", &clock, HOUR))),
            Step::Ready(Ok(record("b", &clock, HOUR))),
        ]);
        let calls = Arc::new(AtomicUsize::new(0));
        let check: Check<Record> = {
            let calls = Arc::clone(&calls);
            Arc::new(move |evidence: &Record| {
                if calls.fetch_add(1, Ordering::SeqCst) == 0 {
                    panic!("the check of {} went wrong", evidence.name);
                }
                Ok(())
            })
        };
        let enclave = enclave(&script, &clock, Some(check));
        let error = enclave.verify(|_| ()).await.expect_err("rejected");
        assert_eq!(error.kind(), ErrorKind::Attestation);
        assert_eq!(
            error.to_string(),
            "attestation error: verification check rejected enclave.example.com: the check panicked"
        );
        assert!(error.earlier_attempt().is_none());
        assert_eq!(script.calls(), 1);

        // The next verification calls the check again, and it answers.
        assert_eq!(enclave.verify(|_| ()).await.expect("verified").name, "b");
        assert_eq!(calls.load(Ordering::SeqCst), 2);
    }

    #[tokio::test(start_paused = true)]
    async fn a_veto_that_accepts_sees_each_verification_once() {
        let clock = tokio_clock();
        let evidence = record("a", &clock, HOUR);
        let script = Script::new([Step::Ready(Ok(evidence.clone()))]);
        let calls = Arc::new(AtomicUsize::new(0));
        let check: Check<Record> = {
            let calls = Arc::clone(&calls);
            Arc::new(move |_: &Record| {
                calls.fetch_add(1, Ordering::SeqCst);
                Ok(())
            })
        };
        assert_eq!(
            enclave(&script, &clock, Some(check))
                .verify(|_| ())
                .await
                .expect("verified"),
            evidence
        );
        assert_eq!(calls.load(Ordering::SeqCst), 1);
    }

    #[tokio::test(start_paused = true)]
    async fn expired_evidence_never_reaches_the_veto_and_is_tried_again() {
        let clock = tokio_clock();
        let fresh = record("fresh", &clock, HOUR);
        let script = Script::new([
            Step::Ready(Ok(record("stale", &clock, Duration::ZERO))),
            Step::Ready(Ok(fresh.clone())),
        ]);
        let seen = Arc::new(Mutex::new(Vec::new()));
        let check: Check<Record> = {
            let seen = Arc::clone(&seen);
            Arc::new(move |evidence: &Record| {
                seen.lock().unwrap().push(evidence.name);
                Ok(())
            })
        };
        assert_eq!(
            enclave(&script, &clock, Some(check))
                .verify(|_| ())
                .await
                .expect("verified"),
            fresh
        );
        assert_eq!(*seen.lock().unwrap(), ["fresh"]);
        assert_eq!(script.calls(), 2);
    }

    #[tokio::test(start_paused = true)]
    async fn evidence_without_a_deadline_is_refused_as_expired() {
        let clock = tokio_clock();
        let mut unlimited = record("unlimited", &clock, HOUR);
        unlimited.expires = None;
        let script = Script::new([
            Step::Ready(Ok(unlimited.clone())),
            Step::Ready(Ok(unlimited)),
        ]);
        let error = enclave(&script, &clock, None)
            .verify(|_| ())
            .await
            .expect_err("no deadline");
        assert_eq!(error.kind(), ErrorKind::Attestation);
        assert!(
            error
                .to_string()
                .contains("freshness witnesses have expired"),
            "{error}"
        );
        assert!(error.earlier_attempt().is_some());
        assert_eq!(script.calls(), 2);
    }

    #[tokio::test(start_paused = true)]
    async fn evidence_that_expires_while_the_veto_runs_is_refused() {
        // The veto is synchronous, so the test moves the clock from inside
        // it: an offset that the clock adds to Tokio's time.
        let offset = Arc::new(Mutex::new(Duration::ZERO));
        let base = tokio_clock();
        let clock: Clock = {
            let offset = Arc::clone(&offset);
            Arc::new(move || base() + *offset.lock().unwrap())
        };
        let script = Script::new([Step::Ready(Ok(record("a", &clock, HOUR)))]);
        let check: Check<Record> = Arc::new(move |_: &Record| {
            *offset.lock().unwrap() = HOUR;
            Ok(())
        });
        let error = enclave(&script, &clock, Some(check))
            .verify_once()
            .await
            .expect_err("expired");
        assert!(
            error
                .to_string()
                .contains("freshness witnesses have expired"),
            "{error}"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn a_dropped_verification_keeps_nothing_and_the_next_one_starts_over() {
        let clock = tokio_clock();
        let evidence = record("b", &clock, HOUR);
        let script = Script::new([
            Step::Ready(Err(Error::network("down"))),
            Step::Ready(Ok(evidence.clone())),
        ]);
        let enclave = enclave(&script, &clock, None);
        // Dropped in the pause before the retry.
        let abandoned =
            tokio::time::timeout(Duration::from_millis(500), enclave.verify(|_| ())).await;
        assert!(abandoned.is_err());
        assert_eq!(script.calls(), 1);
        assert_eq!(enclave.verify(|_| ()).await.expect("verified"), evidence);
        assert_eq!(script.calls(), 2);
    }

    fn config(host: &str, pin: Pin) -> Config {
        Config {
            host: host.to_owned(),
            pin,
            verifier: None,
            verification_check: None,
            on_verification_attempt: None,
        }
    }

    type Fetched = Arc<Mutex<Vec<(String, [u8; NONCE_SIZE])>>>;

    /// A fetch that records its arguments and returns `result`.
    fn recording_fetch(result: Result<Vec<u8>, Error>) -> (Fetch, Fetched) {
        let fetched: Fetched = Arc::default();
        let fetch: Fetch = {
            let fetched = Arc::clone(&fetched);
            Arc::new(move |host, nonce| {
                fetched.lock().unwrap().push((host, nonce));
                let result = result.clone();
                Box::pin(async move { result })
            })
        };
        (fetch, fetched)
    }

    #[tokio::test(start_paused = true)]
    async fn an_enclave_that_cannot_be_verified_is_refused_before_any_fetch() {
        for (config, reason) in [
            (config("", Pin::repo("owner/name")), "enclave host"),
            (
                config("https://enclave.example.com", Pin::repo("owner/name")),
                "enclave host",
            ),
            (
                config("enclave.example.com/x", Pin::repo("owner/name")),
                "enclave host",
            ),
            (
                config("enclave.example.com", Pin::repo("")),
                "repository pin is empty",
            ),
            (
                config("enclave.example.com", Pin::repo("not a reference")),
                "",
            ),
        ] {
            let (fetch, fetched) = recording_fetch(Ok(Vec::new()));
            let error = Enclave::with_fetch(config, tokio_clock(), fetch)
                .err()
                .expect("refused");
            assert_eq!(error.kind(), ErrorKind::Configuration, "{error}");
            assert!(error.to_string().contains(reason), "{error}");
            assert!(fetched.lock().unwrap().is_empty());
        }
    }

    #[tokio::test(start_paused = true)]
    async fn a_pin_that_the_verifier_refuses_keeps_the_verifiers_error_as_its_source() {
        let (fetch, _) = recording_fetch(Ok(Vec::new()));
        let error = Enclave::with_fetch(
            config("enclave.example.com", Pin::repo("not a reference")),
            tokio_clock(),
            fetch,
        )
        .err()
        .expect("refused");
        assert!(
            error
                .source()
                .is_some_and(|s| s.is::<crate::verifier::Error>())
        );
    }

    #[tokio::test(start_paused = true)]
    async fn each_attempt_fetches_with_a_fresh_nonce_and_a_rejected_document_is_tried_once_more() {
        let (fetch, fetched) = recording_fetch(Ok(b"not a document".to_vec()));
        let enclave = Enclave::with_fetch(
            config("enclave.example.com:8443", Pin::repo("owner/name")),
            tokio_clock(),
            fetch,
        )
        .expect("an enclave");
        assert_eq!(enclave.host(), "enclave.example.com:8443");

        let error = enclave
            .verify(|_| ())
            .await
            .expect_err("the document is rejected");
        assert_eq!(error.kind(), ErrorKind::Attestation);
        assert!(
            error
                .source()
                .is_some_and(|s| s.is::<crate::verifier::Error>())
        );
        let earlier = error.earlier_attempt().expect("the first attempt");
        assert_eq!(earlier.kind(), ErrorKind::Attestation);

        let fetched = fetched.lock().unwrap();
        assert_eq!(fetched.len(), 2);
        for (host, _) in fetched.iter() {
            assert_eq!(host, "enclave.example.com:8443");
        }
        assert_ne!(fetched[0].1, fetched[1].1);
        assert_ne!(fetched[0].1, [0u8; NONCE_SIZE]);
    }

    #[tokio::test(start_paused = true)]
    async fn a_failed_fetch_is_reported_as_it_is_and_tried_once_more() {
        let (fetch, fetched) = recording_fetch(Err(Error::network("HTTP 503")));
        let enclave = Enclave::with_fetch(
            config("enclave.example.com", Pin::repo("org/repo")),
            tokio_clock(),
            fetch,
        )
        .expect("an enclave");
        let error = enclave.verify(|_| ()).await.expect_err("the fetch fails");
        assert_eq!(error.to_string(), "network error: HTTP 503");
        assert_eq!(fetched.lock().unwrap().len(), 2);
        let error = enclave.verify_once().await.expect_err("the fetch fails");
        assert!(error.earlier_attempt().is_none());
        assert_eq!(fetched.lock().unwrap().len(), 3);
    }

    fn item(id: &str, format: &str) -> CryptoMaterialItem {
        CryptoMaterialItem {
            id: id.to_owned(),
            format: format.to_owned(),
            data: "00".to_owned(),
        }
    }

    #[test]
    fn the_transport_keys_must_be_in_the_formats_that_the_transports_bind_to() {
        let tls = item(CRYPTO_MATERIAL_ID_TLS, KEY_SPKI_FP_SHA256_V1_FORMAT);
        let hpke = item(
            CRYPTO_MATERIAL_ID_HPKE,
            crate::verifier::KEY_X25519_HPKE_V1_FORMAT,
        );
        let other = item("other", "https://example.com/format");

        assert!(check_transport_keys(&[tls.clone(), hpke.clone(), other.clone()], true).is_ok());
        // An HPKE key in the MLKEM768-X25519 format passes too, and so does
        // an item of an unknown format under another id.
        let hybrid = item(
            CRYPTO_MATERIAL_ID_HPKE,
            crate::verifier::KEY_MLKEM768_X25519_HPKE_V1_FORMAT,
        );
        assert!(check_transport_keys(&[tls.clone(), hybrid.clone(), other.clone()], true).is_ok());
        // So does an `hpke-pq` item in the MLKEM768-X25519 format, next to
        // an `hpke` item in either format.
        let pq = item(
            CRYPTO_MATERIAL_ID_HPKE_PQ,
            crate::verifier::KEY_MLKEM768_X25519_HPKE_V1_FORMAT,
        );
        for hpke in [&hpke, &hybrid] {
            let items = [tls.clone(), hpke.clone(), pq.clone(), other.clone()];
            assert!(check_transport_keys(&items, true).is_ok());
        }

        let refused = [
            // No TLS key at all.
            (vec![hpke.clone()], false, "endorses no \"tls\" key"),
            (vec![], false, "endorses no \"tls\" key"),
            // A TLS item in another format.
            (
                vec![
                    item(CRYPTO_MATERIAL_ID_TLS, crate::verifier::KEY_SPKI_V1_FORMAT),
                    hpke.clone(),
                ],
                false,
                "item \"tls\" has format",
            ),
            // A second TLS item in another format, next to a good one.
            (
                vec![tls.clone(), item(CRYPTO_MATERIAL_ID_TLS, "x")],
                true,
                "item \"tls\" has format \"x\"",
            ),
            // An HPKE item in another format.
            (
                vec![tls.clone(), item(CRYPTO_MATERIAL_ID_HPKE, "y")],
                true,
                "item \"hpke\" has format \"y\"",
            ),
            // No HPKE key at all, whatever the transport.
            (
                vec![tls.clone(), other.clone()],
                true,
                "endorses no \"hpke\" key",
            ),
            // An `hpke-pq` item alone is no `hpke` key.
            (
                vec![tls.clone(), pq.clone()],
                true,
                "endorses no \"hpke\" key",
            ),
            // An `hpke-pq` item in the X25519 or an unknown format.
            (
                vec![
                    tls.clone(),
                    hpke.clone(),
                    item(
                        CRYPTO_MATERIAL_ID_HPKE_PQ,
                        crate::verifier::KEY_X25519_HPKE_V1_FORMAT,
                    ),
                ],
                true,
                "item \"hpke-pq\" has format \"https://tinfoil.sh/key/x25519-hpke/v1\"",
            ),
            (
                vec![
                    tls.clone(),
                    hpke.clone(),
                    item(CRYPTO_MATERIAL_ID_HPKE_PQ, "z"),
                ],
                true,
                "item \"hpke-pq\" has format \"z\"",
            ),
        ];
        for (items, has_tls_key, reason) in refused {
            let error = check_transport_keys(&items, has_tls_key).expect_err(reason);
            assert_eq!(error.kind(), ErrorKind::Attestation);
            assert!(error.to_string().contains(reason), "{error}");
        }
    }
}
