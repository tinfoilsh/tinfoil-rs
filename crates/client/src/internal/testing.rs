//! What the tests of the internal modules share: evidence that a test can
//! build, a clock that follows Tokio's paused time, and a scripted source
//! of evidence.

use std::collections::VecDeque;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime};

use tokio::sync::Notify;

use crate::error::Error;
use crate::internal::Clock;
use crate::internal::enclave::{Evidence, HpkeKey, Source};
use crate::internal::transport::cachesecret;
use crate::verifier::KEY_X25519_HPKE_V1_FORMAT;

/// The two cache members as a body carries them, behind its other
/// members, for the root secret `root`.
pub(crate) fn cache_members(root: &str) -> String {
    let scoped = String::from_utf8(cachesecret::scoped(&[], root).unwrap()).unwrap();
    scoped[1..scoped.len() - 1].to_owned()
}

/// The `user_cache_secret` that a body carries for the root secret `root`.
#[cfg(feature = "openai")]
pub(crate) fn sent_secret(root: &str) -> String {
    let scoped = cachesecret::scoped(&[], root).unwrap();
    let scoped: serde_json::Value = serde_json::from_slice(&scoped).unwrap();
    scoped[cachesecret::FIELD].as_str().unwrap().to_owned()
}

/// Evidence with the three facts that the transports read.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Record {
    pub(crate) name: &'static str,
    pub(crate) tls: Option<String>,
    pub(crate) hpke: Option<String>,
    /// The format of `hpke`.
    pub(crate) hpke_format: &'static str,
    /// The post-quantum HPKE key, in the MLKEM768-X25519 format.
    pub(crate) hpke_pq: Option<String>,
    pub(crate) expires: Option<SystemTime>,
}

impl Evidence for Record {
    type Facts = Record;
    fn facts(&self) -> Option<&Record> {
        Some(self)
    }
    fn tls_public_key_fp(&self) -> Option<&str> {
        self.tls.as_deref()
    }
    fn hpke_public_key(&self) -> Option<HpkeKey<'_>> {
        Some(HpkeKey {
            format: self.hpke_format,
            key: self.hpke.as_deref()?,
        })
    }
    fn hpke_pq_public_key(&self) -> Option<&str> {
        self.hpke_pq.as_deref()
    }
    fn freshness_expires_at(&self) -> Option<SystemTime> {
        self.expires
    }
}

/// The instant that [`tokio_clock`] reports when a test starts.
pub(crate) const EPOCH: Duration = Duration::from_secs(1_800_000_000);

/// A wall clock that starts at [`EPOCH`] and advances with Tokio's time,
/// so that a test with paused time controls it.
pub(crate) fn tokio_clock() -> Clock {
    let started = tokio::time::Instant::now();
    Arc::new(move || SystemTime::UNIX_EPOCH + EPOCH + started.elapsed())
}

/// Evidence named `name` that expires `valid_for` after the clock's
/// present.
pub(crate) fn record(name: &'static str, clock: &Clock, valid_for: Duration) -> Record {
    Record {
        name,
        tls: Some(format!("{name}-tls")),
        hpke: Some(format!("{name}-hpke")),
        hpke_format: KEY_X25519_HPKE_V1_FORMAT,
        hpke_pq: None,
        expires: Some(clock() + valid_for),
    }
}

/// One step of a [`Script`].
pub(crate) enum Step {
    /// Return this result at once.
    Ready(Result<Record, Error>),
    /// Return this result once the notify is signalled.
    Gated(Arc<Notify>, Result<Record, Error>),
    /// Return this result after this much of Tokio's time.
    After(Duration, Result<Record, Error>),
}

/// A source of evidence that plays its steps in order and counts its
/// calls. A call beyond the last step fails with a network error.
pub(crate) struct Script {
    steps: Mutex<VecDeque<Step>>,
    calls: AtomicUsize,
}

impl Script {
    pub(crate) fn new(steps: impl IntoIterator<Item = Step>) -> Arc<Self> {
        Arc::new(Self {
            steps: Mutex::new(steps.into_iter().collect()),
            calls: AtomicUsize::new(0),
        })
    }

    /// How many attempts have started.
    pub(crate) fn calls(&self) -> usize {
        self.calls.load(Ordering::SeqCst)
    }

    /// The result of the next step, for a verification that does not wait,
    /// such as that of a document that the caller obtained; the step must
    /// be [`Step::Ready`]. It counts as a call.
    pub(crate) fn next_ready(&self) -> Result<Record, Error> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        match self.steps.lock().unwrap().pop_front() {
            Some(Step::Ready(result)) => result,
            Some(_) => panic!("a step that waits, for a verification that cannot"),
            None => Err(Error::network("the script has no step left")),
        }
    }

    pub(crate) fn source(self: &Arc<Self>) -> Source<Record> {
        let script = Arc::clone(self);
        Arc::new(move || {
            script.calls.fetch_add(1, Ordering::SeqCst);
            let step = script.steps.lock().unwrap().pop_front();
            Box::pin(async move {
                match step {
                    Some(Step::Ready(result)) => result,
                    Some(Step::Gated(gate, result)) => {
                        gate.notified().await;
                        result
                    }
                    Some(Step::After(delay, result)) => {
                        tokio::time::sleep(delay).await;
                        result
                    }
                    None => Err(Error::network("the script has no step left")),
                }
            })
        })
    }
}

/// One attempt as an observer was told it: the host, and the name of the
/// evidence or the error's message.
pub(crate) type Told = (String, Result<&'static str, String>);

/// An observer of attempts that records what it is told, and the records.
pub(crate) fn observer() -> (crate::options::Notify<Record>, Arc<Mutex<Vec<Told>>>) {
    let told = Arc::new(Mutex::new(Vec::new()));
    let log = Arc::clone(&told);
    let notify: crate::options::Notify<Record> = Arc::new(move |host, outcome| {
        let outcome = outcome
            .map(|record| record.name)
            .map_err(ToString::to_string);
        log.lock().unwrap().push((host.to_owned(), outcome));
    });
    (notify, told)
}

/// The report that a verifier's rejection carries, found from a client
/// error through its sources.
pub(crate) fn rejected_report(error: &Error) -> Option<&crate::verifier::VerificationReport> {
    let source = std::error::Error::source(error)?;
    match source.downcast_ref::<crate::verifier::Error>()? {
        crate::verifier::Error::Verification(rejected) => Some(rejected.report()),
        _ => None,
    }
}

/// A client error for a document that the verifier rejected: an empty
/// document, which the envelope step rejects, with its report.
pub(crate) fn rejected_by_verifier() -> Error {
    let nonce = crate::verifier::random_nonce().unwrap();
    let rejection = crate::verifier::Verifier::default()
        .verify_v3(b"{}", &nonce, &crate::verifier::Pin::repo("owner/name"))
        .expect_err("an empty document is rejected");
    crate::internal::enclave::from_verifier(rejection)
}

/// The `metadata.host` of a report, read from its JSON form, after
/// checking that the metadata names the same host.
pub(crate) fn json_host(report: &crate::verifier::VerificationReport) -> Option<String> {
    let value: serde_json::Value = serde_json::from_str(&report.to_json()).unwrap();
    let host = value["metadata"]
        .get("host")
        .map(|host| host.as_str().expect("a string").to_owned());
    assert_eq!(host, report.metadata().host, "{value}");
    host
}
