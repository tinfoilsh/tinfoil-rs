//! What the enclave and router clients share: the verified enclave and the
//! chain that their requests go through.

use std::future::Future;
use std::sync::Arc;
use std::time::Duration;

use reqwest::{Method, Request, Url};
use tokio::time::Instant;

use crate::error::Error;
use crate::internal::body::{self, DEADLINE_PASSED};
use crate::internal::enclave::{Checked, Enclave, Evidence, Fetch};
use crate::internal::transport::base_url::authority_url;
use crate::internal::transport::cachesecret::with_cache_secret;
use crate::internal::transport::ehbp::EhbpMode;
use crate::internal::transport::header::with_enclave_url;
use crate::internal::transport::origin::allowed_origins;
use crate::internal::transport::replay::with_replay;
use crate::internal::transport::tls::TlsMode;
use crate::internal::transport::{Mode, RoundTrip, Transport};
use crate::internal::{Clock, fetch};
use crate::options::{Secret, TransportMode};
use crate::request::{Execute, ResponseFuture};
use crate::verifier::VerificationReport;

#[cfg(test)]
#[path = "attested_tests.rs"]
mod tests;

/// The state behind an `EnclaveHttpClient` or a `RouterHttpClient`.
///
/// The clients hold verifications of the type [`VerificationReport`]. The
/// type parameter exists so that the tests can run the whole client on
/// evidence that they can build.
pub(crate) struct AttestedClient<V: Evidence = VerificationReport> {
    /// The verified enclave and the transport bound to its keys.
    transport: Transport<V>,
    /// The request chain, from the origin restriction inward.
    chain: Arc<dyn RoundTrip>,
    /// Collects the parts of a request; it never sends.
    parts: reqwest::Client,
    mode: TransportMode,
    /// Where requests go: the proxy URL, or the enclave's origin with the
    /// path `/`.
    base_url: Url,
    /// The `timeout` option.
    timeout: Option<Duration>,
}

/// What a client is assembled from, once the options have passed their
/// checks.
pub(crate) struct Settings {
    pub(crate) mode: TransportMode,
    /// The proxy URL of the `transport` option, checked
    /// ([`base_url::validate`]).
    pub(crate) base_url: Option<Url>,
    pub(crate) secret: Option<Secret>,
    pub(crate) timeout: Option<Duration>,
}

/// The implementation of a transport mode.
pub(crate) fn mode_for(mode: TransportMode) -> Result<Arc<dyn Mode<VerificationReport>>, Error> {
    Ok(match mode {
        TransportMode::Tls => Arc::new(TlsMode::new()),
        TransportMode::Ehbp => Arc::new(EhbpMode::new()?),
    })
}

impl AttestedClient<VerificationReport> {
    /// Verifies the enclave of `checked` and returns the client for it:
    /// the transport in the mode of `settings`, with the verification's
    /// one retry, within the `timeout` of `settings`.
    ///
    /// The mode is the option alone. A verification never changes it: a
    /// document that endorses no key for the mode is an attestation error.
    ///
    /// Dropping the future abandons the verification and keeps nothing.
    pub(crate) async fn connect(
        checked: Checked,
        settings: Settings,
        clock: Clock,
        fetch: Fetch,
    ) -> Result<Self, Error> {
        let mode = mode_for(settings.mode)?;
        let enclave = Enclave::from_checked(checked, clock, fetch);
        let transport = within(settings.timeout, Transport::connect(enclave, mode, true)).await?;
        Self::new(transport, settings)
    }
}

impl<V: Evidence> AttestedClient<V> {
    /// Assembles a client around a transport that already holds a
    /// verification. In order, each a configuration error:
    ///
    /// 1. in the TLS mode, a proxy URL;
    /// 2. an enclave host that yields no origin.
    ///
    /// The chain is, from the caller inward: origin restriction, cache
    /// secret, one replay after a key rejection, the enclave header for a
    /// proxy, the transport.
    pub(crate) fn new(transport: Transport<V>, settings: Settings) -> Result<Self, Error> {
        Self::new_with(transport, settings, Ok)
    }

    /// As [`new`](Self::new), with the client's cache secret made from the
    /// `secret` of `settings` by `resolve`.
    ///
    /// `resolve` runs last, after everything that can fail, so that no
    /// secret is resolved for a client that cannot be made.
    pub(crate) fn new_with(
        transport: Transport<V>,
        settings: Settings,
        resolve: impl FnOnce(Option<Secret>) -> Result<Option<Secret>, Error>,
    ) -> Result<Self, Error> {
        let Settings {
            mode,
            base_url,
            secret,
            timeout,
        } = settings;
        let host = transport.enclave().host().to_owned();
        if mode == TransportMode::Tls && base_url.is_some() {
            // The public options cannot express this: a proxy exists only
            // inside `Transport::Ehbp`.
            return Err(Error::configuration("a proxy URL requires Transport::Ehbp"));
        }
        let origin = authority_url(&host)?;
        let allowed = allowed_origins(Some(&host), base_url.as_ref())?;
        let parts = fetch::tls_builder()?
            .build()
            .map_err(|error| Error::wrap(crate::ErrorKind::Configuration, error))?;
        let chain: Arc<dyn RoundTrip> = Arc::new(transport.clone());
        let chain = with_enclave_url(chain, &host, base_url.as_ref())?;
        let chain = with_replay(chain);

        let secret = resolve(secret)?;
        // Nothing below can fail.
        let chain = with_cache_secret(chain, secret);
        let chain = allowed.guard(chain);
        Ok(Self {
            transport,
            chain,
            parts,
            mode,
            base_url: base_url.unwrap_or(origin),
            timeout,
        })
    }

    pub(crate) fn base_url(&self) -> &Url {
        &self.base_url
    }

    /// The `timeout` option.
    #[cfg(feature = "openai")]
    pub(crate) fn timeout(&self) -> Option<Duration> {
        self.timeout
    }

    pub(crate) fn enclave(&self) -> &str {
        self.transport.enclave().host()
    }

    pub(crate) fn transport_mode(&self) -> TransportMode {
        self.mode
    }

    /// As [`Transport::last_success`], for the tests.
    #[cfg(test)]
    pub(crate) fn last_success(&self) -> Arc<V> {
        self.transport.last_success()
    }

    /// As [`Transport::current_verification`], with a copy of the evidence
    /// for the caller to keep.
    pub(crate) fn current_verification(&self) -> Option<V> {
        self.transport
            .current_verification()
            .map(|evidence| V::clone(&evidence))
    }

    /// As [`Transport::last_verification_attempt`], with a copy of the evidence
    /// for the caller to keep.
    pub(crate) fn last_verification_attempt(&self) -> Result<V, Error> {
        self.transport
            .last_verification_attempt()
            .map(|evidence| V::clone(&evidence))
    }

    /// As [`Transport::ensure_verified`], within the `timeout` option, with
    /// a copy of the evidence for the caller to keep.
    ///
    /// The deadline ends this caller's wait, also for a verification that
    /// another caller started. The verification itself goes on for the
    /// callers that still wait for it, and is dropped with the last one.
    pub(crate) async fn ensure_verified(&self) -> Result<V, Error> {
        within(self.timeout, self.transport.ensure_verified())
            .await
            .map(|evidence| V::clone(&evidence))
    }

    /// As [`Transport::reverify`], within the `timeout` option, as
    /// [`ensure_verified`](Self::ensure_verified) applies it.
    pub(crate) async fn reverify(&self) -> Result<V, Error> {
        within(self.timeout, self.transport.reverify())
            .await
            .map(|evidence| V::clone(&evidence))
    }
}

/// `operation`, ended with a network error that is marked as a timeout if
/// it has not finished after `timeout`. Without a timeout it runs as it
/// is. The operation is dropped when its time is up.
pub(crate) async fn within<T>(
    timeout: Option<Duration>,
    operation: impl Future<Output = Result<T, Error>>,
) -> Result<T, Error> {
    match timeout {
        Some(timeout) => match tokio::time::timeout(timeout, operation).await {
            Ok(result) => result,
            Err(_) => Err(Error::deadline(DEADLINE_PASSED)),
        },
        None => operation.await,
    }
}

impl<V: Evidence> Execute for AttestedClient<V> {
    /// Sends `request` through the chain, within the request's own timeout
    /// or else the `timeout` option.
    ///
    /// The deadline is one instant, counted from the first poll of the
    /// returned future. It covers everything that the request waits for:
    /// a verification, the first attempt, a verification after a key
    /// rejection, the replay, and then the read of the response body,
    /// which fails once the instant has passed ([`body::guard`]). The
    /// layers below see a request without a timeout, so no attempt gets a
    /// deadline of its own.
    ///
    /// Whatever the outcome, the body of the response is guarded, so that
    /// a failed read carries a classified error.
    fn execute(&self, request: Request) -> ResponseFuture {
        send_through(Arc::clone(&self.chain), request, self.timeout)
    }

    fn start(&self, method: Method, url: Url) -> reqwest::RequestBuilder {
        self.parts.request(method, url)
    }
}

/// Sends `request` through `chain`, within the request's own timeout or
/// else `timeout`, as [`AttestedClient::execute`] describes.
pub(crate) fn send_through(
    chain: Arc<dyn RoundTrip>,
    mut request: Request,
    timeout: Option<Duration>,
) -> ResponseFuture {
    let timeout = request.timeout_mut().take().or(timeout);
    ResponseFuture::new(async move {
        // A timeout too long to add to the present is no deadline.
        let deadline = timeout.and_then(|timeout| Instant::now().checked_add(timeout));
        let sent = chain.round_trip(request);
        let response = match deadline {
            Some(deadline) => match tokio::time::timeout_at(deadline, sent).await {
                Ok(result) => result,
                Err(_) => return Err(Error::deadline(DEADLINE_PASSED)),
            },
            None => sent.await,
        };
        let response = response.map_err(|failure| failure.error)?;
        Ok(body::guard(response, deadline))
    })
}
