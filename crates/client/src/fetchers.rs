//! How a client obtains attestation documents and candidate routers: the
//! `fetch_attestation` and `fetch_router_attestation` options, and the
//! relays that implement the relay protocol for a URL.

use std::fmt;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

use reqwest::Url;

use crate::error::{Error, ErrorKind};
use crate::internal::enclave::Fetch;
use crate::internal::transport::base_url::{self, authority_url};
use crate::internal::{fetch, router};
use crate::verifier::{BoxError, NONCE_SIZE};

/// The future that a fetcher returns.
pub type FetchFuture<T> = Pin<Box<dyn Future<Output = Result<T, BoxError>> + Send + 'static>>;

/// Obtains the attestation document of an enclave for a challenge nonce, in
/// place of the client's direct fetch from the enclave.
///
/// The client verifies whatever a fetcher returns as it verifies a document
/// that it fetched itself, so a fetcher is not trusted: it can make
/// verification fail, but it cannot make an enclave pass that would not
/// pass otherwise.
///
/// A client calls the fetcher for every verification that fetches a
/// document: when it is created, whenever it verifies again after an
/// expiry or a key rotation, and, on the router route, for the fallback.
/// On the router route, the documents of the candidates that discovery
/// tries come from the router fetch instead (see
/// [`RouterAttestationFetcher`]). `host` is the enclave's host, with an
/// optional port, and
/// `nonce` is the fresh challenge that the document must answer. The
/// client drops the returned future after 30 seconds, which is a network
/// error that is marked as a timeout; it is not dropped when one caller
/// stops waiting, since one verification can serve many requests. The
/// fetcher may be called from several threads at once.
///
/// An error that the future returns is reported as a network error that has
/// it as its source, unless it is this crate's [`Error`], which keeps its
/// kind. A configuration error is not retried.
///
/// A fetcher opens its own connections, so it carries its own TLS policy:
/// the client's TLS 1.3 and post-quantum key exchange settings (see
/// [`Transport`](crate::Transport)) do not apply to it. The relays of this
/// crate, such as [`AttestationRelay`], use the client's settings.
///
/// A closure `Fn(String, [u8; NONCE_SIZE]) -> F`, where `F` is a future
/// that returns `Result<Vec<u8>, BoxError>`, is a fetcher:
///
/// ```no_run
/// use tinfoil::{EnclaveHttpClient, Trust};
///
/// # async fn run() -> Result<(), tinfoil::Error> {
/// let client = EnclaveHttpClient::builder("enclave.example.com", Trust::repo("owner/name"))
///     .fetch_attestation(|host: String, nonce: [u8; 32]| async move {
///         // Obtain the document of `host` for `nonce`, by any means.
///         # let _ = (host, nonce);
///         Ok::<Vec<u8>, tinfoil::verifier::BoxError>(Vec::new())
///     })
///     .connect()
///     .await?;
/// # let _ = client;
/// # Ok(())
/// # }
/// ```
pub trait AttestationFetcher: Send + Sync + 'static {
    /// Fetches the attestation document of `host` for `nonce`.
    fn fetch_attestation(&self, host: String, nonce: [u8; NONCE_SIZE]) -> FetchFuture<Vec<u8>>;
}

impl<F, Fut> AttestationFetcher for F
where
    F: Fn(String, [u8; NONCE_SIZE]) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = Result<Vec<u8>, BoxError>> + Send + 'static,
{
    fn fetch_attestation(&self, host: String, nonce: [u8; NONCE_SIZE]) -> FetchFuture<Vec<u8>> {
        Box::pin(self(host, nonce))
    }
}

/// A candidate router that a [`RouterAttestationFetcher`] returns: the
/// router's host, with an optional port, and the bytes of that router's
/// attestation document for the nonce that the fetcher was given.
pub type RouterAttestation = (String, Vec<u8>);

/// Obtains a candidate router for router discovery together with that
/// router's attestation document, in place of the client's fetch from
/// `https://atc.tinfoil.sh/router-attestation`.
///
/// Discovery calls the fetcher with a fresh challenge `nonce` for each
/// candidate, and with the hosts that it has rejected so far in `exclude`,
/// in the order that it rejected them. The fetcher returns the host of a
/// router that `exclude` does not name, and the bytes of that router's
/// document for `nonce`.
///
/// A router has one valid spelling, so that an excluded router cannot come
/// back under an alias: a DNS name or IPv4 address made of labels of ASCII
/// letters, digits and `-` separated by single dots (no empty label, no
/// trailing dot, each label at most 63 characters, the whole at most 253),
/// or an IPv6 address in brackets in its canonical RFC 5952 form without a
/// zone that is not IPv4-mapped, optionally followed by `:` and a port from
/// 1 to 65535 with no leading zero, other than the default, 443, which is
/// left out. A name whose last label is all digits, or begins with
/// `0x` or `0X`, must be an IPv4 address in dotted-decimal form: four
/// labels, each from 0 to 255 with no leading zero, so that `127.1` and
/// `0x7f.0.0.1` are refused. Nothing else is accepted, no `%` or `,` among
/// it.
/// Discovery verifies the
/// document against `nonce` as the document of that host, so the fetcher
/// only proposes a candidate: it can make verification fail, but it
/// cannot make a router pass that would not pass otherwise. A router that
/// fails verification is excluded from the next call. An error, a host
/// that is not a valid spelling, a host that was excluded, compared without regard to
/// ASCII case, or a document over 32 MiB ends discovery with the fallback,
/// `inference.tinfoil.sh`, and is not reported. The fallback, and the
/// chosen router whenever the client verifies it again, are verified
/// through the client's [`AttestationFetcher`], or directly, never
/// through this fetcher.
///
/// An attestation document does not name the host that serves it, so the
/// fetcher is trusted not to pair a host with another router's document:
/// with [`Transport::Ehbp`](crate::Transport::Ehbp), such a host would
/// receive the request headers, an API key among them, although not the
/// sealed bodies. With [`Transport::Tls`](crate::Transport::Tls), it could
/// only pass the connection through to the router that the document
/// attests.
///
/// A fetcher opens its own connections, so it carries its own TLS policy:
/// the client's TLS 1.3 and post-quantum key exchange settings (see
/// [`Transport`](crate::Transport)) do not apply to it. The relays of this
/// crate, such as [`RouterAttestationRelay`], use the client's settings.
///
/// The client drops the returned future after 30 seconds, when the
/// caller drops the future of `connect`, or when discovery's 30 seconds
/// run out, and then obtains no further candidate. Discovery serves only
/// the caller that started it, so dropping `connect` returns no client and
/// does not fall back.
///
/// A closure `Fn([u8; NONCE_SIZE], Vec<String>) -> F`, where `F` is a
/// future that returns `Result<(String, Vec<u8>), BoxError>`, is a
/// fetcher:
///
/// ```no_run
/// use tinfoil::RouterHttpClient;
///
/// # async fn run() -> Result<(), tinfoil::Error> {
/// let client = RouterHttpClient::builder()
///     .fetch_router_attestation(|nonce: [u8; 32], exclude: Vec<String>| async move {
///         // Obtain a router that `exclude` does not name, and its
///         // document for `nonce`, by any means.
///         # let _ = (nonce, exclude);
///         Ok::<(String, Vec<u8>), tinfoil::verifier::BoxError>((
///             "router.example.com".to_owned(),
///             Vec::new(),
///         ))
///     })
///     .connect()
///     .await?;
/// # let _ = client;
/// # Ok(())
/// # }
/// ```
pub trait RouterAttestationFetcher: Send + Sync + 'static {
    /// Fetches a candidate router that `exclude` does not name, and its
    /// attestation document for `nonce`.
    fn fetch_router_attestation(
        &self,
        nonce: [u8; NONCE_SIZE],
        exclude: Vec<String>,
    ) -> FetchFuture<RouterAttestation>;
}

impl<F, Fut> RouterAttestationFetcher for F
where
    F: Fn([u8; NONCE_SIZE], Vec<String>) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = Result<RouterAttestation, BoxError>> + Send + 'static,
{
    fn fetch_router_attestation(
        &self,
        nonce: [u8; NONCE_SIZE],
        exclude: Vec<String>,
    ) -> FetchFuture<RouterAttestation> {
        Box::pin(self(nonce, exclude))
    }
}

/// An [`AttestationFetcher`] that fetches documents through a relay, such
/// as an endpoint on the application's own origin that forwards each
/// request to the enclave that it names. A client in a browser-like
/// environment, or one that should not reveal its IP address to enclaves,
/// then reaches only that origin.
///
/// It sends `GET <url>/.well-known/tinfoil-attestation?nonce=<nonce>&enclave=<host>`,
/// where `nonce` is the challenge in lowercase hex and `host` is encoded as
/// a query value, with the SDK identity headers that a direct fetch sends,
/// and takes the body of a `2xx` response as the document. It applies the
/// bounds of a direct fetch: 30 seconds, 32 MiB, and no redirect to a URL
/// that is not HTTPS. The relay is not trusted; see
/// [`AttestationFetcher`].
#[derive(Clone)]
pub struct AttestationRelay {
    url: Url,
}

impl AttestationRelay {
    /// A relay at `url`. Its path, if any, is where the relay is mounted:
    /// the request path joins under it, whether or not it ends in `/`.
    ///
    /// # Errors
    ///
    /// A configuration error for a URL that breaks the rules of a proxy URL
    /// (see [`Transport::Ehbp`](crate::Transport::Ehbp)): it must use
    /// HTTPS, or HTTP only to `localhost` or a loopback IP address, and it
    /// must not carry user information, a query or a fragment, even an
    /// empty one. The error does not repeat the URL.
    pub fn new(url: impl AsRef<str>) -> Result<Self, Error> {
        Ok(Self {
            url: base_url::validate_as(url.as_ref(), "attestation relay URL")?,
        })
    }

    /// The URL that the relay was built from, with its path ending in `/`.
    pub fn url(&self) -> &Url {
        &self.url
    }

    /// Where the document of `host` for `nonce` is fetched.
    pub(crate) fn document_url(&self, host: &str, nonce: &[u8; NONCE_SIZE]) -> Result<Url, Error> {
        authority_url(host)?;
        let mut url = self.url.clone();
        let path = format!("{}{}", url.path(), RELAY_ATTESTATION_PATH);
        url.set_path(&path);
        let enclave: String = url::form_urlencoded::byte_serialize(host.as_bytes()).collect();
        url.set_query(Some(&format!(
            "nonce={}&enclave={enclave}",
            fetch::lower_hex(nonce)
        )));
        Ok(url)
    }
}

/// The attestation path under a relay URL, whose path ends in `/`.
const RELAY_ATTESTATION_PATH: &str = ".well-known/tinfoil-attestation";

impl AttestationFetcher for AttestationRelay {
    fn fetch_attestation(&self, host: String, nonce: [u8; NONCE_SIZE]) -> FetchFuture<Vec<u8>> {
        let target = self.document_url(&host, &nonce);
        Box::pin(async move { Ok(fetch::relayed(target?).await?) })
    }
}

impl fmt::Debug for AttestationRelay {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AttestationRelay")
            .field("url", &self.url.as_str())
            .finish()
    }
}

/// A [`RouterAttestationFetcher`] that fetches candidate routers through
/// a relay, such as an endpoint on the application's own origin that
/// forwards each request to `https://atc.tinfoil.sh/router-attestation`
/// with the same query, and returns the status, the body and the
/// `Tinfoil-Router-Host` header unchanged.
///
/// It sends `GET <url>/router-attestation?nonce=<nonce>&exclude=<hosts>`,
/// where `nonce` is the challenge in lowercase hex and `hosts` are the
/// excluded hosts, each encoded as a query value and joined by commas,
/// with `exclude` left out when there are none. It sends the SDK identity
/// headers that a direct fetch sends, and nothing that identifies the
/// caller. It takes the body of a `2xx` response as the document and its
/// `Tinfoil-Router-Host` header as the router's host, and applies the
/// bounds of a direct fetch: 30 seconds, 32 MiB, and no redirect to a URL
/// that is not HTTPS. A failure to fetch, an error status, a body over the
/// limit, and a missing or repeated `Tinfoil-Router-Host` header, or one
/// that is not a valid router host (see [`RouterAttestationFetcher`]),
/// are each a network error, which discovery treats as a failed fetch. The
/// relay is not trusted to make a router pass verification; see
/// [`RouterAttestationFetcher`] for what it is trusted with.
#[derive(Clone)]
pub struct RouterAttestationRelay {
    url: Url,
}

impl RouterAttestationRelay {
    /// A relay at `url`, under the rules of [`AttestationRelay::new`].
    ///
    /// # Errors
    ///
    /// As [`AttestationRelay::new`].
    pub fn new(url: impl AsRef<str>) -> Result<Self, Error> {
        Ok(Self {
            url: base_url::validate_as(url.as_ref(), "router attestation relay URL")?,
        })
    }

    /// The URL that the relay was built from, with its path ending in `/`.
    pub fn url(&self) -> &Url {
        &self.url
    }

    /// Where a candidate is fetched for `nonce`, other than the hosts in
    /// `exclude`.
    pub(crate) fn attestation_url(&self, nonce: &[u8; NONCE_SIZE], exclude: &[String]) -> Url {
        router::attestation_url(&self.url, nonce, exclude)
    }
}

impl RouterAttestationFetcher for RouterAttestationRelay {
    fn fetch_router_attestation(
        &self,
        nonce: [u8; NONCE_SIZE],
        exclude: Vec<String>,
    ) -> FetchFuture<RouterAttestation> {
        let target = self.attestation_url(&nonce, &exclude);
        Box::pin(async move { Ok(router::relayed(target).await?) })
    }
}

impl fmt::Debug for RouterAttestationRelay {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RouterAttestationRelay")
            .field("url", &self.url.as_str())
            .finish()
    }
}

/// The document fetch of a client: the caller's fetcher within the bound of
/// a direct fetch, with its errors in the client's categories, or the
/// direct fetch.
pub(crate) fn attestation_fetch(fetcher: Option<Arc<dyn AttestationFetcher>>) -> Fetch {
    let Some(fetcher) = fetcher else {
        return crate::internal::enclave::network_fetch();
    };
    Arc::new(move |host, nonce| {
        let fetched = fetcher.fetch_attestation(host, nonce);
        Box::pin(async move {
            match tokio::time::timeout(fetch::FETCH_TIMEOUT, fetched).await {
                Ok(result) => result.map_err(from_fetcher),
                Err(_) => Err(Error::network(format!(
                    "fetching the attestation document took longer than {} seconds",
                    fetch::FETCH_TIMEOUT.as_secs()
                ))
                .timed_out()),
            }
        })
    })
}

/// The router fetch of a client: the caller's fetcher, or the fetch from
/// Tinfoil's router endpoint. Discovery bounds each call and keeps none of
/// its errors.
pub(crate) fn router_attestation_fetch(
    fetcher: Option<Arc<dyn RouterAttestationFetcher>>,
) -> impl Fn([u8; NONCE_SIZE], Vec<String>) -> FetchFuture<RouterAttestation> {
    move |nonce, exclude| match &fetcher {
        Some(fetcher) => fetcher.fetch_router_attestation(nonce, exclude),
        None => Box::pin(async move { Ok(router::from_tinfoil(nonce, exclude).await?) }),
    }
}

/// A fetcher's error in the client's categories: this crate's error keeps
/// its kind, and any other is a network error that has it as its source.
pub(crate) fn from_fetcher(error: BoxError) -> Error {
    Error::wrap(ErrorKind::Network, error)
}

#[cfg(test)]
#[path = "fetchers_tests.rs"]
mod tests;
