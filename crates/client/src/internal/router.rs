//! Discovers Tinfoil's router.

use std::future::Future;
use std::sync::Arc;
use std::time::Duration;

use reqwest::header::HeaderMap;
use reqwest::{Client, Url};
use tokio::time::Instant;

use crate::error::{Error, ErrorKind};
use crate::internal::attested::{AttestedClient, Settings, within};
use crate::internal::enclave::{Enclave, Evidence};
use crate::internal::fetch;
use crate::internal::transport::base_url::authority_url;
use crate::internal::transport::{Mode, Transport};
use crate::options::Secret;
use crate::verifier::{BoxError, NONCE_SIZE, Pin};

#[cfg(test)]
#[path = "router_tests.rs"]
mod tests;

/// The name that every router is verified against. No option changes it.
pub(crate) const ROUTER_NAME: &str = "tinfoilsh/confidential-model-router";

/// The pin of every router. Tinfoil owns the router's name in both
/// namespaces.
pub(crate) fn router_pin() -> Pin {
    Pin::repo(ROUTER_NAME).with_project(ROUTER_NAME)
}

/// The router endpoint that candidates come from when the caller supplies
/// no router attestation fetcher.
pub(crate) const ROUTER_ENDPOINT: &str = "https://atc.tinfoil.sh/";

/// The path of the router attestation endpoint under the base URL of a
/// router endpoint, whose path ends in `/`.
pub(crate) const ROUTER_ATTESTATION_PATH: &str = "router-attestation";

/// The response header that names the router whose document a router
/// fetch returns.
pub(crate) const ROUTER_HOST_HEADER: &str = "Tinfoil-Router-Host";

/// The router that is used when no candidate verifies.
pub(crate) const FALLBACK_ROUTER: &str = "inference.tinfoil.sh";

/// The bound on discovery as a whole: every router fetch and every
/// verification of a candidate.
pub(crate) const DISCOVERY_BUDGET: Duration = Duration::from_secs(30);

/// A candidate router: its host, with an optional port, and its attestation
/// document for the nonce that it was fetched with.
pub(crate) type Candidate = (String, Vec<u8>);

/// Returns a verified transport for the first candidate router that passes
/// verification, and otherwise for [`FALLBACK_ROUTER`].
///
/// 1. `fetch_router` obtains each candidate, together with its document,
///    for a fresh nonce and the hosts that discovery has rejected so far,
///    in the order that it rejected them: for a client, [`from_tinfoil`]
///    or the caller's router attestation fetcher. Each call is bounded
///    like an attestation fetch ([`fetch::FETCH_TIMEOUT`]).
/// 2. A fetch fails when `fetch_router` returns an error, which is not
///    kept, a host that is not a router host ([`is_router_host`]), a host
///    that discovery excluded, compared
///    without regard to ASCII case, or a document over
///    [`fetch::MAX_DOCUMENT_BYTES`]. A failed fetch ends discovery with
///    the fallback: Tinfoil's endpoint already tries a second router when
///    the first serves no document.
/// 3. `enclave_for` makes the enclave of the host, under the caller's
///    policy and the router pin, and the document is verified as that
///    enclave's document for the nonce that was sent for it, in one
///    attempt, followed by binding `mode` to its keys, so that a router
///    whose keys the mode cannot use is rejected as well. A rejected
///    router, whatever the reason, is excluded from the next fetch and is
///    never tried again, and its failure is not kept.
/// 4. The first router that passes wins and keeps its verification, so the
///    client does not verify it a second time.
/// 5. Every fetch and verification shares [`DISCOVERY_BUDGET`]. When it
///    runs out, the fetch in progress is dropped, which closes its
///    connection, and no further candidate is obtained.
/// 6. With no winner, [`FALLBACK_ROUTER`] is verified with the usual
///    retry, its document fetched as every later verification fetches
///    one, outside the budget. Its failure is the error of discovery; a
///    failed retry carries the first attempt.
///
/// A candidate is untrusted: it must pass the same verification as a host
/// that the caller named. A failure of the operating system's random
/// number generator, which makes no nonce, is an error of
/// [`ErrorKind::Random`](crate::ErrorKind::Random).
///
/// Dropping the future drops the fetch or the verification in progress and
/// keeps nothing. The caller's cancellation therefore never falls back.
pub(crate) async fn discover<V: Evidence, F>(
    fetch_router: impl Fn([u8; NONCE_SIZE], Vec<String>) -> F,
    enclave_for: impl Fn(&str) -> Result<Enclave<V>, Error>,
    mode: Arc<dyn Mode<V>>,
) -> Result<Transport<V>, Error>
where
    F: Future<Output = Result<Candidate, BoxError>>,
{
    // A budget too long to add to the present cannot happen; if it did,
    // discovery would go straight to the fallback.
    if let Some(deadline) = Instant::now().checked_add(DISCOVERY_BUDGET) {
        let mut excluded: Vec<String> = Vec::new();
        while Instant::now() < deadline {
            let mut nonce = [0u8; NONCE_SIZE];
            getrandom::fill(&mut nonce).map_err(Error::random)?;
            let fetched =
                tokio::time::timeout_at(deadline, candidate(&fetch_router, nonce, &excluded)).await;
            let Ok(Some((host, document))) = fetched else {
                break;
            };
            let enclave = enclave_for(&host)?;
            match Transport::connect_with_document(enclave, Arc::clone(&mode), &document, &nonce) {
                Ok(transport) => return Ok(transport),
                Err(_) => excluded.push(host),
            }
        }
    }
    Transport::connect(enclave_for(FALLBACK_ROUTER)?, mode, true).await
}

/// Calls `fetch_router` with `nonce` and a copy of `excluded`, within the
/// bound of an attestation fetch, and checks what it returns (rule 2 of
/// [`discover`]). `None` is a failed fetch.
async fn candidate<F>(
    fetch_router: &impl Fn([u8; NONCE_SIZE], Vec<String>) -> F,
    nonce: [u8; NONCE_SIZE],
    excluded: &[String],
) -> Option<Candidate>
where
    F: Future<Output = Result<Candidate, BoxError>>,
{
    let fetched =
        tokio::time::timeout(fetch::FETCH_TIMEOUT, fetch_router(nonce, excluded.to_vec()));
    let (host, document) = fetched.await.ok()?.ok()?;
    if !is_router_host(&host) {
        return None;
    }
    if excluded
        .iter()
        .any(|excluded| excluded.eq_ignore_ascii_case(&host))
    {
        return None;
    }
    if document.len() > fetch::MAX_DOCUMENT_BYTES {
        return None;
    }
    Some((host, document))
}

/// Discovers a router and returns the client for it, within the `timeout`
/// of `settings`, which bounds discovery, the fallback's verification and
/// the rest together.
///
/// `resolve` turns the `user_cache_secret` option into the client's
/// secret. It runs once and last: after discovery has chosen and verified
/// a router, and after everything else that can fail, so that a client
/// that cannot be created resolves no secret. Its error is returned as it
/// is.
pub(crate) async fn connect<V: Evidence, F>(
    fetch_router: impl Fn([u8; NONCE_SIZE], Vec<String>) -> F,
    enclave_for: impl Fn(&str) -> Result<Enclave<V>, Error>,
    mode: Arc<dyn Mode<V>>,
    settings: Settings,
    resolve: impl FnOnce(Option<Secret>) -> Result<Option<Secret>, Error>,
) -> Result<AttestedClient<V>, Error>
where
    F: Future<Output = Result<Candidate, BoxError>>,
{
    within(settings.timeout, async move {
        let transport = discover(fetch_router, enclave_for, mode).await?;
        AttestedClient::new_with(transport, settings, resolve)
    })
    .await
}

/// Where a candidate router is fetched from the router endpoint at `base`,
/// whose path ends in `/`: [`ROUTER_ATTESTATION_PATH`] joined under its
/// path, with `nonce` in lowercase hex and, when `exclude` is not empty,
/// the excluded hosts, each encoded as a query value and joined by
/// commas.
pub(crate) fn attestation_url(base: &Url, nonce: &[u8; NONCE_SIZE], exclude: &[String]) -> Url {
    selection_url(base, ROUTER_ATTESTATION_PATH, nonce, exclude)
}

/// Where an endpoint at `base`, whose path ends in `/`, is asked to select
/// an enclave and to answer with its document: `path` joined under the
/// base's path, with the query of [`attestation_url`].
pub(crate) fn selection_url(
    base: &Url,
    path: &str,
    nonce: &[u8; NONCE_SIZE],
    exclude: &[String],
) -> Url {
    let mut url = base.clone();
    let path = format!("{}{path}", url.path());
    url.set_path(&path);
    let mut query = format!("nonce={}", fetch::lower_hex(nonce));
    if !exclude.is_empty() {
        let hosts: Vec<String> = exclude
            .iter()
            .map(|host| url::form_urlencoded::byte_serialize(host.as_bytes()).collect())
            .collect();
        query.push_str("&exclude=");
        query.push_str(&hosts.join(","));
    }
    url.set_query(Some(&query));
    url
}

/// Fetches a candidate router and its document for `nonce` from Tinfoil's
/// router endpoint ([`ROUTER_ENDPOINT`]), as [`fetch_through`] does.
///
/// The fetch is that of unattested material: standard certificate checks
/// against the compiled-in roots, redirects to `https://` URLs only and at
/// most ten requests in a chain, no connection kept, and a client that
/// never sends a loopback request to a proxy from the environment.
pub(crate) async fn from_tinfoil(
    nonce: [u8; NONCE_SIZE],
    exclude: Vec<String>,
) -> Result<Candidate, Error> {
    let base = Url::parse(ROUTER_ENDPOINT)
        .map_err(|error| Error::wrap(ErrorKind::Configuration, error))?;
    let url = attestation_url(&base, &nonce, &exclude);
    let client = fetch::plain_client_for(&url)?;
    fetch_through(&client, url).await
}

/// Fetches a candidate router and its document from a relay's `url`, as
/// [`fetch_through`] does. The relay URL follows the rules of a proxy URL,
/// so it may be plaintext to a loopback host; a redirect still goes to
/// `https://` URLs only.
pub(crate) async fn relayed(url: Url) -> Result<Candidate, Error> {
    let client = fetch::relay_client_for(&url)?;
    fetch_through(&client, url).await
}

/// Fetches `url` with `client` and the SDK headers, with the bounds of an
/// attestation fetch, and returns the router that the
/// [`ROUTER_HOST_HEADER`] response header names, with the response body as
/// its document. Every failure is a network error: a failure to fetch, a
/// status above 299, a body over [`fetch::MAX_DOCUMENT_BYTES`], and a
/// header that is missing, repeated or not a host with an optional port.
async fn fetch_through(client: &Client, url: Url) -> Result<Candidate, Error> {
    let (document, headers) = fetch::get_bounded_with_headers(
        client,
        url,
        fetch::MAX_DOCUMENT_BYTES,
        fetch::FETCH_TIMEOUT,
        "router attestation document",
    )
    .await?;
    Ok((router_host(&headers)?, document))
}

/// The router that a router fetch's response names.
fn router_host(headers: &HeaderMap) -> Result<String, Error> {
    let mut values = headers.get_all(ROUTER_HOST_HEADER).iter();
    let (Some(value), None) = (values.next(), values.next()) else {
        return Err(Error::network(format!(
            "the router attestation response does not carry exactly one {ROUTER_HOST_HEADER} header"
        )));
    };
    let invalid = || {
        Error::network(format!(
            "the {ROUTER_HOST_HEADER} header of the router attestation response is not a DNS name or IP address with an optional port"
        ))
    };
    let host = value.to_str().map_err(|_| invalid())?;
    if !is_router_host(host) {
        return Err(invalid());
    }
    Ok(host.to_owned())
}

/// Whether `host` is a router host, which has only one spelling, so that a
/// router that discovery excluded cannot come back under an alias such as
/// `router-%61.example`. It is exactly one of:
///
/// - a DNS name or IPv4 address: one or more labels of ASCII letters,
///   digits and `-`, separated by single dots, with no empty label, no
///   trailing dot, each label at most 63 characters and the whole at most
///   253 characters;
/// - an IPv6 address in brackets, in its canonical RFC 5952 text form
///   (compared without regard to ASCII case), with no zone, that is not
///   IPv4-mapped (`::ffff:0:0/96`), whose canonical form URL parsers write
///   differently;
///
/// optionally followed by `:` and a port from 1 to 65535 in decimal digits
/// with no leading zero, other than the default, 443, which is left out. A name whose last label is all digits, or begins
/// with `0x` or `0X`, must be an IPv4 address in dotted-decimal form: four
/// labels, each from 0 to 255 with no leading zero. It must also be a host with an optional port that
/// an enclave host may be ([`authority_url`]), which refuses the spellings
/// that URL parsing reads as an IPv4 address, such as `127.1`, so that
/// discovery can always make the router's enclave.
pub(crate) fn is_router_host(host: &str) -> bool {
    one_spelling(host) && authority_url(host).is_ok()
}

/// The spelling rule of [`is_router_host`].
fn one_spelling(host: &str) -> bool {
    if let Some(bracketed) = host.strip_prefix('[') {
        let Some((literal, rest)) = bracketed.split_once(']') else {
            return false;
        };
        let canonical = literal.parse::<std::net::Ipv6Addr>().is_ok_and(|address| {
            address.to_ipv4_mapped().is_none() && address.to_string().eq_ignore_ascii_case(literal)
        });
        return canonical && (rest.is_empty() || rest.strip_prefix(':').is_some_and(is_port));
    }
    let name = match host.rsplit_once(':') {
        Some((name, port)) if is_port(port) => name,
        Some(_) => return false,
        None => host,
    };
    if name.len() > 253 {
        return false;
    }
    let labels: Vec<&str> = name.split('.').collect();
    // URL parsers read a name that ends in a number as an IPv4 address, in
    // any of several spellings (`127.1`, `0x7f.0.0.1`, `127.000.0.1`), so
    // such a name must be the one dotted-decimal spelling.
    if let Some(last) = labels.last()
        && (is_digits(last)
            || last
                .get(..2)
                .is_some_and(|prefix| prefix.eq_ignore_ascii_case("0x")))
    {
        return is_dotted_decimal(&labels);
    }
    labels.iter().all(|label| {
        !label.is_empty()
            && label.len() <= 63
            && label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
    })
}

/// Whether `labels` are the four octets of an IPv4 address, each from 0 to
/// 255 in decimal digits with no leading zero.
fn is_dotted_decimal(labels: &[&str]) -> bool {
    labels.len() == 4
        && labels.iter().all(|label| {
            is_digits(label)
                && !(label.len() > 1 && label.starts_with('0'))
                && label.parse::<u8>().is_ok()
        })
}

/// Whether `s` is one or more ASCII decimal digits.
fn is_digits(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit())
}

/// Whether `port` is a port from 1 to 65535 in decimal digits with no
/// leading zero, other than 443, the default, which a router host leaves
/// out so that it has one spelling.
fn is_port(port: &str) -> bool {
    port != "443"
        && !port.is_empty()
        && !port.starts_with('0')
        && port.bytes().all(|b| b.is_ascii_digit())
        && port.parse::<u16>().is_ok()
}
