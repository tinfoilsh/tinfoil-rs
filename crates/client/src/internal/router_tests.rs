//! Router discovery: the router endpoint's address and response, and the
//! choice of a router on scripted candidates and evidence under Tokio's
//! paused time.

use std::collections::{HashMap, VecDeque};
use std::future::Future;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use reqwest::header::HeaderValue;
use reqwest::{Method, Request, Response, Url};
use tokio::sync::Notify;

use super::*;
use crate::error::ErrorKind;
use crate::internal::BoxFuture;
use crate::internal::testing::{
    Record, Script, Step, cache_members, observer, record, tokio_clock,
};
use crate::internal::transport::{Failure, RoundTrip};
use crate::options::TransportMode;
use crate::request::{Execute, RequestBuilder, into_url};

const HOUR: Duration = Duration::from_secs(3600);

/// Runs a test under paused time with a limit: when nothing in the test
/// can make progress any more, Tokio moves its clock to this limit, and
/// the test fails instead of hanging.
async fn unstuck<T>(test: impl Future<Output = T>) -> T {
    tokio::time::timeout(Duration::from_secs(1_000 * 86_400), test)
        .await
        .expect("the test can make no progress")
}

#[test]
fn the_constants_are_the_published_ones() {
    assert_eq!(ROUTER_ENDPOINT, "https://atc.tinfoil.sh/");
    assert_eq!(ROUTER_ATTESTATION_PATH, "router-attestation");
    assert_eq!(ROUTER_HOST_HEADER, "Tinfoil-Router-Host");
    assert_eq!(FALLBACK_ROUTER, "inference.tinfoil.sh");
    assert_eq!(ROUTER_NAME, "tinfoilsh/confidential-model-router");
    assert_eq!(
        router_pin(),
        Pin::repo(ROUTER_NAME).with_project(ROUTER_NAME)
    );
    assert_eq!(DISCOVERY_BUDGET, Duration::from_secs(30));
    assert_eq!(fetch::FETCH_TIMEOUT, Duration::from_secs(30));
    assert_eq!(fetch::MAX_DOCUMENT_BYTES, 32 * 1024 * 1024);
    assert!(authority_url(FALLBACK_ROUTER).is_ok());
}

// The router endpoint's address and response.

#[test]
fn a_candidate_is_fetched_with_the_nonce_and_the_hosts_that_were_excluded() {
    let nonce = crate::verifier::random_nonce().unwrap();
    let hex = fetch::lower_hex(&nonce);
    let base = Url::parse(ROUTER_ENDPOINT).unwrap();
    assert_eq!(
        attestation_url(&base, &nonce, &[]).as_str(),
        format!("https://atc.tinfoil.sh/router-attestation?nonce={hex}")
    );
    let excluded = ["a.example".to_owned(), "b.example:8443".to_owned()];
    assert_eq!(
        attestation_url(&base, &nonce, &excluded).as_str(),
        format!(
            "https://atc.tinfoil.sh/router-attestation?nonce={hex}&exclude=a.example,b.example%3A8443"
        )
    );
    // Each host is encoded as a query value, so that none can add a
    // parameter or split into two hosts.
    let odd = ["[::1]:8443".to_owned(), "a&b=c,d e".to_owned()];
    assert_eq!(
        attestation_url(&base, &nonce, &odd).query(),
        Some(format!("nonce={hex}&exclude=%5B%3A%3A1%5D%3A8443,a%26b%3Dc%2Cd+e").as_str())
    );
    // The path joins under the base URL's path, which ends in `/`.
    let mounted = Url::parse("https://app.example/tinfoil/").unwrap();
    assert_eq!(
        attestation_url(&mounted, &nonce, &[]).as_str(),
        format!("https://app.example/tinfoil/router-attestation?nonce={hex}")
    );
}

fn headers(values: &[&[u8]]) -> HeaderMap {
    let mut headers = HeaderMap::new();
    for value in values {
        headers.append(ROUTER_HOST_HEADER, HeaderValue::from_bytes(value).unwrap());
    }
    headers
}

#[test]
fn the_router_is_the_one_host_that_the_response_header_names() {
    for host in [
        "router.example",
        "Router.Example:8443",
        "[::1]:8443",
        "127.0.0.1",
        "xn--bcher-kva.example",
    ] {
        assert_eq!(
            router_host(&headers(&[host.as_bytes()])).unwrap(),
            host,
            "{host}"
        );
    }
    let mut refused: Vec<HeaderMap> = vec![
        HeaderMap::new(),
        headers(&[b"a.example", b"b.example"]),
        headers(&[b"a.example\xff"]),
    ];
    for value in [
        "",
        " a.example",
        "https://a.example",
        "a.example/path",
        "a.example?x=1",
        "a.example#f",
        "user@a.example",
        "a.example:notaport",
        "a.example:99999",
        "127.1",
        "a b.example",
        "a.example,b.example",
        "router-%61.example",
        "a.example.",
        "[2001:0db8::1]",
    ] {
        refused.push(headers(&[value.as_bytes()]));
    }
    for headers in refused {
        let error = router_host(&headers).expect_err("no router");
        assert_eq!(error.kind(), ErrorKind::Network, "{headers:?}");
    }
}

#[test]
fn a_router_host_has_only_one_spelling() {
    let long_label = "a".repeat(64);
    let label = "a".repeat(63);
    let long_name = [label.as_str(); 4].join(".") + ".example";
    let at_limit = [label.as_str(); 3].join(".") + "." + &"b".repeat(61);
    assert_eq!(at_limit.len(), 253);
    for host in [
        "router.example",
        "ROUTER.example",
        "router.example:8443",
        "a",
        "192.0.2.1",
        "192.0.2.1:8443",
        "a.example:444",
        "a.example:4430",
        "[2001:db8::1]",
        "[2001:DB8::1]:8443",
        "[::1]",
        "a.example:65535",
        "0.0.0.0",
        "255.255.255.255",
        "1x.example",
        "a.0b",
        at_limit.as_str(),
        label.as_str(),
    ] {
        assert!(is_router_host(host), "{host:?} is refused");
    }
    for host in [
        "",
        "router-%61.example",
        "a.example%3A443",
        "a.example,b.example",
        "a.example, b.example",
        "a.example.",
        "a..example",
        ".a.example",
        "a_b.example",
        "router .example",
        "https://a.example",
        "a.example/path",
        "user@a.example",
        "a.example?q",
        "a.example#f",
        "[fe80::1%25en0]",
        "[fe80::1%en0]",
        "[2001:0db8::1]",
        "[2001:db8:0:0:0:0:0:1]",
        "[192.0.2.1]",
        "[::1",
        "[::1]x",
        "[::1]:0",
        "a.example:",
        "a.example:0",
        "a.example:0443",
        "a.example:65536",
        "a.example:+443",
        // The default port is left out.
        "a.example:443",
        "[::1]:443",
        "192.0.2.1:443",
        // IPv4-mapped IPv6, in any form.
        "[::ffff:192.0.2.1]",
        "[::ffff:c000:201]",
        "[::FFFF:192.0.2.1]:8443",
        "a:b:c",
        "b\u{fc}cher.example",
        // Names that URL parsing reads as an IPv4 address, or that end in
        // a number without being one.
        "127.1",
        "127.000.0.1",
        "256.0.0.1",
        "1.2.3.4.5",
        "0x7f.0.0.1",
        "a.0x7f",
        "a.0X7F",
        "a.123",
        "01.2.3.4",
        long_label.as_str(),
        long_name.as_str(),
    ] {
        assert!(!is_router_host(host), "{host:?} is accepted");
    }
}

// Choosing a router.

/// A mode that binds evidence with a TLS key and records each request's
/// body with the name of the evidence that it was sent under.
#[derive(Default)]
struct Recording {
    sent: Arc<Mutex<Vec<(&'static str, String)>>>,
}

impl Mode<Record> for Recording {
    fn validate_request(&self, _: &Request) -> Result<(), Error> {
        Ok(())
    }

    fn bind(&self, evidence: &Record) -> Result<Arc<dyn RoundTrip>, Error> {
        if evidence.tls.is_none() {
            return Err(Error::attestation("the evidence endorses no key"));
        }
        Ok(Arc::new(Bound(evidence.name, Arc::clone(&self.sent))))
    }
}

struct Bound(&'static str, Arc<Mutex<Vec<(&'static str, String)>>>);

impl RoundTrip for Bound {
    fn round_trip(&self, request: Request) -> BoxFuture<Result<Response, Failure>> {
        let body = request
            .body()
            .and_then(reqwest::Body::as_bytes)
            .map(|body| String::from_utf8_lossy(body).into_owned())
            .unwrap_or_default();
        self.1.lock().unwrap().push((self.0, body));
        Box::pin(async { Ok(Response::from(http::Response::new("ok"))) })
    }
}

/// The routers of a test: what each host's verifications yield, whether
/// of a document that discovery was given or of one that the enclave
/// fetched, and which hosts were asked for an enclave, in order.
#[derive(Default)]
struct World {
    scripts: Mutex<HashMap<String, Arc<Script>>>,
    asked: Mutex<Vec<String>>,
    /// The hosts whose given document was verified, in order.
    given: Mutex<Vec<String>>,
}

impl World {
    fn new(hosts: Vec<(&str, Vec<Step>)>) -> Arc<Self> {
        let world = Self::default();
        for (host, steps) in hosts {
            world
                .scripts
                .lock()
                .unwrap()
                .insert(host.to_owned(), Script::new(steps));
        }
        Arc::new(world)
    }

    fn script(&self, host: &str) -> Arc<Script> {
        self.scripts
            .lock()
            .unwrap()
            .entry(host.to_owned())
            .or_insert_with(|| Script::new([]))
            .clone()
    }

    /// The enclave of `host`, as discovery asks for it. A host that the
    /// test did not describe cannot be verified; a host that is not a host
    /// is refused. A document that it is given must start with the nonce
    /// that it answers (see [`Atc`]); then the host's next step, which must
    /// not wait, is the verification's outcome.
    fn enclave_for(self: &Arc<Self>) -> impl Fn(&str) -> Result<Enclave<Record>, Error> + use<> {
        let world = Arc::clone(self);
        move |host: &str| {
            world.asked.lock().unwrap().push(host.to_owned());
            authority_url(host)?;
            let script = world.script(host);
            let given = {
                let (world, script, host) =
                    (Arc::clone(&world), Arc::clone(&script), host.to_owned());
                Arc::new(move |document: &[u8], nonce: &[u8; NONCE_SIZE]| {
                    world.given.lock().unwrap().push(host.clone());
                    let outcome = script.next_ready();
                    if !document.starts_with(nonce) {
                        return Err(Error::attestation("the document answers another nonce"));
                    }
                    outcome
                })
            };
            Ok(
                Enclave::from_source(host, script.source(), None, tokio_clock())
                    .verifying_documents(given),
            )
        }
    }

    fn asked(&self) -> Vec<String> {
        self.asked.lock().unwrap().clone()
    }

    fn given(&self) -> Vec<String> {
        self.given.lock().unwrap().clone()
    }

    /// How many verifications of `host` have started, of documents that
    /// it was given and of ones that it fetched.
    fn attempts(&self, host: &str) -> usize {
        self.scripts
            .lock()
            .unwrap()
            .get(host)
            .map_or(0, |script| script.calls())
    }
}

fn good(name: &'static str) -> Step {
    Step::Ready(Ok(record(name, &tokio_clock(), HOUR)))
}

fn bad(kind: ErrorKind, message: &'static str) -> Step {
    Step::Ready(Err(match kind {
        ErrorKind::Network => Error::network(message),
        ErrorKind::Attestation => Error::attestation(message),
        _ => Error::configuration(message),
    }))
}

/// One answer of the router endpoint of a test.
enum Answer {
    /// This router, with a document that is the nonce of the request, which
    /// the router's enclave takes as a document for that nonce.
    Router(&'static str),
    /// This router, with a document for another nonce.
    Stale(&'static str),
    /// This router, with a document one byte over the limit.
    Oversized(&'static str),
    /// A failure, such as an error status.
    Fails,
    /// This answer after this much of Tokio's time.
    After(Duration, Box<Answer>),
    /// No answer.
    Never,
}

/// The router endpoint of a test: it plays its answers in order, then
/// fails as Tinfoil's does when no router is left, and records each
/// request's nonce and excluded hosts.
#[derive(Default)]
struct Atc {
    answers: Mutex<VecDeque<Answer>>,
    requests: Mutex<Vec<([u8; NONCE_SIZE], Vec<String>)>>,
}

impl Atc {
    fn new(answers: impl IntoIterator<Item = Answer>) -> Arc<Self> {
        Arc::new(Self {
            answers: Mutex::new(answers.into_iter().collect()),
            requests: Mutex::default(),
        })
    }

    fn fetcher(
        self: &Arc<Self>,
    ) -> impl Fn([u8; NONCE_SIZE], Vec<String>) -> BoxFuture<Result<Candidate, BoxError>> + use<>
    {
        let atc = Arc::clone(self);
        move |nonce, exclude| {
            atc.requests.lock().unwrap().push((nonce, exclude));
            let answer = atc.answers.lock().unwrap().pop_front();
            Box::pin(Self::answer(answer, nonce))
        }
    }

    async fn answer(
        answer: Option<Answer>,
        nonce: [u8; NONCE_SIZE],
    ) -> Result<Candidate, BoxError> {
        let mut answer = answer.unwrap_or(Answer::Fails);
        loop {
            return match answer {
                Answer::Router(host) => Ok((host.to_owned(), nonce.to_vec())),
                Answer::Stale(host) => Ok((host.to_owned(), vec![0; NONCE_SIZE])),
                Answer::Oversized(host) => {
                    Ok((host.to_owned(), vec![0; fetch::MAX_DOCUMENT_BYTES + 1]))
                }
                Answer::Fails => Err("503 Service Unavailable".into()),
                Answer::After(delay, then) => {
                    tokio::time::sleep(delay).await;
                    answer = *then;
                    continue;
                }
                Answer::Never => std::future::pending().await,
            };
        }
    }

    /// The excluded hosts of each request.
    fn excluded(&self) -> Vec<Vec<String>> {
        let requests = self.requests.lock().unwrap();
        requests
            .iter()
            .map(|(_, exclude)| exclude.clone())
            .collect()
    }

    fn nonces(&self) -> Vec<[u8; NONCE_SIZE]> {
        let requests = self.requests.lock().unwrap();
        requests.iter().map(|(nonce, _)| *nonce).collect()
    }
}

/// A router endpoint that offers `hosts` in order.
fn offering(hosts: &[&'static str]) -> Arc<Atc> {
    Atc::new(hosts.iter().map(|host| Answer::Router(host)))
}

async fn discovered(world: &Arc<World>, atc: &Arc<Atc>) -> Result<Transport<Record>, Error> {
    discover(
        atc.fetcher(),
        world.enclave_for(),
        Arc::new(Recording::default()),
    )
    .await
}

fn strings(hosts: &[&str]) -> Vec<String> {
    hosts.iter().map(|host| (*host).to_owned()).collect()
}

#[tokio::test(start_paused = true)]
async fn the_first_candidate_that_verifies_is_chosen_with_its_given_document() {
    unstuck(async {
        let world = World::new(vec![
            ("a.example", vec![good("a")]),
            ("b.example", vec![good("b")]),
        ]);
        let atc = offering(&["a.example", "b.example"]);
        let transport = discovered(&world, &atc).await.unwrap();
        assert_eq!(transport.enclave().host(), "a.example");
        assert_eq!(transport.last_success().name, "a");
        assert_eq!(world.asked(), ["a.example"]);
        // One request, with no exclusion, whose document was verified.
        assert_eq!(atc.excluded(), [Vec::<String>::new()]);
        assert_eq!(world.given(), ["a.example"]);
        // The verification of the candidate is the client's: no second one.
        assert_eq!(world.attempts("a.example"), 1);
        transport.ensure_verified().await.unwrap();
        assert_eq!(world.attempts("a.example"), 1);
        // A verification after it fetches the router's document instead.
        assert!(transport.reverify().await.is_err());
        assert_eq!(world.attempts("a.example"), 3);
        assert_eq!(world.given(), ["a.example"]);
        assert_eq!(atc.nonces().len(), 1);
    })
    .await
}

#[tokio::test(start_paused = true)]
async fn a_rejected_candidate_is_excluded_from_the_next_request_and_not_tried_again() {
    unstuck(async {
        let world = World::new(vec![
            ("a.example", vec![bad(ErrorKind::Attestation, "rejected")]),
            (
                "b.example:8443",
                vec![bad(ErrorKind::Configuration, "unusable")],
            ),
            // A document that endorses no key for the mode.
            (
                "keyless.example",
                vec![Step::Ready(Ok(Record {
                    tls: None,
                    ..record("keyless", &tokio_clock(), HOUR)
                }))],
            ),
            ("good.example", vec![good("good")]),
        ]);
        let atc = offering(&[
            "a.example",
            "b.example:8443",
            "keyless.example",
            "good.example",
        ]);
        let started = tokio::time::Instant::now();
        let transport = discovered(&world, &atc).await.unwrap();
        assert_eq!(transport.enclave().host(), "good.example");
        assert_eq!(
            atc.excluded(),
            [
                strings(&[]),
                strings(&["a.example"]),
                strings(&["a.example", "b.example:8443"]),
                strings(&["a.example", "b.example:8443", "keyless.example"]),
            ]
        );
        // A fresh nonce for each candidate.
        let nonces = atc.nonces();
        for (i, nonce) in nonces.iter().enumerate() {
            assert!(!nonces[..i].contains(nonce), "nonce {i} repeats");
        }
        for host in ["a.example", "b.example:8443", "keyless.example"] {
            assert_eq!(world.attempts(host), 1, "{host}");
        }
        // No pause for a retry was taken on the way.
        assert_eq!(started.elapsed(), Duration::ZERO);
    })
    .await
}

#[tokio::test(start_paused = true)]
async fn a_document_for_another_nonce_rejects_the_candidate() {
    unstuck(async {
        let world = World::new(vec![
            ("stale.example", vec![good("would pass")]),
            ("b.example", vec![good("b")]),
        ]);
        let atc = Atc::new([Answer::Stale("stale.example"), Answer::Router("b.example")]);
        let transport = discovered(&world, &atc).await.unwrap();
        assert_eq!(transport.last_success().name, "b");
        assert_eq!(atc.excluded(), [strings(&[]), strings(&["stale.example"])]);
    })
    .await
}

#[tokio::test(start_paused = true)]
async fn a_failed_fetch_ends_discovery_with_the_fallback() {
    // What a fetch returns that makes it fail, after one router was
    // rejected; each ends discovery without verifying the candidate.
    let failures: Vec<(&str, Answer)> = vec![
        ("an error", Answer::Fails),
        (
            "a host that is no host",
            Answer::Router("https://b.example/"),
        ),
        ("an empty host", Answer::Router("")),
        ("the excluded host", Answer::Router("a.example")),
        ("the excluded host in capitals", Answer::Router("A.EXAMPLE")),
        (
            "the excluded host under an alias",
            Answer::Router("%61.example"),
        ),
        (
            "the excluded host with a trailing dot",
            Answer::Router("a.example."),
        ),
        ("an oversized document", Answer::Oversized("b.example")),
    ];
    for (case, failure) in failures {
        unstuck(async {
            let world = World::new(vec![
                ("a.example", vec![bad(ErrorKind::Attestation, "rejected")]),
                ("b.example", vec![good("b")]),
                (FALLBACK_ROUTER, vec![good("fallback")]),
            ]);
            let atc = Atc::new([
                Answer::Router("a.example"),
                failure,
                Answer::Router("b.example"),
            ]);
            let transport = discovered(&world, &atc).await.unwrap();
            assert_eq!(transport.enclave().host(), FALLBACK_ROUTER, "{case}");
            assert_eq!(atc.excluded().len(), 2, "{case}");
            assert_eq!(world.given(), ["a.example"], "{case}");
            assert_eq!(world.asked(), ["a.example", FALLBACK_ROUTER], "{case}");
        })
        .await;
    }
}

#[tokio::test(start_paused = true)]
async fn a_document_of_exactly_the_limit_is_verified() {
    unstuck(async {
        let world = World::new(vec![("big.example", vec![good("big")])]);
        // The nonce, padded to the limit.
        let fetcher = |nonce: [u8; NONCE_SIZE], _: Vec<String>| async move {
            let mut document = nonce.to_vec();
            document.resize(fetch::MAX_DOCUMENT_BYTES, 0);
            Ok::<Candidate, BoxError>(("big.example".to_owned(), document))
        };
        let transport = discover(fetcher, world.enclave_for(), Arc::new(Recording::default()))
            .await
            .unwrap();
        assert_eq!(transport.enclave().host(), "big.example");
        assert_eq!(transport.last_success().name, "big");
    })
    .await
}

#[tokio::test(start_paused = true)]
async fn the_fallback_is_verified_with_its_retry_and_its_failure_is_the_error() {
    unstuck(async {
        // No router at all; the fallback needs its retry.
        let world = World::new(vec![(
            FALLBACK_ROUTER,
            vec![bad(ErrorKind::Network, "blip"), good("fallback")],
        )]);
        let atc = offering(&[]);
        let started = tokio::time::Instant::now();
        let transport = discovered(&world, &atc).await.unwrap();
        assert_eq!(transport.last_success().name, "fallback");
        assert_eq!(world.asked(), [FALLBACK_ROUTER]);
        assert_eq!(world.attempts(FALLBACK_ROUTER), 2);
        assert_eq!(started.elapsed(), Duration::from_secs(1));

        let world = World::new(vec![
            ("a.example", vec![bad(ErrorKind::Network, "a down")]),
            (
                FALLBACK_ROUTER,
                vec![
                    bad(ErrorKind::Network, "fallback unreachable"),
                    bad(ErrorKind::Attestation, "fallback rejected"),
                ],
            ),
        ]);
        let error = discovered(&world, &offering(&["a.example"]))
            .await
            .expect_err("nothing verifies");
        assert_eq!(error.to_string(), "attestation error: fallback rejected");
        let first = error.earlier_attempt().expect("the first attempt");
        assert_eq!(first.to_string(), "network error: fallback unreachable");
        assert!(first.earlier_attempt().is_none());
    })
    .await
}

#[tokio::test(start_paused = true)]
async fn the_fetches_share_thirty_seconds_and_the_fallback_is_outside_them() {
    unstuck(async {
        let slow = |seconds, answer| Answer::After(Duration::from_secs(seconds), Box::new(answer));
        let world = World::new(vec![
            ("a.example", vec![bad(ErrorKind::Attestation, "rejected")]),
            ("b.example", vec![good("b")]),
            (
                FALLBACK_ROUTER,
                vec![Step::After(
                    Duration::from_secs(20),
                    Ok(record("fallback", &tokio_clock(), HOUR)),
                )],
            ),
        ]);
        // The first fetch takes 20 seconds, and the second would need 15:
        // it is dropped after 10.
        let atc = Atc::new([
            slow(20, Answer::Router("a.example")),
            slow(15, Answer::Router("b.example")),
        ]);
        let started = tokio::time::Instant::now();
        let transport = discovered(&world, &atc).await.unwrap();
        assert_eq!(transport.last_success().name, "fallback");
        assert_eq!(world.asked(), ["a.example", FALLBACK_ROUTER]);
        assert_eq!(started.elapsed(), Duration::from_secs(30 + 20));
    })
    .await
}

#[tokio::test(start_paused = true)]
async fn a_fetch_that_never_answers_is_dropped_at_the_bound() {
    unstuck(async {
        let world = World::new(vec![(FALLBACK_ROUTER, vec![good("fallback")])]);
        let atc = Atc::new([Answer::Never]);
        let started = tokio::time::Instant::now();
        let transport = discovered(&world, &atc).await.unwrap();
        assert_eq!(transport.last_success().name, "fallback");
        assert_eq!(started.elapsed(), fetch::FETCH_TIMEOUT);
        assert_eq!(atc.nonces().len(), 1);
    })
    .await
}

#[tokio::test(start_paused = true)]
async fn no_candidate_is_fetched_after_the_budget() {
    unstuck(async {
        // The first candidate arrives at the very instant that the budget
        // ends, and is rejected: no other is fetched.
        let world = World::new(vec![
            ("a.example", vec![bad(ErrorKind::Attestation, "rejected")]),
            ("b.example", vec![good("b")]),
            (FALLBACK_ROUTER, vec![good("fallback")]),
        ]);
        let atc = Atc::new([
            Answer::After(DISCOVERY_BUDGET, Box::new(Answer::Router("a.example"))),
            Answer::Router("b.example"),
        ]);
        let transport = discovered(&world, &atc).await.unwrap();
        assert_eq!(transport.last_success().name, "fallback");
        assert_eq!(atc.nonces().len(), 1);

        // One that arrives just before it is verified.
        let world = World::new(vec![("a.example", vec![good("a")])]);
        let atc = Atc::new([Answer::After(
            DISCOVERY_BUDGET - Duration::from_millis(1),
            Box::new(Answer::Router("a.example")),
        )]);
        let transport = discovered(&world, &atc).await.unwrap();
        assert_eq!(transport.last_success().name, "a");
    })
    .await
}

/// A fetch's future that marks when it is dropped.
struct Marks(Arc<AtomicBool>);

impl Drop for Marks {
    fn drop(&mut self) {
        self.0.store(true, Ordering::SeqCst);
    }
}

#[tokio::test(start_paused = true)]
async fn dropping_discovery_drops_the_fetch_and_does_not_fall_back() {
    unstuck(async {
        let world = World::new(vec![(FALLBACK_ROUTER, vec![good("fallback")])]);
        let dropped = Arc::new(AtomicBool::new(false));
        let fetcher = {
            let dropped = Arc::clone(&dropped);
            move |_: [u8; NONCE_SIZE], _: Vec<String>| {
                let marks = Marks(Arc::clone(&dropped));
                async move {
                    let _marks = marks;
                    std::future::pending::<Result<Candidate, BoxError>>().await
                }
            }
        };
        {
            let discovery = discover(fetcher, world.enclave_for(), Arc::new(Recording::default()));
            tokio::pin!(discovery);
            let waited = tokio::time::timeout(Duration::from_secs(1), &mut discovery).await;
            assert!(waited.is_err());
            assert!(!dropped.load(Ordering::SeqCst));
        }
        assert!(dropped.load(Ordering::SeqCst));
        assert!(world.asked().is_empty());
        assert_eq!(world.attempts(FALLBACK_ROUTER), 0);
    })
    .await
}

#[tokio::test(start_paused = true)]
async fn dropping_discovery_keeps_nothing_and_the_next_one_starts_over() {
    unstuck(async {
        let gate = Arc::new(Notify::new());
        let world = World::new(vec![
            (
                FALLBACK_ROUTER,
                vec![Step::Gated(
                    Arc::clone(&gate),
                    Ok(record("held", &tokio_clock(), HOUR)),
                )],
            ),
            ("a.example", vec![good("again")]),
        ]);
        {
            let atc = offering(&[]);
            let discovery = discovered(&world, &atc);
            tokio::pin!(discovery);
            let waited = tokio::time::timeout(Duration::from_secs(1), &mut discovery).await;
            assert!(waited.is_err());
        }
        let transport = discovered(&world, &offering(&["a.example"])).await.unwrap();
        assert_eq!(transport.last_success().name, "again");
    })
    .await
}

// The client.

fn settings(timeout: Option<Duration>) -> Settings {
    Settings {
        mode: TransportMode::Tls,
        base_url: None,
        secret: None,
        timeout,
    }
}

#[tokio::test(start_paused = true)]
async fn the_client_is_bound_to_the_router_that_discovery_chose() {
    unstuck(async {
        let world = World::new(vec![
            ("a.example", vec![bad(ErrorKind::Network, "down")]),
            ("b.example:8443", vec![good("b")]),
        ]);
        let client = connect(
            offering(&["a.example", "b.example:8443"]).fetcher(),
            world.enclave_for(),
            Arc::new(Recording::default()),
            settings(None),
            Ok,
        )
        .await
        .unwrap();
        assert_eq!(client.enclave(), "b.example:8443");
        assert_eq!(client.base_url().as_str(), "https://b.example:8443/");
        assert_eq!(client.last_success().name, "b");
        assert_eq!(client.current_verification().unwrap().name, "b");
        assert_eq!(client.last_verification_attempt().unwrap().name, "b");
    })
    .await
}

#[tokio::test(start_paused = true)]
async fn through_a_proxy_the_requests_name_the_router_that_was_chosen() {
    unstuck(async {
        let world = World::new(vec![("b.example", vec![good("b")])]);
        let proxy = Url::parse("https://proxy.example.com/").unwrap();
        let client = connect(
            offering(&["b.example"]).fetcher(),
            world.enclave_for(),
            Arc::new(Recording::default()),
            Settings {
                mode: TransportMode::Ehbp,
                base_url: Some(proxy.clone()),
                ..settings(None)
            },
            Ok,
        )
        .await
        .unwrap();
        assert_eq!(client.enclave(), "b.example");
        assert_eq!(client.base_url(), &proxy);
    })
    .await
}

#[tokio::test(start_paused = true)]
async fn the_cache_secret_is_resolved_once_after_discovery_and_reaches_the_request_body() {
    unstuck(async {
        let world = World::new(vec![("a.example", vec![good("a")])]);
        let mode = Recording::default();
        let sent = Arc::clone(&mode.sent);
        let resolved = Arc::new(Mutex::new(Vec::new()));
        let log = Arc::clone(&resolved);
        let chosen = Arc::clone(&world);
        let client = connect(
            offering(&["a.example"]).fetcher(),
            world.enclave_for(),
            Arc::new(mode),
            settings(None),
            move |option| {
                // Discovery is over by now.
                log.lock()
                    .unwrap()
                    .push((option, chosen.attempts("a.example")));
                Ok(Some(Secret::new("resolved-scope")))
            },
        )
        .await
        .unwrap();
        assert_eq!(*resolved.lock().unwrap(), [(None, 1)]);

        let executor: Arc<dyn Execute> = Arc::new(client);
        let request = |path: &str| {
            RequestBuilder::new(
                Arc::clone(&executor),
                Method::POST,
                into_url(format!("https://a.example{path}")),
            )
            .body(r#"{"model":"m"}"#)
        };
        request("/v1/chat/completions").send().await.unwrap();
        request("/v1/embeddings").send().await.unwrap();
        assert_eq!(
            *sent.lock().unwrap(),
            [
                (
                    "a",
                    format!(r#"{{"model":"m",{}}}"#, cache_members("resolved-scope"))
                ),
                ("a", r#"{"model":"m"}"#.to_owned()),
            ]
        );
    })
    .await
}

#[tokio::test(start_paused = true)]
async fn no_secret_is_resolved_for_a_client_that_cannot_be_created() {
    unstuck(async {
        let world = World::new(vec![]);
        let resolved = Arc::new(Mutex::new(0));
        let count = Arc::clone(&resolved);
        let error = connect(
            offering(&["a.example"]).fetcher(),
            world.enclave_for(),
            Arc::new(Recording::default()),
            settings(None),
            move |secret| {
                *count.lock().unwrap() += 1;
                Ok(secret)
            },
        )
        .await
        .err()
        .expect("nothing verifies");
        assert_eq!(error.kind(), ErrorKind::Network);
        assert_eq!(*resolved.lock().unwrap(), 0);
    })
    .await
}

#[tokio::test(start_paused = true)]
async fn a_secret_that_cannot_be_resolved_fails_the_client_with_its_error() {
    unstuck(async {
        let world = World::new(vec![("a.example", vec![good("a")])]);
        let error = connect(
            offering(&["a.example"]).fetcher(),
            world.enclave_for(),
            Arc::new(Recording::default()),
            settings(None),
            |_| Err(Error::random(getrandom::Error::UNSUPPORTED)),
        )
        .await
        .err()
        .expect("the secret could not be resolved");
        assert_eq!(error.kind(), ErrorKind::Random);
        let source = std::error::Error::source(&error)
            .and_then(|source| source.downcast_ref::<getrandom::Error>());
        assert_eq!(source, Some(&getrandom::Error::UNSUPPORTED));
    })
    .await
}

#[tokio::test(start_paused = true)]
async fn the_timeout_bounds_discovery_and_the_fallback_together() {
    unstuck(async {
        let world = World::new(vec![(
            FALLBACK_ROUTER,
            vec![Step::After(
                Duration::from_secs(20),
                Ok(record("fallback", &tokio_clock(), HOUR)),
            )],
        )]);
        // Discovery spends its 30 seconds, and the fallback would take 20.
        let started = tokio::time::Instant::now();
        let error = connect(
            Atc::new([Answer::Never]).fetcher(),
            world.enclave_for(),
            Arc::new(Recording::default()),
            settings(Some(Duration::from_secs(40))),
            Ok,
        )
        .await
        .err()
        .expect("out of time");
        assert_eq!(error.kind(), ErrorKind::Network);
        assert!(error.is_timeout());
        assert_eq!(started.elapsed(), Duration::from_secs(40));
    })
    .await
}

// The options and the secret of the router client.

mod options {
    use super::*;
    use crate::RouterHttpClient;
    use crate::internal::cachesecret;
    use crate::verifier::Policy;

    #[test]
    fn options_that_pass_every_check_describe_the_fallback_router_and_the_client() {
        let (fallback, settings) = RouterHttpClient::builder().prepare().unwrap();
        assert_eq!(fallback.host(), FALLBACK_ROUTER);
        assert_eq!(settings.mode, TransportMode::Tls);
        assert!(settings.base_url.is_none() && settings.secret.is_none());
        assert!(settings.timeout.is_none());

        let day = Duration::from_secs(24 * 60 * 60);
        let (fallback, settings) = RouterHttpClient::builder()
            .transport(crate::Transport::Ehbp {
                proxy_url: Some("https://proxy.example.com/tinfoil".into()),
            })
            .policy(Policy {
                freshness_max_age: day,
                ..Policy::default()
            })
            .verification_check(|_| Ok(()))
            .user_cache_secret("opaque")
            .timeout(Duration::from_secs(5))
            .prepare()
            .unwrap();
        // The verifier of the fallback, which is the one for every router,
        // applies the policy.
        assert_eq!(fallback.verifier().freshness_max_age(), day);
        assert!(fallback.verification_check().is_some());
        assert_eq!(settings.mode, TransportMode::Ehbp);
        assert_eq!(
            settings.base_url.as_ref().map(Url::as_str),
            Some("https://proxy.example.com/tinfoil/")
        );
        assert_eq!(settings.secret.as_ref().map(Secret::expose), Some("opaque"));
        assert_eq!(settings.timeout, Some(Duration::from_secs(5)));
    }

    #[test]
    fn the_checks_run_in_the_documented_order() {
        let unbounded = || Policy {
            freshness_max_age: Duration::MAX,
            ..Policy::default()
        };
        let refusal = |builder: crate::RouterHttpClientBuilder| {
            let error = builder.prepare().err().expect("refused");
            assert_eq!(error.kind(), ErrorKind::Configuration);
            error.to_string()
        };
        let all_wrong = || {
            RouterHttpClient::builder()
                .policy(unbounded())
                .timeout(Duration::ZERO)
        };
        let message = refusal(all_wrong().transport(crate::Transport::Ehbp {
            proxy_url: Some("ftp://proxy.example/".into()),
        }));
        assert!(message.contains("invalid proxy URL"), "{message}");
        let message = refusal(all_wrong());
        assert!(message.contains("timeout is zero"), "{message}");
        let message = refusal(RouterHttpClient::builder().policy(unbounded()));
        assert!(message.contains("out of range"), "{message}");
    }

    #[tokio::test(start_paused = true)]
    async fn a_client_that_fails_after_discovery_resolves_no_secret() {
        unstuck(async {
            let world = World::new(vec![("a.example", vec![good("a")])]);
            let resolved = Arc::new(Mutex::new(0));
            let count = Arc::clone(&resolved);
            // A pinned client cannot take a proxy: the client is refused
            // once its router is known.
            let error = connect(
                offering(&["a.example"]).fetcher(),
                world.enclave_for(),
                Arc::new(Recording::default()),
                Settings {
                    base_url: Some(Url::parse("https://proxy.example.com/").unwrap()),
                    ..settings(None)
                },
                move |option| {
                    *count.lock().unwrap() += 1;
                    cachesecret::resolve(option)
                },
            )
            .await
            .err()
            .expect("no client");
            assert_eq!(error.kind(), ErrorKind::Configuration);
            // The router was discovered and verified, and no secret was
            // resolved.
            assert_eq!(world.attempts("a.example"), 1);
            assert_eq!(*resolved.lock().unwrap(), 0);
        })
        .await
    }

    /// A router client made with the crate's resolver and `option`, and
    /// the body that it sent for `body`.
    async fn sent_by_a_router_client(option: Option<&str>, body: &str) -> String {
        let world = World::new(vec![("a.example", vec![good("a")])]);
        let mode = Recording::default();
        let sent = Arc::clone(&mode.sent);
        let client = connect(
            offering(&["a.example"]).fetcher(),
            world.enclave_for(),
            Arc::new(mode),
            Settings {
                secret: option.map(Secret::new),
                ..settings(None)
            },
            cachesecret::resolve,
        )
        .await
        .unwrap();
        let executor: Arc<dyn Execute> = Arc::new(client);
        let url = "https://a.example/v1/chat/completions";
        RequestBuilder::new(executor, Method::POST, into_url(url))
            .body(body.to_owned())
            .send()
            .await
            .unwrap();
        sent.lock().unwrap()[0].1.clone()
    }

    #[tokio::test(start_paused = true)]
    async fn router_clients_without_the_option_share_the_secret_of_the_process() {
        unstuck(async {
            let body = r#"{"model":"m","n":1}"#;
            let first = sent_by_a_router_client(None, body).await;
            let second = sent_by_a_router_client(None, body).await;
            // The messages never print the generated secret.
            assert!(first == second, "two router clients sent different secrets");
            let secret = cachesecret::resolve(None).unwrap().unwrap();
            let expected = format!(
                r#"{{"model":"m","n":1,{}}}"#,
                cache_members(secret.expose())
            );
            assert!(
                first == expected,
                "the body is not the original with the members of the process secret"
            );
            assert!(!first.contains(secret.expose()));
            assert_eq!(secret.expose().len(), 64);
        })
        .await
    }

    #[tokio::test(start_paused = true)]
    async fn the_option_and_then_the_body_win_over_the_secret_of_the_process() {
        unstuck(async {
            let from_option = sent_by_a_router_client(Some("from-option"), "{}").await;
            assert_eq!(from_option, format!("{{{}}}", cache_members("from-option")));

            // A non-empty string in the body wins over the option and over
            // the secret of the process, and is not sent.
            let body = r#"{ "user_cache_secret" : "from-body", "model":"m" }"#;
            let from_body = format!(r#"{{"model":"m",{}}}"#, cache_members("from-body"));
            for option in [Some("from-option"), None] {
                assert_eq!(sent_by_a_router_client(option, body).await, from_body);
            }
            // A member that repeats is written once, and an empty one is no
            // secret.
            let repeated = r#"{"user_cache_secret":"","user_cache_secret":""}"#;
            let secret = cachesecret::resolve(None).unwrap().unwrap();
            assert!(
                sent_by_a_router_client(None, repeated).await
                    == format!("{{{}}}", cache_members(secret.expose())),
                "the body does not carry the members of the process secret once"
            );
        })
        .await
    }
}

#[tokio::test(start_paused = true)]
async fn each_candidate_that_discovery_verifies_is_told_with_its_own_host() {
    unstuck(async {
        let world = World::new(vec![
            (
                "forged.example",
                vec![bad(ErrorKind::Attestation, "rejected")],
            ),
            (
                "odd.example",
                vec![bad(ErrorKind::Configuration, "unusable")],
            ),
            (FALLBACK_ROUTER, vec![good("fallback")]),
        ]);
        let (notify, log) = observer();
        let enclave_for = {
            let enclave_for = world.enclave_for();
            move |host: &str| enclave_for(host).map(|enclave| enclave.notifying(notify.clone()))
        };
        let atc = Atc::new([
            Answer::Router("forged.example"),
            Answer::Stale("stale.example"),
            Answer::Router("odd.example"),
            Answer::Router("not a host"),
        ]);
        let transport = discover(atc.fetcher(), enclave_for, Arc::new(Recording::default()))
            .await
            .unwrap();
        // The rejected candidates and the fallback, each once and with its
        // own host; a failed fetch is not told; the last verification is
        // the chosen router's.
        assert_eq!(
            *log.lock().unwrap(),
            [
                (
                    "forged.example".to_owned(),
                    Err("attestation error: rejected".to_owned())
                ),
                (
                    "stale.example".to_owned(),
                    Err("attestation error: the document answers another nonce".to_owned())
                ),
                (
                    "odd.example".to_owned(),
                    Err("configuration error: unusable".to_owned())
                ),
                (FALLBACK_ROUTER.to_owned(), Ok("fallback")),
            ]
        );
        assert_eq!(transport.enclave().host(), FALLBACK_ROUTER);
        assert_eq!(
            transport.last_verification_attempt().unwrap().name,
            "fallback"
        );
        assert_eq!(transport.current_verification().unwrap().name, "fallback");
    })
    .await
}

/// The TLS settings of the router fetch, against a local TLS server.
mod tls_policy {
    use super::*;
    use crate::internal::transport::tls::testing::made::{KEY_A, LEAF_A};
    use crate::internal::transport::tls::testing::{
        Handler, Protocols, Server, full, refused_certificate, roots, serve,
    };

    /// A server that answers as the router endpoint does.
    async fn router_endpoint(protocols: Protocols) -> Arc<Server> {
        let handler: Handler = Arc::new(|_| {
            Box::pin(async {
                hyper::Response::builder()
                    .header(ROUTER_HOST_HEADER, "router.example.com")
                    .body(full("document"))
                    .unwrap()
            })
        });
        serve(&LEAF_A, &KEY_A, protocols, handler).await
    }

    fn endpoint_url(server: &Server) -> Url {
        let base = Url::parse(&format!("https://127.0.0.1:{}/", server.port)).unwrap();
        attestation_url(&base, &crate::verifier::random_nonce().unwrap(), &[])
    }

    #[tokio::test]
    async fn a_router_fetch_offers_the_provider_defaults_and_agrees_on_x25519mlkem768() {
        let server = router_endpoint(Protocols::Both).await;
        // The configuration of the router endpoint's client, with the
        // tests' authority in place of the compiled-in roots.
        let client = fetch::tls_builder_with(roots())
            .unwrap()
            .no_proxy()
            .build()
            .unwrap();
        let candidate = fetch_through(&client, endpoint_url(&server)).await.unwrap();
        assert_eq!(
            candidate,
            ("router.example.com".to_owned(), b"document".to_vec())
        );
        assert_eq!(server.versions(), [Some(rustls::ProtocolVersion::TLSv1_3)]);
        assert_eq!(server.groups(), [Some(rustls::NamedGroup::X25519MLKEM768)]);
        server.assert_offered_the_defaults();
    }

    #[tokio::test]
    async fn a_router_endpoint_without_tls_1_3_or_a_hybrid_group_is_reached() {
        for protocols in [Protocols::BothOverTls12, Protocols::BothWithClassicalGroups] {
            let server = router_endpoint(protocols).await;
            // The configuration of the router endpoint's client, with the
            // tests' authority in place of the compiled-in roots: the
            // candidate arrives.
            let client = fetch::tls_builder_with(roots())
                .unwrap()
                .no_proxy()
                .build()
                .unwrap();
            let candidate = fetch_through(&client, endpoint_url(&server)).await.unwrap();
            assert_eq!(candidate.0, "router.example.com", "{protocols:?}");

            // The production clients of the router endpoint and of a
            // relay get as far as the certificate, which their roots do
            // not accept: the version and the group were agreed on.
            let url = endpoint_url(&server);
            let client = fetch::plain_client_for(&url).unwrap();
            let error = fetch_through(&client, url.clone()).await.unwrap_err();
            assert_eq!(error.kind(), ErrorKind::Network, "{protocols:?}");
            assert!(refused_certificate(&error), "{protocols:?}: {error:?}");

            let error = relayed(url).await.unwrap_err();
            assert_eq!(error.kind(), ErrorKind::Network, "{protocols:?}");
            assert!(refused_certificate(&error), "{protocols:?}: {error:?}");

            assert_eq!(server.seen().len(), 1, "{protocols:?}");
            server.assert_offered_the_defaults();
        }
    }
}
