//! The whole gateway client on evidence that a test can build: replicas
//! that verify from a table and answer from a script, and a gateway whose
//! selections a test dictates, under Tokio's paused time.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use reqwest::header::{AUTHORIZATION, CONTENT_TYPE, HeaderMap, HeaderValue};
use reqwest::{Method, Request, Response, StatusCode, Url};
use tokio::sync::Notify as Gate;

use super::catalog::CatalogEntry;
use super::selection::Selected;
use super::*;
use crate::internal::Clock;
use crate::internal::enclave::{Enclave, Source as EvidenceSource, VerifyDocument};
use crate::internal::fetch::lower_hex;
use crate::internal::testing::{Record, record, tokio_clock};
use crate::internal::transport::base_url::authority_url;

#[path = "end_to_end_tests.rs"]
mod end_to_end;

const HOUR: Duration = Duration::from_secs(3600);
const MODEL: &str = "test-model";
const PROJECT: &str = "tinfoil-inference/test-model";
const FILES: &str = "https://gateway.example/v1/files";
const CHAT: &str = "https://gateway.example/v1/chat/completions";

/// One request as a replica received it.
#[derive(Clone, Debug)]
struct Sent {
    /// The replica whose keys the request was sent under.
    replica: &'static str,
    url: Url,
    headers: HeaderMap,
    /// The body, when it is held in memory.
    body: Option<Vec<u8>>,
}

impl Sent {
    fn header(&self, name: &str) -> Option<&str> {
        self.headers.get(name).map(|value| value.to_str().unwrap())
    }
}

/// One selection that the gateway was asked for.
#[derive(Clone, Debug, PartialEq)]
struct Asked {
    model: String,
    authorization: Option<String>,
    hints: Option<String>,
    exclude: Vec<String>,
}

/// What the gateway and its replicas did, and how they behave.
#[derive(Default)]
struct World {
    /// The labels that the gateway answers its selections with: the nth
    /// with the nth, and every later one with the last.
    answers: Vec<&'static str>,
    /// The project that the gateway names with a selection.
    project: Option<String>,
    /// The projects that the gateway names with its selections instead,
    /// when there are any: the nth with the nth, and every later one with
    /// the last.
    projects: Vec<&'static str>,
    /// The projects whose replicas fail verification.
    refused: Vec<&'static str>,
    /// The failure of every selection, when there is one.
    unselectable: Option<Error>,
    selections: Vec<Asked>,
    nonces: Vec<[u8; NONCE_SIZE]>,
    /// The replicas whose verification fails, and how.
    broken: HashMap<&'static str, Error>,
    /// A replica whose fetched verification waits for this gate.
    gated: Option<(&'static str, Arc<Gate>)>,
    /// The replicas that were verified from a document that the client
    /// fetched, and from the document of a selection, in order.
    fetched: Vec<&'static str>,
    given: Vec<&'static str>,
    sent: Vec<Sent>,
    /// The requests that went to the gateway as they were.
    listed: Vec<(Method, Url, HeaderMap)>,
    /// What the observer was told: the label, and whether the attempt
    /// passed.
    told: Vec<(String, bool)>,
}

type Reply = Arc<dyn Fn(&Sent) -> Option<Response> + Send + Sync>;

/// A gateway client over a [`World`].
struct Fake {
    client: Arc<GatewayClient<Record>>,
    world: Arc<Mutex<World>>,
    /// What a replica answers; `None` from it, or without it, is a `204`.
    reply: Arc<Mutex<Option<Reply>>>,
    /// The caller's catalog, for a client that has one.
    catalog: Arc<Mutex<Arc<Catalog>>>,
}

fn leaked(text: &str) -> &'static str {
    Box::leak(text.to_owned().into_boxed_str())
}

fn response(status: u16, headers: &[(&'static str, &str)], body: &'static str) -> Response {
    let mut builder = http::Response::builder().status(status);
    for (name, value) in headers {
        builder = builder.header(*name, *value);
    }
    Response::from(builder.body(reqwest::Body::from(body)).unwrap())
}

/// The `412` that redirects a request to `label`.
fn redirect(label: &str) -> Response {
    response(412, &[("x-tinfoil-seal", label)], "")
}

/// The document that the gateway serves for `label` and `nonce`.
fn document_of(label: &str, nonce: &[u8; NONCE_SIZE]) -> Vec<u8> {
    format!("{label}:{}", lower_hex(nonce)).into_bytes()
}

struct Scripted {
    world: Arc<Mutex<World>>,
    reply: Arc<Mutex<Option<Reply>>>,
}

impl Mode<Record> for Scripted {
    fn validate_request(&self, request: &Request) -> Result<(), Error> {
        check_request(request)
    }

    fn bind(&self, evidence: &Record) -> Result<Arc<dyn RoundTrip>, Error> {
        Ok(Arc::new(Binding {
            replica: evidence.name,
            world: Arc::clone(&self.world),
            reply: Arc::clone(&self.reply),
        }))
    }
}

struct Binding {
    replica: &'static str,
    world: Arc<Mutex<World>>,
    reply: Arc<Mutex<Option<Reply>>>,
}

impl RoundTrip for Binding {
    fn round_trip(&self, request: Request) -> BoxFuture<Result<Response, Failure>> {
        let sent = Sent {
            replica: self.replica,
            url: request.url().clone(),
            headers: request.headers().clone(),
            body: request
                .body()
                .and_then(reqwest::Body::as_bytes)
                .map(<[u8]>::to_vec),
        };
        self.world.lock().unwrap().sent.push(sent.clone());
        let reply = self.reply.lock().unwrap().clone();
        let response = reply
            .and_then(|reply| reply(&sent))
            .unwrap_or_else(|| response(204, &[], ""));
        Box::pin(std::future::ready(Ok(response)))
    }
}

/// The carrier of the requests that go to the gateway as they are.
struct Listing(Arc<Mutex<World>>);

impl RoundTrip for Listing {
    fn round_trip(&self, request: Request) -> BoxFuture<Result<Response, Failure>> {
        self.0.lock().unwrap().listed.push((
            request.method().clone(),
            request.url().clone(),
            request.headers().clone(),
        ));
        let listed = response(
            200,
            &[("x-gateway", "yes")],
            r#"{"object":"list","data":[]}"#,
        );
        Box::pin(std::future::ready(Ok(listed)))
    }
}

/// Replicas that verify unless the world says that they are broken.
fn enclaves(world: &Arc<Mutex<World>>, clock: &Clock) -> EnclaveFor<Record> {
    let (world, clock) = (Arc::clone(world), clock.clone());
    Arc::new(move |key: &ReplicaKey, notify: Notify<Record>| {
        // The clients' enclaves refuse a label that is no host.
        authority_url(&key.label)?;
        let name = leaked(&key.label);
        let verdict = {
            let (world, clock) = (Arc::clone(&world), clock.clone());
            let reference = key.reference.clone();
            move || {
                let world = world.lock().unwrap();
                if world.refused.contains(&reference.as_str()) {
                    return Err(Error::attestation("the replica runs another project"));
                }
                match world.broken.get(name) {
                    Some(failure) => Err(failure.clone()),
                    None => Ok(record(name, &clock, HOUR)),
                }
            }
        };
        let source: EvidenceSource<Record> = {
            let (world, verdict) = (Arc::clone(&world), verdict.clone());
            Arc::new(move || {
                let gate = {
                    let mut world = world.lock().unwrap();
                    world.fetched.push(name);
                    world
                        .gated
                        .clone()
                        .filter(|(gated, _)| *gated == name)
                        .map(|(_, gate)| gate)
                };
                let verdict = verdict.clone();
                Box::pin(async move {
                    if let Some(gate) = gate {
                        gate.notified().await;
                    }
                    verdict()
                })
            })
        };
        let documents: VerifyDocument<Record> = {
            let world = Arc::clone(&world);
            Arc::new(move |document, nonce| {
                world.lock().unwrap().given.push(name);
                if document != document_of(name, nonce) {
                    return Err(Error::attestation("the document answers another nonce"));
                }
                verdict()
            })
        };
        Ok(
            Enclave::from_source(&key.label, source, None, clock.clone())
                .verifying_documents(documents)
                .notifying(notify),
        )
    })
}

impl Fake {
    /// A client of a gateway that selects replicas, answering with
    /// `answers`, with `pins`.
    fn selecting(answers: &[&'static str], pins: &[(&str, &str)]) -> Self {
        Self::new(false, answers, pins)
    }

    /// A client with a catalog that lists `hosts` for [`MODEL`].
    fn listing(hosts: &[&str], pins: &[(&str, &str)]) -> Self {
        let fake = Self::new(true, &[], pins);
        fake.list(Some(PROJECT), hosts);
        fake
    }

    fn new(cataloged: bool, answers: &[&'static str], pins: &[(&str, &str)]) -> Self {
        let clock = tokio_clock();
        let world = Arc::new(Mutex::new(World {
            answers: answers.to_vec(),
            project: Some(PROJECT.to_owned()),
            ..World::default()
        }));
        let reply = Arc::new(Mutex::new(None));
        let catalog = Arc::new(Mutex::new(Arc::new(Catalog::new())));
        let source = if cataloged {
            let catalog = Arc::clone(&catalog);
            Source::Catalog(Arc::new(move || Arc::clone(&catalog.lock().unwrap())))
        } else {
            let world = Arc::clone(&world);
            Source::Gateway(Arc::new(move |selection: Selection| -> BoxFuture<_> {
                let mut world = world.lock().unwrap();
                world.selections.push(Asked {
                    model: selection.model,
                    authorization: selection.authorization.as_ref().map(|v| text(Some(v))),
                    hints: selection.hints.as_ref().map(|v| text(Some(v))),
                    exclude: selection.exclude,
                });
                world.nonces.push(selection.nonce);
                let nth = world.selections.len().min(world.answers.len());
                let label = world.answers[nth - 1];
                let project = match world.selections.len().min(world.projects.len()) {
                    0 => world.project.clone(),
                    nth => Some(world.projects[nth - 1].to_owned()),
                };
                let selected = match &world.unselectable {
                    Some(failure) => Err(failure.clone().into()),
                    None => Ok(Selected {
                        label: label.to_owned(),
                        entry: CatalogEntry {
                            project,
                            hosts: vec![label.to_owned()],
                        },
                        document: document_of(label, &selection.nonce),
                    }),
                };
                Box::pin(std::future::ready(selected))
            }))
        };
        let observer: Notify<Record> = {
            let world = Arc::clone(&world);
            Arc::new(move |label: &str, outcome: Result<&Record, &Error>| {
                let told = (label.to_owned(), outcome.is_ok());
                world.lock().unwrap().told.push(told);
            })
        };
        let pins = pins
            .iter()
            .map(|(model, project)| ((*model).to_owned(), (*project).to_owned()));
        let config = Config {
            gateway_url: Url::parse("https://gateway.example/").unwrap(),
            source,
            pins: Pins::new(pins).unwrap(),
            enclave_for: enclaves(&world, &clock),
            observer: Some(observer),
            mode: Arc::new(Scripted {
                world: Arc::clone(&world),
                reply: Arc::clone(&reply),
            }),
            secret: Some(Secret::new("test-secret")),
            plain: Arc::new(Listing(Arc::clone(&world))),
        };
        Self {
            client: Arc::new(GatewayClient::new(config, None).unwrap()),
            world,
            reply,
            catalog,
        }
    }

    /// Makes the catalog list `hosts` under `project` for [`MODEL`].
    fn list(&self, project: Option<&str>, hosts: &[&str]) {
        let entry = CatalogEntry {
            project: project.map(str::to_owned),
            hosts: hosts.iter().map(|host| (*host).to_owned()).collect(),
        };
        *self.catalog.lock().unwrap() = Arc::new(Catalog::from([(MODEL.to_owned(), entry)]));
    }

    fn reply(&self, reply: impl Fn(&Sent) -> Option<Response> + Send + Sync + 'static) {
        *self.reply.lock().unwrap() = Some(Arc::new(reply));
    }

    fn breaks(&self, label: &'static str, failure: Error) {
        self.world.lock().unwrap().broken.insert(label, failure);
    }

    fn world<T>(&self, read: impl FnOnce(&World) -> T) -> T {
        read(&self.world.lock().unwrap())
    }

    /// The replicas that requests were sent under, in order.
    fn sealed_to(&self) -> Vec<&'static str> {
        self.world(|world| world.sent.iter().map(|sent| sent.replica).collect())
    }

    async fn send(&self, request: Request) -> Result<Response, Error> {
        self.client.execute(request).await
    }

    /// Sends a request for [`MODEL`] without a body, with the credential
    /// and the cache hints, and returns the replica that it reached last.
    async fn request(&self, authorization: &str, hints: &str) -> Result<&'static str, Error> {
        self.send(files(MODEL, authorization, hints)).await?;
        Ok(self.world(|world| world.sent.last().expect("a request").replica))
    }
}

/// A `GET` for `model` with the credential and the cache hints.
fn files(model: &str, authorization: &str, hints: &str) -> Request {
    let mut request = Request::new(Method::GET, Url::parse(FILES).unwrap());
    let headers = request.headers_mut();
    headers.insert(MODEL_HEADER, HeaderValue::from_str(model).unwrap());
    if !authorization.is_empty() {
        headers.insert(AUTHORIZATION, HeaderValue::from_str(authorization).unwrap());
    }
    if !hints.is_empty() {
        headers.insert(CACHE_HINTS_HEADER, HeaderValue::from_str(hints).unwrap());
    }
    request
}

/// A JSON `POST` to `url`.
fn json(url: &str, body: impl Into<reqwest::Body>) -> Request {
    let mut request = Request::new(Method::POST, Url::parse(url).unwrap());
    request
        .headers_mut()
        .insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
    *request.body_mut() = Some(body.into());
    request
}

fn asked(authorization: Option<&str>, hints: Option<&str>, exclude: &[&str]) -> Asked {
    Asked {
        model: MODEL.to_owned(),
        authorization: authorization.map(str::to_owned),
        hints: hints.map(str::to_owned),
        exclude: exclude.iter().map(|label| (*label).to_owned()).collect(),
    }
}

#[tokio::test(start_paused = true)]
async fn the_gateway_selects_the_replica_of_a_request_that_the_client_remembers_none_for() {
    let fake = Fake::selecting(&["first", "second", "third"], &[]);
    assert_eq!(
        fake.request("Bearer one", "v=1; p=a; n=10").await.unwrap(),
        "first"
    );
    assert_eq!(
        fake.world(|world| world.selections.clone()),
        [asked(Some("Bearer one"), Some("v=1; p=a; n=10"), &[])],
        "the gateway is asked with what it routes a request by"
    );
    assert_eq!(fake.world(|world| world.given.clone()), ["first"]);
    assert_eq!(
        fake.world(|world| world.fetched.clone()),
        [""; 0],
        "the replica is verified from the document that came with its label"
    );
    let sent = fake.world(|world| world.sent[0].clone());
    assert_eq!(sent.header("x-tinfoil-seal"), Some("first"));
    assert_eq!(sent.header("expect"), None);
    assert_eq!(sent.header("tinfoil-sdk"), Some(sdkinfo::NAME));
    assert_eq!(sent.header("tinfoil-sdk-version"), Some(sdkinfo::VERSION));

    // The same hints with another size, as on a later turn, and under any
    // credential, are the same key.
    for (authorization, hints) in [
        ("Bearer one", "v=1; p=a; n=4096"),
        ("Bearer two", "v=1; p=a; n=10"),
        ("", "v=1; p=a"),
    ] {
        assert_eq!(fake.request(authorization, hints).await.unwrap(), "first");
    }
    assert_eq!(
        fake.world(|world| world.selections.len()),
        1,
        "a request whose replica the client remembers asks for no other"
    );

    // Other hints, and no hints, are each a key of their own.
    assert_eq!(
        fake.request("Bearer one", "v=1; p=b; n=10").await.unwrap(),
        "second"
    );
    assert_eq!(fake.request("Bearer one", "").await.unwrap(), "third");
    assert_eq!(
        fake.world(|world| world.selections[1..].to_vec()),
        [
            asked(Some("Bearer one"), Some("v=1; p=b; n=10"), &[]),
            asked(Some("Bearer one"), None, &[]),
        ]
    );
    for (hints, remembered) in [
        ("v=1; p=a; n=11", "first"),
        ("v=1; p=b; n=11", "second"),
        ("", "third"),
    ] {
        assert_eq!(fake.request("Bearer two", hints).await.unwrap(), remembered);
    }
    // A verification that no request started is that of the model alone.
    let verified = fake.client.ensure_verified(MODEL).await.unwrap();
    assert_eq!(verified.name, "third");
    assert_eq!(fake.world(|world| world.selections.len()), 3);
    let nonces = fake.world(|world| world.nonces.clone());
    assert!(nonces[0] != nonces[1] && nonces[1] != nonces[2] && nonces[0] != [0u8; NONCE_SIZE]);
    assert_eq!(
        fake.world(|world| world.given.clone()),
        ["first", "second", "third"],
        "each replica is verified once"
    );

    let fresh = Fake::selecting(&["first"], &[]);
    fresh.client.ensure_verified(MODEL).await.unwrap();
    assert_eq!(
        fresh.world(|world| world.selections.clone()),
        [asked(None, None, &[])],
        "without a request there is no credential and there are no hints to ask with"
    );
    assert_eq!(fresh.request("Bearer one", "").await.unwrap(), "first");
    assert_eq!(fresh.world(|world| world.selections.len()), 1);

    // The hints are cut before their last member, and nowhere else.
    let cut = Fake::selecting(&["first", "second"], &[]);
    assert_eq!(cut.request("", "a; n=1; b; n=10").await.unwrap(), "first");
    assert_eq!(cut.request("", "a; n=1; b; n=99").await.unwrap(), "first");
    assert_eq!(cut.request("", "a; n=2; b; n=10").await.unwrap(), "second");
}

#[tokio::test(start_paused = true)]
async fn a_selected_replica_that_fails_verification_is_excluded_from_the_next() {
    let fake = Fake::selecting(&["bad", "worse", "good"], &[]);
    fake.breaks("bad", Error::attestation("the document is rejected"));
    fake.breaks("worse", Error::attestation("the document is rejected"));
    assert_eq!(fake.request("Bearer one", "").await.unwrap(), "good");
    assert_eq!(
        fake.world(|world| world.selections.clone()),
        [
            asked(Some("Bearer one"), None, &[]),
            asked(Some("Bearer one"), None, &["bad"]),
            asked(Some("Bearer one"), None, &["bad", "worse"]),
        ]
    );
    let nonces = fake.world(|world| world.nonces.clone());
    assert!(nonces[0] != nonces[1] && nonces[1] != nonces[2] && nonces[0] != nonces[2]);
    assert_eq!(
        fake.sealed_to(),
        ["good"],
        "nothing is sent to a replica that failed verification"
    );
    for entry in fake.client.replicas() {
        let passed = entry.key.label == "good";
        assert_eq!(entry.current.is_some(), passed, "{}", entry.key.label);
        assert_eq!(entry.last_attempt.is_ok(), passed, "{}", entry.key.label);
    }
    let tried: Vec<String> = fake
        .client
        .replicas()
        .into_iter()
        .map(|entry| entry.key.label)
        .collect();
    assert_eq!(
        tried,
        ["bad", "good", "worse"],
        "a replica that failed has an entry too"
    );
    assert_eq!(
        fake.world(|world| world.told.clone()),
        [
            ("bad".to_owned(), false),
            ("worse".to_owned(), false),
            ("good".to_owned(), true)
        ]
    );

    let never = Fake::selecting(&["bad"], &[]);
    never.breaks("bad", Error::attestation("the document is rejected"));
    let error = never.request("", "").await.unwrap_err();
    assert_eq!(error.kind(), ErrorKind::Attestation);
    assert_eq!(
        error.to_string(),
        "attestation error: verifying the replica \"bad\" that the gateway selected: the \
         document is rejected"
    );
    assert_eq!(
        never.world(|world| world.selections.len()),
        MAX_SELECTIONS,
        "the gateway is asked a bounded number of times"
    );
    assert!(never.sealed_to().is_empty());
    let tried = never.client.replicas();
    assert_eq!(tried.len(), 1);
    assert!(tried[0].current.is_none());
    assert_eq!(
        tried[0].last_attempt.as_ref().unwrap_err().kind(),
        ErrorKind::Attestation
    );
}

#[tokio::test(start_paused = true)]
async fn a_selection_that_fails_fails_the_request() {
    let unsendable = Fake::selecting(&["first"], &[]);
    unsendable.world.lock().unwrap().unselectable =
        Some(Error::configuration("the model cannot be sent"));
    let error = unsendable.request("Bearer one", "").await.unwrap_err();
    assert_eq!(error.kind(), ErrorKind::Configuration);
    assert_eq!(unsendable.world(|world| world.selections.len()), 1);

    let unreachable = Fake::selecting(&["first"], &[]);
    unreachable.world.lock().unwrap().unselectable = Some(Error::network("no route"));
    let error = unreachable.request("Bearer one", "").await.unwrap_err();
    assert_eq!(error.kind(), ErrorKind::Network);
    assert!(unreachable.sealed_to().is_empty());

    // A label that is no host cannot be an enclave: nothing is retried.
    let unusable = Fake::selecting(&["not/a/host"], &[]);
    let error = unusable.request("Bearer one", "").await.unwrap_err();
    assert_eq!(error.kind(), ErrorKind::Configuration);
    assert_eq!(unusable.world(|world| world.selections.len()), 1);
}

#[tokio::test(start_paused = true)]
async fn a_seal_redirect_is_followed_and_replaces_the_replica_that_the_client_remembers() {
    let fake = Fake::selecting(&["first", "third"], &[]);
    fake.reply(|sent| (sent.replica == "first").then(|| redirect("second")));
    let body = r#"{"model":"test-model","prompt_cache_key":"k","messages":[]}"#;
    let mut request = json(CHAT, body);
    request
        .headers_mut()
        .insert(AUTHORIZATION, HeaderValue::from_static("Bearer one"));
    let response = fake.send(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::NO_CONTENT);
    assert_eq!(
        fake.sealed_to(),
        ["first", "second"],
        "the request is sealed again to the replica that the gateway names"
    );
    assert_eq!(
        fake.world(|world| world.fetched.clone()),
        ["second"],
        "the named replica's document is fetched and verified once"
    );
    let (first, second) = fake.world(|world| (world.sent[0].clone(), world.sent[1].clone()));
    assert_eq!(first.header("x-tinfoil-seal"), Some("first"));
    assert_eq!(second.header("x-tinfoil-seal"), Some("second"));
    assert_eq!(first.url.as_str(), CHAT);
    assert_eq!(
        second.url, first.url,
        "a seal redirect retries the same URL"
    );
    assert_eq!(second.body, first.body, "with the identical shaped body");
    let shaped = String::from_utf8(second.body.clone().unwrap()).unwrap();
    assert!(shaped.contains(r#""cache_salt":""#), "{shaped}");
    let hints = second.header("x-tinfoil-cache-hints").unwrap().to_owned();
    assert_eq!(first.header("x-tinfoil-cache-hints"), Some(hints.as_str()));
    assert_eq!(second.header("x-tinfoil-model"), Some(MODEL));

    *fake.reply.lock().unwrap() = None;
    let later = format!("{}; n=9999", hints.split_once("; n=").unwrap().0);
    for hints in [hints.as_str(), later.as_str()] {
        assert_eq!(
            fake.request("Bearer one", hints).await.unwrap(),
            "second",
            "the request's key stays on the replica that it was moved to"
        );
    }
    assert_eq!(
        fake.world(|world| world.selections.len()),
        1,
        "the replica that a redirect names needs no selection"
    );
    assert_eq!(fake.world(|world| world.fetched.clone()), ["second"]);
    assert_eq!(
        fake.request("Bearer one", "other hints").await.unwrap(),
        "third",
        "another key asks the gateway"
    );
}

#[tokio::test(start_paused = true)]
async fn a_redirect_to_a_replica_that_fails_verification_fails_the_request() {
    let fake = Fake::selecting(&["first"], &[]);
    fake.reply(|sent| (sent.replica == "first").then(|| redirect("second")));
    fake.breaks("second", Error::attestation("the document is rejected"));
    let error = fake.request("Bearer one", "hints").await.unwrap_err();
    assert_eq!(error.kind(), ErrorKind::Attestation);
    assert!(
        error
            .to_string()
            .contains("following the gateway's route to the replica \"second\""),
        "{error}"
    );
    assert_eq!(fake.sealed_to(), ["first"], "nothing is sent to it");
    assert_eq!(
        fake.world(|world| world.fetched.clone()),
        ["second", "second"],
        "its verification has the one retry"
    );

    // Every request starts from its own replicas, not from the last
    // redirect, and a replica that failed is verified anew.
    fake.world.lock().unwrap().broken.clear();
    assert_eq!(fake.request("Bearer one", "hints").await.unwrap(), "second");
    assert_eq!(fake.sealed_to(), ["first", "first", "second"]);

    // A label that is no host is never fetched.
    let unusable = Fake::selecting(&["first"], &[]);
    unusable.reply(|sent| (sent.replica == "first").then(|| redirect("not/a/host")));
    let error = unusable.request("Bearer one", "").await.unwrap_err();
    assert_eq!(error.kind(), ErrorKind::Configuration);
    assert!(unusable.world(|world| world.fetched.is_empty()));
}

#[tokio::test(start_paused = true)]
async fn a_gateway_that_keeps_redirecting_fails_the_request_after_the_bound() {
    let fake = Fake::selecting(&["a.example"], &[]);
    fake.reply(|sent| {
        Some(redirect(if sent.replica == "a.example" {
            "b.example"
        } else {
            "a.example"
        }))
    });
    let error = fake.request("Bearer one", "hints").await.unwrap_err();
    assert_eq!(error.kind(), ErrorKind::Network);
    assert!(error.to_string().contains("kept routing away"), "{error}");
    assert_eq!(
        fake.sealed_to(),
        ["a.example", "b.example", "a.example", "b.example"]
    );
    assert_eq!(fake.sealed_to().len(), MAX_SEAL_REDIRECTS + 1);
    assert_eq!(fake.world(|world| world.fetched.clone()), ["b.example"]);
}

#[tokio::test(start_paused = true)]
async fn only_a_412_that_names_another_replica_is_a_redirect() {
    type Answer = (&'static str, fn() -> Response);
    let answers: [Answer; 4] = [
        ("a bare 412", || response(412, &[], "bare")),
        ("a 412 that names the sealed replica", || redirect("first")),
        ("a 412 with an empty label", || redirect("")),
        ("a 422 that names another replica", || {
            response(422, &[("x-tinfoil-seal", "second")], "")
        }),
    ];
    for (case, answer) in answers {
        let fake = Fake::selecting(&["first"], &[]);
        fake.reply(move |_| Some(answer()));
        let expected = answer().status();
        let response = fake
            .send(files(MODEL, "Bearer one", "hints"))
            .await
            .unwrap();
        assert_eq!(response.status(), expected, "{case}");
        assert_eq!(fake.sealed_to(), ["first"], "{case}");
        assert!(fake.world(|world| world.fetched.is_empty()), "{case}");
    }
    let fake = Fake::selecting(&["first"], &[]);
    fake.reply(|_| Some(response(412, &[], "bare")));
    let response = fake.send(files(MODEL, "", "")).await.unwrap();
    assert_eq!(response.text().await.unwrap(), "bare");
}

#[tokio::test(start_paused = true)]
async fn a_redirect_of_a_body_that_cannot_be_sent_again_passes_through() {
    let fake = Fake::selecting(&["first"], &[]);
    fake.reply(|_| Some(redirect("second")));
    let chunks = vec![Ok::<_, std::io::Error>("upload")];
    let mut request = Request::new(Method::POST, Url::parse(FILES).unwrap());
    *request.body_mut() = Some(reqwest::Body::wrap_stream(futures_util::stream::iter(
        chunks,
    )));
    let headers = request.headers_mut();
    headers.insert(MODEL_HEADER, HeaderValue::from_static(MODEL));
    headers.insert(
        CONTENT_TYPE,
        HeaderValue::from_static("multipart/form-data"),
    );
    let response = fake.send(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::PRECONDITION_FAILED);
    assert_eq!(fake.sealed_to(), ["first"]);
    assert!(fake.world(|world| world.fetched.is_empty()));
}

#[tokio::test(start_paused = true)]
async fn requests_that_are_redirected_together_verify_the_replica_once() {
    let fake = Fake::selecting(&["first"], &[]);
    fake.reply(|sent| (sent.replica == "first").then(|| redirect("second")));
    let gate = Arc::new(Gate::new());
    fake.world.lock().unwrap().gated = Some(("second", Arc::clone(&gate)));
    let open = async {
        // Both requests reach the verification before it may finish.
        while fake.sealed_to().len() < 2 {
            tokio::task::yield_now().await;
        }
        tokio::task::yield_now().await;
        gate.notify_one();
    };
    let (one, two, ()) = tokio::join!(
        fake.request("Bearer one", "hints"),
        fake.request("Bearer two", "hints"),
        open
    );
    assert_eq!((one.unwrap(), two.unwrap()), ("second", "second"));
    assert_eq!(fake.world(|world| world.fetched.clone()), ["second"]);
    assert_eq!(fake.sealed_to(), ["first", "first", "second", "second"]);
}

#[tokio::test(start_paused = true)]
async fn a_replica_whose_verification_ran_out_and_fails_is_replaced() {
    let fake = Fake::selecting(&["first", "second"], &[]);
    assert_eq!(fake.request("Bearer one", "hints").await.unwrap(), "first");
    fake.breaks("first", Error::attestation("the document is rejected"));
    assert_eq!(
        fake.request("Bearer one", "hints").await.unwrap(),
        "first",
        "a verification that is still valid is not made again"
    );

    tokio::time::advance(2 * HOUR).await;
    assert_eq!(
        fake.request("Bearer one", "hints").await.unwrap(),
        "second",
        "a replica that no longer verifies is given up for a new selection"
    );
    assert_eq!(
        fake.world(|world| world.selections.clone()),
        [
            asked(Some("Bearer one"), Some("hints"), &[]),
            asked(Some("Bearer one"), Some("hints"), &[]),
        ]
    );
    assert_eq!(fake.request("Bearer one", "hints").await.unwrap(), "second");
    assert_eq!(
        fake.world(|world| world.selections.len()),
        2,
        "the replica that was given up is not asked about again"
    );
}

#[tokio::test(start_paused = true)]
async fn a_request_for_the_model_list_goes_to_the_gateway_as_it_is() {
    let fake = Fake::selecting(&["first"], &[]);
    for target in [
        "https://gateway.example/v1/models",
        "https://gateway.example/mount/openai/v1/models?limit=2",
        "https://gateway.example/models",
    ] {
        let mut request = Request::new(Method::GET, Url::parse(target).unwrap());
        let headers = request.headers_mut();
        headers.insert(AUTHORIZATION, HeaderValue::from_static("Bearer one"));
        headers.insert("tinfoil-sdk", HeaderValue::from_static("theirs"));
        let response = fake.send(request).await.unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(response.headers()["x-gateway"], "yes");
        assert_eq!(
            response.text().await.unwrap(),
            r#"{"object":"list","data":[]}"#,
            "the gateway's response is returned unchanged"
        );
        let (method, url, headers) = fake.world(|world| world.listed.last().cloned().unwrap());
        assert_eq!((method, url.as_str()), (Method::GET, target));
        assert_eq!(headers[AUTHORIZATION], "Bearer one");
        for routing in ["x-tinfoil-seal", "x-tinfoil-model", "x-tinfoil-cache-hints"] {
            assert!(!headers.contains_key(routing), "{routing}");
        }
        assert_eq!(headers.get_all("tinfoil-sdk").iter().count(), 1);
        assert_eq!(headers["tinfoil-sdk"], sdkinfo::NAME);
        assert_eq!(headers["tinfoil-sdk-version"], sdkinfo::VERSION);
    }
    assert_eq!(fake.world(|world| world.listed.len()), 3);
    assert!(
        fake.world(|world| world.selections.is_empty() && world.given.is_empty()),
        "no replica is selected or verified"
    );

    for (method, target) in [
        (Method::GET, "https://gateway.example/v1/models/some-model"),
        (Method::GET, "https://gateway.example/v1/modelsets"),
        (Method::POST, "https://gateway.example/v1/models"),
    ] {
        let mut request = Request::new(method, Url::parse(target).unwrap());
        request
            .headers_mut()
            .insert(MODEL_HEADER, HeaderValue::from_static(MODEL));
        fake.send(request).await.unwrap();
    }
    assert_eq!(
        fake.world(|world| world.listed.len()),
        3,
        "any other request goes to a replica"
    );
    assert_eq!(fake.sealed_to(), ["first", "first", "first"]);
}

#[tokio::test(start_paused = true)]
async fn a_get_for_the_model_list_that_carries_a_body_is_sealed_like_any_other_request() {
    let fake = Fake::selecting(&["first"], &[]);
    let listing = |body: reqwest::Body, model: Option<&'static str>| {
        let target = Url::parse("https://gateway.example/v1/models").unwrap();
        let mut request = Request::new(Method::GET, target);
        *request.body_mut() = Some(body);
        let headers = request.headers_mut();
        headers.insert(AUTHORIZATION, HeaderValue::from_static("Bearer one"));
        if let Some(model) = model {
            headers.insert(MODEL_HEADER, HeaderValue::from_static(model));
        }
        request
    };
    let streamed = || {
        let chunks = vec![Ok::<_, std::io::Error>("a streamed body")];
        reqwest::Body::wrap_stream(futures_util::stream::iter(chunks))
    };

    let response = fake.send(listing("a body".into(), Some(MODEL))).await;
    assert_eq!(response.unwrap().status(), StatusCode::NO_CONTENT);
    let sent = fake.world(|world| world.sent[0].clone());
    assert_eq!(sent.replica, "first");
    assert_eq!(sent.header("x-tinfoil-seal"), Some("first"));
    assert_eq!(sent.body.as_deref(), Some(b"a body".as_slice()));
    fake.send(listing(streamed(), Some(MODEL))).await.unwrap();
    fake.send(listing("".into(), Some(MODEL))).await.unwrap();
    assert_eq!(fake.sealed_to(), ["first", "first", "first"]);

    // Without a model it is refused as any other request is.
    for body in ["a body".into(), streamed()] {
        let error = fake.send(listing(body, None)).await.unwrap_err();
        assert_eq!(error.kind(), ErrorKind::Configuration);
        assert!(error.to_string().contains("names no model"), "{error}");
    }
    assert!(
        fake.world(|world| world.listed.is_empty()),
        "a body is never sent to the gateway as it is"
    );
    assert_eq!(fake.sealed_to().len(), 3);
}

#[tokio::test(start_paused = true)]
async fn a_request_to_another_origin_or_one_that_cannot_be_sealed_touches_nothing() {
    let fake = Fake::selecting(&["first"], &[]);
    for target in [
        "https://elsewhere.example/v1/models",
        "http://gateway.example/v1/models",
        "https://gateway.example:8443/v1/models",
        "https://elsewhere.example/v1/chat/completions",
    ] {
        let mut request = Request::new(Method::GET, Url::parse(target).unwrap());
        request
            .headers_mut()
            .insert(AUTHORIZATION, HeaderValue::from_static("Bearer one"));
        let error = fake.send(request).await.unwrap_err();
        assert_eq!(error.kind(), ErrorKind::Configuration, "{target}");
        assert!(
            error.to_string().contains("bound to its gateway"),
            "{error}"
        );
    }
    let mut unreadable = files(MODEL, "Bearer one", "");
    let model = HeaderValue::from_bytes(b"test-model\xff").unwrap();
    unreadable.headers_mut().insert(MODEL_HEADER, model);
    let error = fake.send(unreadable).await.unwrap_err();
    assert_eq!(error.kind(), ErrorKind::Configuration);
    assert!(error.to_string().contains("not UTF-8"), "{error}");

    let mut unnamed = Request::new(Method::GET, Url::parse(FILES).unwrap());
    unnamed
        .headers_mut()
        .insert(AUTHORIZATION, HeaderValue::from_static("Bearer one"));
    let error = fake.send(unnamed).await.unwrap_err();
    assert_eq!(error.kind(), ErrorKind::Configuration);
    assert!(error.to_string().contains("names no model"), "{error}");
    let error = fake.client.ensure_verified("").await.unwrap_err();
    assert_eq!(error.kind(), ErrorKind::Configuration);

    let mut upgrade = files(MODEL, "Bearer one", "");
    upgrade
        .headers_mut()
        .insert("upgrade", HeaderValue::from_static("websocket"));
    let error = fake.send(upgrade).await.unwrap_err();
    assert_eq!(error.kind(), ErrorKind::Configuration);
    assert!(error.to_string().contains("WebSocket"), "{error}");

    assert!(fake.world(|world| {
        world.listed.is_empty() && world.selections.is_empty() && world.sent.is_empty()
    }));
}

#[tokio::test(start_paused = true)]
async fn a_model_is_verified_against_the_project_that_its_pin_or_the_gateway_names() {
    // Without a pin: the project that the gateway names.
    let unpinned = Fake::selecting(&["first"], &[]);
    unpinned.request("", "").await.unwrap();
    let replicas = unpinned.client.replicas();
    assert_eq!(replicas[0].key.reference, PROJECT);
    assert_eq!(replicas[0].key.model, MODEL);

    // With a pin: the complete pinned reference.
    let exact = format!("{PROJECT}@v1@sha256:{}", "ab".repeat(32));
    let pinned = Fake::selecting(&["first"], &[(MODEL, &exact)]);
    pinned.request("", "").await.unwrap();
    assert_eq!(pinned.client.replicas()[0].key.reference, exact);

    // A gateway that names no usable project serves no model.
    for project in [
        None,
        Some("tinfoilsh/test-model"),
        Some("tinfoil-inference/test-model@v1"),
    ] {
        let unpinned: &[(&str, &str)] = &[];
        for pins in [unpinned, &[(MODEL, PROJECT)]] {
            let fake = Fake::selecting(&["first"], pins);
            fake.world.lock().unwrap().project = project.map(str::to_owned);
            let error = fake.request("", "").await.unwrap_err();
            assert_eq!(error.kind(), ErrorKind::Configuration, "{project:?}");
            assert!(
                fake.world(|world| world.given.is_empty() && world.sent.is_empty()),
                "the answer's document is not verified and nothing is sealed"
            );
            assert_eq!(fake.world(|world| world.selections.len()), 1);
        }
    }

    // A gateway that names another project than the pin's is refused.
    let mismatched = Fake::selecting(&["first"], &[(MODEL, PROJECT)]);
    mismatched.world.lock().unwrap().project = Some("tinfoil-inference/other".to_owned());
    let error = mismatched.request("", "").await.unwrap_err();
    assert_eq!(error.kind(), ErrorKind::Attestation);
    assert_eq!(
        error.to_string(),
        r#"attestation error: model "test-model": expected project "tinfoil-inference/test-model", gateway offered "tinfoil-inference/other""#
    );
    assert!(mismatched.world(|world| world.given.is_empty() && world.sent.is_empty()));
}

#[tokio::test(start_paused = true)]
async fn with_a_catalog_a_request_goes_to_a_host_of_the_entry_and_its_key_stays_there() {
    let hosts = ["a.example", "b.example", "c.example", "d.example"];
    let fake = Fake::listing(&hosts, &[]);
    let first = fake.request("Bearer one", "h1; n=1").await.unwrap();
    assert!(hosts.contains(&first));
    for (authorization, hints) in [
        ("Bearer one", "h1; n=2"),
        ("Bearer two", "h1; n=3"),
        ("", "h1"),
    ] {
        assert_eq!(fake.request(authorization, hints).await.unwrap(), first);
    }

    // The requests that the client remembers no replica for spread over
    // the hosts, and each key stays where it went.
    let mut reached = std::collections::HashMap::new();
    for i in 0..64 {
        let hints = format!("spread-{i}; n=1");
        reached.insert(hints.clone(), fake.request("", &hints).await.unwrap());
    }
    let distinct: std::collections::HashSet<_> = reached.values().collect();
    assert!(distinct.len() > 1, "{distinct:?}");
    for (hints, host) in &reached {
        assert_eq!(fake.request("", hints).await.unwrap(), *host, "{hints}");
    }
    assert!(
        fake.world(|world| world.selections.is_empty() && world.given.is_empty()),
        "the gateway is never asked to select"
    );
    let mut fetched = fake.world(|world| world.fetched.clone());
    fetched.sort_unstable();
    let mut once = fetched.clone();
    once.dedup();
    assert_eq!(fetched, once, "each replica is verified once");

    // A redirect replaces the replica of its key, and of no other.
    let target = *hosts.iter().find(|host| **host != first).unwrap();
    fake.reply(move |sent| {
        let moved = sent.header("x-tinfoil-cache-hints") == Some("h1; n=4");
        (moved && sent.replica != target).then(|| redirect(target))
    });
    assert_eq!(fake.request("", "h1; n=4").await.unwrap(), target);
    *fake.reply.lock().unwrap() = None;
    assert_eq!(fake.request("", "h1; n=5").await.unwrap(), target);
    for (hints, host) in &reached {
        assert_eq!(fake.request("", hints).await.unwrap(), *host, "{hints}");
    }
}

#[tokio::test(start_paused = true)]
async fn with_a_catalog_a_request_falls_over_to_a_host_that_verifies() {
    let hosts = ["a.example", "b.example", "c.example"];
    let fake = Fake::listing(&hosts, &[]);
    fake.breaks("a.example", Error::attestation("the document is rejected"));
    fake.breaks("b.example", Error::attestation("the document is rejected"));
    assert_eq!(
        fake.request("Bearer one", "hints").await.unwrap(),
        "c.example"
    );
    let fetched = fake.world(|world| world.fetched.clone());
    assert_eq!(fetched.last(), Some(&"c.example"));
    assert!(
        fetched.iter().filter(|host| **host == "c.example").count() == 1,
        "the hosts are verified, each with its retry, until one passes: {fetched:?}"
    );
    assert_eq!(fake.sealed_to(), ["c.example"]);

    // The replica that the client remembers is tried first, then the
    // others, and the last failure is the result.
    fake.breaks("c.example", Error::network("no route"));
    fake.world.lock().unwrap().fetched.clear();
    tokio::time::advance(2 * HOUR).await;
    let error = fake.request("Bearer one", "hints").await.unwrap_err();
    assert_eq!(error.kind(), ErrorKind::Attestation, "the last failure");
    let fetched = fake.world(|world| world.fetched.clone());
    assert_eq!(fetched.first(), Some(&"c.example"));
    for host in hosts {
        assert!(fetched.contains(&host), "{host}: {fetched:?}");
    }
    assert_eq!(fake.sealed_to(), ["c.example"]);
}

#[tokio::test(start_paused = true)]
async fn a_catalog_entry_that_cannot_serve_its_model_fails_the_request() {
    let fake = Fake::listing(&["a.example"], &[]);
    let unusable: [(Option<&str>, &[&str]); 4] = [
        (Some(PROJECT), &[]),
        (None, &["a.example"]),
        (Some("tinfoilsh/test-model"), &["a.example"]),
        (None, &[]),
    ];
    for (project, hosts) in unusable {
        fake.list(project, hosts);
        let error = fake.request("Bearer one", "").await.unwrap_err();
        assert_eq!(
            error.kind(),
            ErrorKind::Configuration,
            "{project:?} {hosts:?}"
        );
    }
    let error = fake.send(files("unlisted", "", "")).await.unwrap_err();
    assert_eq!(error.kind(), ErrorKind::Configuration);
    let error = fake.client.ensure_verified("unlisted").await.unwrap_err();
    assert_eq!(error.kind(), ErrorKind::Configuration);
    assert!(fake.world(|world| world.fetched.is_empty() && world.sent.is_empty()));
}

#[tokio::test(start_paused = true)]
async fn a_catalog_that_names_another_project_than_a_pin_refuses_a_verified_replica() {
    let fake = Fake::listing(&["a.example"], &[(MODEL, PROJECT)]);
    fake.client.ensure_verified(MODEL).await.unwrap();
    assert_eq!(fake.world(|world| world.fetched.clone()), ["a.example"]);

    fake.list(Some("tinfoil-inference/other"), &["a.example"]);
    let error = fake.client.ensure_verified(MODEL).await.unwrap_err();
    assert_eq!(error.kind(), ErrorKind::Attestation);
    let error = fake
        .send(json(CHAT, r#"{"model":"test-model"}"#))
        .await
        .unwrap_err();
    assert_eq!(error.kind(), ErrorKind::Attestation);
    assert_eq!(
        fake.world(|world| world.fetched.clone()),
        ["a.example"],
        "no evidence is fetched, and the verified replica is not used"
    );
    assert!(fake.sealed_to().is_empty(), "no body is sent");
}

#[tokio::test(start_paused = true)]
async fn each_replica_has_an_entry_with_its_own_last_attempt() {
    let hosts = ["a.example", "b.example"];
    let (bad, good) = ("a.example", "b.example");
    let fake = Fake::listing(&hosts, &[]);
    assert!(fake.client.replicas().is_empty());
    fake.breaks(bad, Error::attestation("the document is rejected"));
    let verified = fake.client.ensure_verified(MODEL).await.unwrap();
    assert_eq!(verified.name, good);

    let entries = fake.client.replicas();
    let labels: Vec<&str> = entries
        .iter()
        .map(|entry| entry.key.label.as_str())
        .collect();
    assert_eq!(
        labels, hosts,
        "the entries are in the order of their labels"
    );
    for entry in &entries {
        assert_eq!(entry.key.reference, PROJECT);
        assert_eq!(entry.key.model, MODEL);
        if entry.key.label == bad {
            assert!(entry.current.is_none());
            let failure = entry.last_attempt.as_ref().unwrap_err();
            assert_eq!(failure.kind(), ErrorKind::Attestation);
        } else {
            assert_eq!(entry.current.as_ref().unwrap().name, good);
            assert_eq!(entry.last_attempt.as_ref().unwrap().name, good);
            assert!(entry.models.is_empty(), "no request was sealed to it yet");
        }
    }
    assert_eq!(
        fake.world(|world| world.told.clone()),
        [
            (bad.to_owned(), false),
            (bad.to_owned(), false),
            (good.to_owned(), true)
        ],
        "every attempt is told with its replica's label, the retry included"
    );

    fake.send(files(MODEL, "", MODEL)).await.unwrap();
    let entries = fake.client.replicas();
    let served = entries
        .iter()
        .find(|entry| entry.key.label == good)
        .unwrap();
    assert_eq!(served.models, [MODEL]);

    // Once the verification has run out the entry has no current one, and
    // its last attempt is still the success.
    tokio::time::advance(2 * HOUR).await;
    let entries = fake.client.replicas();
    let expired = entries
        .iter()
        .find(|entry| entry.key.label == good)
        .unwrap();
    assert!(expired.current.is_none());
    assert_eq!(expired.last_attempt.as_ref().unwrap().name, good);
}

#[tokio::test(start_paused = true)]
async fn the_client_keeps_a_bounded_number_of_replicas_and_gives_up_the_least_recent() {
    let label = |i: usize| leaked(&format!("r{i:03}"));
    let hints = |i: usize| format!("h{i}");
    let labels = |fake: &Fake| -> Vec<String> {
        let entries = fake.client.replicas();
        entries.into_iter().map(|entry| entry.key.label).collect()
    };
    // The gateway first names a replica that fails verification. Then it
    // names a replica of its own for each key, except that it names
    // `r001` for a second key too.
    let mut answers = vec!["bad", label(0), label(1), label(1)];
    answers.extend((2..MAX_REPLICAS - 1).map(label));
    // What it answers once the client keeps as many replicas as it may.
    answers.extend([
        label(MAX_REPLICAS - 1),
        label(MAX_REPLICAS),
        label(1),
        label(1),
    ]);
    let fake = Fake::selecting(&answers, &[]);
    fake.breaks("bad", Error::attestation("the document is rejected"));

    assert_eq!(fake.request("", &hints(0)).await.unwrap(), label(0));
    assert_eq!(fake.request("", &hints(1)).await.unwrap(), label(1));
    assert_eq!(fake.request("", "shared").await.unwrap(), label(1));
    for i in 2..MAX_REPLICAS - 1 {
        assert_eq!(fake.request("", &hints(i)).await.unwrap(), label(i));
    }
    let kept = labels(&fake);
    assert_eq!(kept.len(), MAX_REPLICAS);
    assert!(
        kept.iter().any(|kept| kept == "bad"),
        "a replica that failed is kept like any other"
    );
    assert_eq!(fake.world(|world| world.selections.len()), MAX_REPLICAS + 1);

    // One more replica gives up the least recently used one, which is the
    // replica that failed.
    let one_more = hints(MAX_REPLICAS - 1);
    assert_eq!(
        fake.request("", &one_more).await.unwrap(),
        label(MAX_REPLICAS - 1)
    );
    let kept = labels(&fake);
    assert_eq!(kept.len(), MAX_REPLICAS, "the table does not grow");
    assert!(!kept.iter().any(|kept| kept == "bad"));

    // A use of the oldest replica leaves `r001` the least recently used.
    assert_eq!(fake.request("", &hints(0)).await.unwrap(), label(0));
    let another = hints(MAX_REPLICAS);
    assert_eq!(
        fake.request("", &another).await.unwrap(),
        label(MAX_REPLICAS)
    );
    let kept = labels(&fake);
    assert_eq!(kept.len(), MAX_REPLICAS, "the table does not grow");
    assert!(kept.iter().any(|kept| kept == label(0)));
    assert!(kept.iter().any(|kept| kept == label(MAX_REPLICAS)));
    assert!(
        !kept.iter().any(|kept| kept == label(1)),
        "the least recently used replica is given up"
    );

    // It is gone with every entry that names it: each of the two keys
    // asks the gateway again, and the first of them verifies the replica
    // again.
    let asked = fake.world(|world| world.selections.len());
    let verified = |fake: &Fake| {
        fake.world(|world| {
            world
                .given
                .iter()
                .filter(|given| **given == label(1))
                .count()
        })
    };
    assert_eq!(verified(&fake), 1);
    assert_eq!(fake.request("", &hints(1)).await.unwrap(), label(1));
    assert_eq!(fake.world(|world| world.selections.len()), asked + 1);
    assert_eq!(
        verified(&fake),
        2,
        "a replica that was given up verifies again"
    );
    assert_eq!(fake.request("", "shared").await.unwrap(), label(1));
    assert_eq!(fake.world(|world| world.selections.len()), asked + 2);
    assert_eq!(verified(&fake), 2);

    // And it took the place of the next least recently used one.
    let kept = labels(&fake);
    assert_eq!(kept.len(), MAX_REPLICAS);
    assert!(!kept.iter().any(|kept| kept == label(2)));
    assert!(kept.iter().any(|kept| kept == label(1)));
}

#[tokio::test(start_paused = true)]
async fn the_client_remembers_a_bounded_number_of_requests_and_gives_up_the_least_recent() {
    let fake = Fake::selecting(&["first"], &[]);
    let hints = |i: usize| format!("h{i}");
    let asked = |fake: &Fake| fake.world(|world| world.selections.len());
    for i in 0..MAX_REMEMBERED {
        fake.request("", &hints(i)).await.unwrap();
    }
    assert_eq!(asked(&fake), MAX_REMEMBERED);

    // A use of the oldest key leaves the next one the least recently used.
    fake.request("", &hints(0)).await.unwrap();
    assert_eq!(asked(&fake), MAX_REMEMBERED, "the key is remembered");
    fake.request("", &hints(MAX_REMEMBERED)).await.unwrap();
    assert_eq!(asked(&fake), MAX_REMEMBERED + 1);
    fake.request("", &hints(0)).await.unwrap();
    assert_eq!(asked(&fake), MAX_REMEMBERED + 1);
    fake.request("", &hints(1)).await.unwrap();
    assert_eq!(
        asked(&fake),
        MAX_REMEMBERED + 2,
        "the key that was given up asks the gateway again"
    );
    assert_eq!(
        fake.world(|world| world.given.clone()),
        ["first"],
        "the replica is verified once all the same"
    );
}

#[tokio::test(start_paused = true)]
async fn one_label_under_two_projects_is_two_replicas_each_tried_under_its_own() {
    const OTHER: &str = "tinfoil-inference/other-model";

    // An answer that fails under one project, then the same label under
    // another: the label is excluded, and tried again all the same.
    let fake = Fake::selecting(&["same", "same"], &[]);
    {
        let mut world = fake.world.lock().unwrap();
        world.projects = vec![OTHER, PROJECT];
        world.refused = vec![OTHER];
    }
    assert_eq!(fake.request("Bearer one", "").await.unwrap(), "same");
    assert_eq!(
        fake.world(|world| world.selections.clone()),
        [
            asked(Some("Bearer one"), None, &[]),
            asked(Some("Bearer one"), None, &["same"]),
        ]
    );
    assert_eq!(fake.world(|world| world.given.clone()), ["same", "same"]);
    assert_eq!(
        fake.world(|world| world.told.clone()),
        [("same".to_owned(), false), ("same".to_owned(), true)]
    );
    let entries = fake.client.replicas();
    assert_eq!(entries.len(), 2, "each has an entry of its own");
    for entry in &entries {
        assert_eq!(entry.key.label, "same");
        let passed = entry.key.reference == PROJECT;
        assert_eq!(entry.current.is_some(), passed, "{}", entry.key.reference);
        assert_eq!(
            entry.last_attempt.is_ok(),
            passed,
            "{}",
            entry.key.reference
        );
    }
    assert_eq!(entries[0].key.reference, OTHER);

    // The same label under two projects that both verify: each has its
    // own entry and its own verification.
    let fake = Fake::selecting(&["same", "same"], &[]);
    fake.world.lock().unwrap().projects = vec![PROJECT, OTHER];
    assert_eq!(fake.request("", "one").await.unwrap(), "same");
    assert_eq!(fake.request("", "two").await.unwrap(), "same");
    assert_eq!(fake.world(|world| world.given.clone()), ["same", "same"]);
    let references: Vec<String> = fake
        .client
        .replicas()
        .into_iter()
        .map(|replica| replica.key.reference)
        .collect();
    assert_eq!(references, [OTHER, PROJECT]);
}

#[tokio::test(start_paused = true)]
async fn reverifying_a_model_verifies_its_replica_again() {
    let hosts = ["a.example", "b.example"];
    let order = hosts;
    let fake = Fake::listing(&hosts, &[]);
    fake.client.ensure_verified(MODEL).await.unwrap();
    assert_eq!(fake.world(|world| world.fetched.clone()), [order[0]]);
    fake.client.ensure_verified(MODEL).await.unwrap();
    assert_eq!(fake.world(|world| world.fetched.clone()), [order[0]]);

    let again = fake.client.reverify(MODEL).await.unwrap();
    assert_eq!(again.name, order[0]);
    assert_eq!(
        fake.world(|world| world.fetched.clone()),
        [order[0], order[0]],
        "the replica is verified again, and no other"
    );

    // A failure that keeps the verification is the outcome.
    fake.breaks(order[0], Error::network("no route"));
    let error = fake.client.reverify(MODEL).await.unwrap_err();
    assert_eq!(error.kind(), ErrorKind::Network);
    let entries = fake.client.replicas();
    assert_eq!(entries.len(), 1, "no other replica is verified");
    assert!(entries[0].current.is_some());
    assert_eq!(
        entries[0].last_attempt.as_ref().unwrap_err().kind(),
        ErrorKind::Network
    );

    // A failure that discards it moves on to the next replica.
    fake.breaks(order[0], Error::attestation("the document is rejected"));
    let moved = fake.client.reverify(MODEL).await.unwrap();
    assert_eq!(moved.name, order[1]);
    let entries = fake.client.replicas();
    let discarded = entries
        .iter()
        .find(|entry| entry.key.label == order[0])
        .unwrap();
    assert!(discarded.current.is_none());
    assert_eq!(
        fake.client.ensure_verified(MODEL).await.unwrap().name,
        order[1]
    );

    fake.breaks(order[1], Error::attestation("the document is rejected"));
    let error = fake.client.reverify(MODEL).await.unwrap_err();
    assert_eq!(error.kind(), ErrorKind::Attestation);
}

#[tokio::test(start_paused = true)]
async fn reverifying_a_model_moves_on_to_another_replica_of_the_gateway() {
    let fake = Fake::selecting(&["first", "second"], &[]);
    assert_eq!(
        fake.client.ensure_verified(MODEL).await.unwrap().name,
        "first"
    );
    assert_eq!(fake.client.reverify(MODEL).await.unwrap().name, "first");
    assert_eq!(fake.world(|world| world.selections.len()), 1);

    fake.breaks("first", Error::attestation("the document is rejected"));
    let moved = fake.client.reverify(MODEL).await.unwrap();
    assert_eq!(moved.name, "second");
    assert_eq!(
        fake.world(|world| world.selections.len()),
        2,
        "the gateway is asked for the other replica"
    );
    assert_eq!(
        fake.client.ensure_verified(MODEL).await.unwrap().name,
        "second"
    );

    fake.breaks("second", Error::attestation("the document is rejected"));
    fake.world.lock().unwrap().answers = vec!["second"];
    let error = fake.client.reverify(MODEL).await.unwrap_err();
    assert_eq!(error.kind(), ErrorKind::Attestation);
}

#[tokio::test(start_paused = true)]
async fn the_clients_timeout_bounds_a_verification_that_does_not_finish() {
    let clock = tokio_clock();
    let world = Arc::new(Mutex::new(World::default()));
    world.lock().unwrap().gated = Some(("a.example", Arc::new(Gate::new())));
    let entry = CatalogEntry {
        project: Some(PROJECT.to_owned()),
        hosts: vec!["a.example".to_owned()],
    };
    let catalog = Arc::new(Catalog::from([(MODEL.to_owned(), entry)]));
    let config = Config {
        gateway_url: Url::parse("https://gateway.example/").unwrap(),
        source: Source::Catalog(Arc::new(move || Arc::clone(&catalog))),
        pins: Pins::default(),
        enclave_for: enclaves(&world, &clock),
        observer: None,
        mode: Arc::new(Scripted {
            world: Arc::clone(&world),
            reply: Arc::new(Mutex::new(None)),
        }),
        secret: None,
        plain: Arc::new(Listing(Arc::clone(&world))),
    };
    let client = GatewayClient::new(config, Some(Duration::from_secs(5))).unwrap();
    let error = client.ensure_verified(MODEL).await.unwrap_err();
    assert!(error.is_timeout());
    let error = client.execute(files(MODEL, "", "")).await.unwrap_err();
    assert!(error.is_timeout());
    assert!(world.lock().unwrap().sent.is_empty());
}
