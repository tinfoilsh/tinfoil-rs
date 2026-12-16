//! The public surface of the crate, as a consumer sees it.
//!
//! Every public name is imported from the crate root and every signature is
//! used once, so that a change to a name, a parameter or a return type
//! fails to compile here. The async methods are used in functions that are
//! compiled and never run; the test bodies check the trait implementations
//! that the clients promise and the few values that need no network.

// The signatures are spelled out in full because they are what the test
// pins, and a helper outside a test function fails its test by panicking.
#![allow(clippy::expect_used, clippy::type_complexity)]

use std::error::Error as StdError;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use tinfoil::reqwest::header::{HeaderMap, HeaderValue};
use tinfoil::reqwest::{Method, Request, Response, Url};
use tinfoil::verifier::{BoxError, Policy, VerificationReport, VerifiedFacts};
use tinfoil::{
    AttestationFetcher, AttestationRelay, Catalog, CatalogEntry, EnclaveHttpClient,
    EnclaveHttpClientBuilder, Error, ErrorKind, FetchFuture, GatewayHttpClient,
    GatewayHttpClientBuilder, ModelPin, ReplicaVerification, RequestBuilder, RouterAttestation,
    RouterAttestationFetcher, RouterAttestationRelay, RouterHttpClient, RouterHttpClientBuilder,
    Transport, Trust, VERSION, fetch_catalog,
};

fn handle<T: Clone + Send + Sync + std::fmt::Debug + 'static>() {}
fn send<T: Send>(value: T) -> T {
    value
}
fn check(_: &VerifiedFacts) -> Result<(), BoxError> {
    Ok(())
}

fn observe(_: &str, _: Result<&VerificationReport, &Error>) {}

#[test]
fn the_version_and_the_enums_read_as_documented() {
    assert_eq!(VERSION, env!("CARGO_PKG_VERSION"));

    assert_eq!(Transport::default(), Transport::Tls);
    let proxied = Transport::Ehbp {
        proxy_url: Some("https://user:hunter2@proxy.example.com/".into()),
    };
    assert!(!format!("{proxied:?}").contains("hunter2"));

    let _: fn(&ErrorKind) -> &'static str = ErrorKind::as_str;
    assert_eq!(
        [
            ErrorKind::Configuration.to_string(),
            ErrorKind::Network.to_string(),
            ErrorKind::Attestation.to_string(),
        ],
        ["configuration", "network", "attestation"]
    );
}

#[test]
fn the_error_has_a_kind_a_timeout_flag_and_a_source() {
    let _: fn(&Error) -> ErrorKind = Error::kind;
    let _: fn(&Error) -> bool = Error::is_timeout;
    let _: for<'a> fn(&'a Error) -> Option<&'a Error> = Error::earlier_attempt;
    let _: for<'a> fn(&'a tinfoil::reqwest::Error) -> Option<&'a Error> = Error::from_reqwest;
    let _: for<'a> fn(&'a Error) -> Option<&'a (dyn StdError + 'static)> = StdError::source;
    fn shared<T: StdError + Clone + Send + Sync + 'static>() {}
    shared::<Error>();
}

#[test]
fn the_http_clients_are_handles() {
    handle::<EnclaveHttpClient>();
    handle::<RouterHttpClient>();
    handle::<EnclaveHttpClientBuilder>();
    handle::<RouterHttpClientBuilder>();
    handle::<GatewayHttpClient>();
    handle::<GatewayHttpClientBuilder>();
    handle::<ModelPin>();
    handle::<ReplicaVerification>();
}

#[test]
fn the_accessors_have_their_signatures() {
    let _: for<'a> fn(&'a EnclaveHttpClient) -> &'a Url = EnclaveHttpClient::base_url;
    let _: for<'a> fn(&'a EnclaveHttpClient) -> &'a str = EnclaveHttpClient::enclave;
    let _: for<'a> fn(&'a EnclaveHttpClient) -> &'a Trust = EnclaveHttpClient::trust;
    let _: fn(&EnclaveHttpClient) -> Result<VerificationReport, Error> =
        EnclaveHttpClient::last_verification_attempt;
    let _: fn(&EnclaveHttpClient) -> Option<VerificationReport> =
        EnclaveHttpClient::current_verification;

    let _: for<'a> fn(&'a RouterHttpClient) -> &'a Url = RouterHttpClient::base_url;
    let _: for<'a> fn(&'a RouterHttpClient) -> &'a str = RouterHttpClient::enclave;
    let _: fn(&RouterHttpClient) -> Result<VerificationReport, Error> =
        RouterHttpClient::last_verification_attempt;
    let _: fn(&RouterHttpClient) -> Option<VerificationReport> =
        RouterHttpClient::current_verification;
    let _: fn() -> RouterHttpClientBuilder = RouterHttpClient::builder;

    let _: for<'a> fn(&'a GatewayHttpClient) -> &'a Url = GatewayHttpClient::base_url;
    let _: fn(&GatewayHttpClient) -> Vec<ReplicaVerification> = GatewayHttpClient::replicas;
    let _: fn() -> GatewayHttpClientBuilder = GatewayHttpClient::builder;
    let _: fn(GatewayHttpClientBuilder) -> Result<GatewayHttpClient, Error> =
        GatewayHttpClientBuilder::build;
}

#[test]
fn the_fetchers_are_traits_that_async_closures_and_the_relays_implement() {
    fn attestation<T: AttestationFetcher>(_: &T) {}
    fn router_attestation<T: RouterAttestationFetcher>(_: &T) {}
    let _: fn(&str) -> Result<AttestationRelay, Error> = |url| AttestationRelay::new(url);
    let _: fn(&str) -> Result<RouterAttestationRelay, Error> =
        |url| RouterAttestationRelay::new(url);
    let relay = AttestationRelay::new("https://app.example/tinfoil").expect("a relay");
    let router = RouterAttestationRelay::new("http://localhost:8080/tinfoil").expect("a relay");
    let _: &Url = relay.url();
    let _: &Url = router.url();
    attestation(&relay);
    router_attestation(&router);
    handle::<AttestationRelay>();
    handle::<RouterAttestationRelay>();

    let fetch = |host: String, nonce: [u8; 32]| async move {
        let _ = (host, nonce);
        Ok::<Vec<u8>, BoxError>(Vec::new())
    };
    attestation(&fetch);
    let nonce = tinfoil::verifier::random_nonce().expect("a nonce");
    let future: FetchFuture<Vec<u8>> = fetch.fetch_attestation("h".into(), nonce);
    drop(future);
    let routers = |nonce: [u8; 32], exclude: Vec<String>| async move {
        let _ = (nonce, exclude);
        Ok::<(String, Vec<u8>), BoxError>(("router.example".to_owned(), Vec::new()))
    };
    router_attestation(&routers);
    let future: FetchFuture<RouterAttestation> =
        routers.fetch_router_attestation(nonce, vec!["a.example".to_owned()]);
    drop(future);

    let _: EnclaveHttpClientBuilder = EnclaveHttpClient::builder("e.example", Trust::repo("o/n"))
        .fetch_attestation(relay.clone())
        .fetch_attestation(fetch);
    let _: RouterHttpClientBuilder = RouterHttpClient::builder()
        .fetch_attestation(relay)
        .fetch_router_attestation(router)
        .fetch_router_attestation(routers);
}

#[test]
fn a_builder_does_no_io_and_prints_no_secret() {
    let builder = EnclaveHttpClient::builder("enclave.example.com", Trust::repo("org/repo"))
        .transport(Transport::Ehbp {
            proxy_url: Some("https://user:hunter2@proxy.example.com/".into()),
        })
        .policy(Policy::default())
        .verification_check(check)
        .on_verification_attempt(observe)
        .timeout(Duration::from_secs(30));
    let printed = format!("{builder:?}");
    assert!(!printed.contains("hunter2"));
    let builder = RouterHttpClient::builder()
        .user_cache_secret("cache-scope-value")
        .timeout(Duration::from_secs(30));
    let printed = format!("{builder:?}");
    assert!(!printed.contains("cache-scope-value"));
    let builder = GatewayHttpClient::builder()
        .url("https://user:hunter2@gateway.example.com/")
        .user_cache_secret("cache-scope-value")
        .model_pin(
            "some-model",
            ModelPin::project("tinfoil-inference/some-model"),
        );
    let printed = format!("{builder:?}");
    assert!(!printed.contains("hunter2") && !printed.contains("cache-scope-value"));
    assert!(printed.contains("tinfoil-inference/some-model"));
}

/// The enclave client, as a caller writes it.
async fn enclave_client(policy: Policy) -> Result<(), Box<dyn StdError>> {
    let client: EnclaveHttpClient = send(EnclaveHttpClient::connect(
        "enclave.example.com",
        Trust::repo("org/repo"),
    ))
    .await?;

    let builder: EnclaveHttpClientBuilder = EnclaveHttpClient::builder(
        String::from("enclave.example.com"),
        Trust::repo("org/repo@v1.2.3"),
    )
    .transport(Transport::Ehbp {
        proxy_url: Some("https://proxy.example.com/".into()),
    })
    .policy(policy)
    .verification_check(|verified: &VerifiedFacts| {
        if verified.code_tag().is_empty() {
            return Err("untagged release".into());
        }
        Ok(())
    })
    .on_verification_attempt(|host: &str, outcome: Result<&VerificationReport, &Error>| {
        if let Err(error) = outcome {
            eprintln!("{host}: {error}");
        }
    })
    .timeout(Duration::from_secs(30));
    let configured: EnclaveHttpClient = send(builder.connect()).await?;

    let project: EnclaveHttpClient = send(EnclaveHttpClient::connect(
        "enclave.example.com",
        Trust::project("org/project"),
    ))
    .await?;
    let _: &Trust = project.trust();

    let last: Result<VerificationReport, Error> = configured.last_verification_attempt();
    let current: Option<VerificationReport> = configured.current_verification();
    let valid: VerificationReport = send(configured.ensure_verified()).await?;
    let renewed: VerificationReport = send(configured.reverify()).await?;
    let _ = (last, current, valid, renewed);

    let url: Url = client.base_url().join("v1/x")?;
    let mut headers = HeaderMap::new();
    headers.insert("x-trace", HeaderValue::from_static("1"));
    let request: RequestBuilder = client
        .post(url.clone())
        .header("x-one", "1")
        .headers(headers)
        .bearer_auth("token")
        .query(&[("page", "2")])
        .json(&serde_json::json!({"k": "v"}))
        .timeout(Duration::from_secs(5));
    let copy: Option<RequestBuilder> = request.try_clone();
    let response: Response = send(request.send()).await?;
    let _ = (copy, response.status());

    let _: RequestBuilder = client.get(url.as_str());
    let _: RequestBuilder = client.put(url.clone()).body("text");
    let _: RequestBuilder = client.patch(url.clone()).body(vec![1u8, 2, 3]);
    let _: RequestBuilder = client.delete(url.clone());
    let _: RequestBuilder = client.head(url.clone());
    let built: Request = client.request(Method::OPTIONS, url).build()?;
    let _: Response = send(client.execute(built)).await?;
    Ok(())
}

/// The router client, as a caller writes it.
async fn router_client() -> Result<(), Error> {
    let client: RouterHttpClient = send(RouterHttpClient::connect()).await?;
    let configured: RouterHttpClient = send(
        RouterHttpClient::builder()
            .transport(Transport::Ehbp {
                proxy_url: Some("https://proxy.example.com/".into()),
            })
            .policy(Policy::default())
            .verification_check(check)
            .on_verification_attempt(observe)
            .user_cache_secret("opaque-random-value")
            .timeout(Duration::from_secs(30))
            .connect(),
    )
    .await?;
    let _: VerificationReport = send(configured.ensure_verified()).await?;
    let _: VerificationReport = send(configured.reverify()).await?;
    let _: Response = client.get(client.base_url().clone()).send().await?;
    let request = Request::new(Method::GET, client.base_url().clone());
    let _: Response = send(client.execute(request)).await?;
    match client.reverify().await {
        Err(error) if error.is_timeout() => {}
        Err(error) => match error.kind() {
            ErrorKind::Configuration | ErrorKind::Network | ErrorKind::Attestation => {}
            _ => {}
        },
        Ok(_) => {}
    }
    Ok(())
}

/// The gateway client, as a caller writes it.
async fn gateway_client(catalog: Arc<Catalog>) -> Result<(), Error> {
    let pin = ModelPin::project("tinfoil-inference/some-model@v1").policy(Policy::default());
    let client: GatewayHttpClient = GatewayHttpClient::builder()
        .url("https://gateway.example.com/tinfoil")
        .model_pin("some-model", pin)
        .policy(Policy::default())
        .verification_check(check)
        .on_verification_attempt(observe)
        .user_cache_secret("opaque-random-value")
        .timeout(Duration::from_secs(30))
        .catalog(move || Arc::clone(&catalog))
        .build()?;
    let _: VerificationReport = send(client.ensure_verified("some-model")).await?;
    let _: VerificationReport = send(client.reverify("some-model")).await?;
    for replica in client.replicas() {
        let _: (String, Vec<String>, String, String) = (
            replica.host,
            replica.models,
            replica.reference,
            replica.pinned_model,
        );
        let _: Option<VerificationReport> = replica.current;
        let _: Result<VerificationReport, Error> = replica.last_attempt;
    }
    let _: Response = client.get(client.base_url().clone()).send().await?;
    let request = Request::new(Method::GET, client.base_url().clone());
    let _: Response = send(client.execute(request)).await?;
    let fetched: Catalog = send(fetch_catalog("https://gateway.example.com/tinfoil")).await?;
    let entry: Option<&CatalogEntry> = fetched.get("some-model");
    let _: Option<(&Option<String>, &Vec<String>)> =
        entry.map(|entry| (&entry.project, &entry.hosts));
    Ok(())
}

/// The message of the error that `connect` returns for a builder. Every
/// host here ends in `.invalid`, which never resolves, so a refusal cannot
/// be a failed connection.
async fn enclave_refusal(builder: EnclaveHttpClientBuilder) -> String {
    let error = builder.connect().await.expect_err("no client");
    assert_eq!(error.kind(), ErrorKind::Configuration, "{error}");
    error.to_string()
}

async fn router_refusal(builder: RouterHttpClientBuilder) -> String {
    let error = builder.connect().await.expect_err("no client");
    assert_eq!(error.kind(), ErrorKind::Configuration, "{error}");
    error.to_string()
}

#[tokio::test]
async fn an_enclave_client_checks_its_options_before_any_io() {
    let builder = || EnclaveHttpClient::builder("enclave.invalid", Trust::repo("owner/name"));
    let proxy = |url: &str| {
        builder().transport(Transport::Ehbp {
            proxy_url: Some(url.into()),
        })
    };
    let cases: Vec<(EnclaveHttpClientBuilder, &str)> = vec![
        (
            EnclaveHttpClient::builder("", Trust::repo("owner/name")),
            "enclave host",
        ),
        (
            EnclaveHttpClient::builder("https://enclave.invalid", Trust::repo("owner/name")),
            "enclave host",
        ),
        (
            EnclaveHttpClient::builder("enclave.invalid/v1", Trust::repo("owner/name")),
            "enclave host",
        ),
        (proxy(""), "invalid proxy URL"),
        (proxy("proxy.invalid"), "invalid proxy URL"),
        (proxy("http://proxy.invalid/"), "HTTP is allowed only"),
        (proxy("https://user:hunter2@proxy.invalid/"), "user name"),
        (proxy("https://proxy.invalid/?key=1"), "query string"),
        (builder().timeout(Duration::ZERO), "timeout is zero"),
        (
            EnclaveHttpClient::builder("enclave.invalid", Trust::repo("")),
            "requires a repository",
        ),
        (
            EnclaveHttpClient::builder("enclave.invalid", Trust::repo("not a reference")),
            "",
        ),
        // A proxy on the enclave's own origin is no proxy.
        (
            proxy("https://enclave.invalid/relay/"),
            "enclave's own origin",
        ),
    ];
    for (builder, reason) in cases {
        let message = enclave_refusal(builder).await;
        assert!(message.contains(reason), "{message}");
        assert!(!message.contains("hunter2"), "{message}");
    }
}

#[tokio::test]
async fn an_enclave_client_reports_its_options_in_the_documented_order() {
    // Each builder is wrong in two ways; the earlier check answers.
    let message = enclave_refusal(EnclaveHttpClient::builder("", Trust::repo("")).transport(
        Transport::Ehbp {
            proxy_url: Some("ftp://proxy.invalid/".into()),
        },
    ))
    .await;
    assert!(message.contains("enclave host"), "{message}");

    let message = enclave_refusal(
        EnclaveHttpClient::builder("enclave.invalid", Trust::repo(""))
            .transport(Transport::Ehbp {
                proxy_url: Some("ftp://proxy.invalid/".into()),
            })
            .timeout(Duration::ZERO),
    )
    .await;
    assert!(message.contains("invalid proxy URL"), "{message}");

    let message = enclave_refusal(
        EnclaveHttpClient::builder("enclave.invalid", Trust::repo("")).timeout(Duration::ZERO),
    )
    .await;
    assert!(message.contains("timeout is zero"), "{message}");

    let message = enclave_refusal(
        EnclaveHttpClient::builder("enclave.invalid", Trust::repo("")).transport(Transport::Ehbp {
            proxy_url: Some("https://enclave.invalid/".into()),
        }),
    )
    .await;
    assert!(message.contains("requires a repository"), "{message}");
}

/// A local server that accepts connections, counts them, and answers each
/// with `answer` (nothing, if it is empty) without ever speaking TLS. It
/// keeps every connection open.
async fn plain_server(answer: &'static [u8]) -> (String, Arc<AtomicUsize>) {
    use tokio::io::AsyncWriteExt;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("a local port");
    let host = format!(
        "127.0.0.1:{}",
        listener.local_addr().expect("an address").port()
    );
    let accepted = Arc::new(AtomicUsize::new(0));
    let count = Arc::clone(&accepted);
    tokio::spawn(async move {
        let mut open = Vec::new();
        loop {
            let Ok((mut socket, _)) = listener.accept().await else {
                return;
            };
            count.fetch_add(1, Ordering::SeqCst);
            let _ = socket.write_all(answer).await;
            open.push(socket);
        }
    });
    (host, accepted)
}

/// Bounds a wait on the local server, so that a hang fails the test.
const PATIENCE: Duration = Duration::from_secs(20);

#[tokio::test]
async fn an_enclave_that_serves_no_attestation_document_is_a_network_error_after_one_retry() {
    // The retry comes one second after the first failure, on real time:
    // the public constructor has no other clock.
    let (host, accepted) = plain_server(b"HTTP/1.1 200 OK\r\n\r\nnot a TLS server").await;
    for transport in [Transport::Tls, Transport::Ehbp { proxy_url: None }] {
        let before = accepted.load(Ordering::SeqCst);
        let connect = EnclaveHttpClient::builder(host.as_str(), Trust::repo("owner/name"))
            .transport(transport.clone())
            .connect();
        let error = tokio::time::timeout(PATIENCE, connect)
            .await
            .expect("connect neither succeeded nor failed in time")
            .expect_err("no client");
        assert_eq!(error.kind(), ErrorKind::Network, "{error}");
        assert!(!error.is_timeout(), "{error}");
        assert!(error.source().is_some());
        let first = error.earlier_attempt().expect("the first attempt");
        assert_eq!(first.kind(), ErrorKind::Network);
        assert_eq!(accepted.load(Ordering::SeqCst) - before, 2, "{transport:?}");
    }
}

#[tokio::test]
async fn connecting_to_an_enclave_that_never_answers_ends_at_the_timeout() {
    let (host, accepted) = plain_server(b"").await;
    let started = std::time::Instant::now();
    let connect = EnclaveHttpClient::builder(host.as_str(), Trust::repo("org/repo"))
        .timeout(Duration::from_millis(300))
        .connect();
    let error = tokio::time::timeout(PATIENCE, connect)
        .await
        .expect("connect neither succeeded nor failed in time")
        .expect_err("no client");
    assert_eq!(error.kind(), ErrorKind::Network, "{error}");
    assert!(error.is_timeout(), "{error}");
    // Well before the bound on fetching a document, and before any retry.
    assert!(started.elapsed() < Duration::from_secs(10));
    assert_eq!(accepted.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn a_router_client_checks_its_options_before_any_io() {
    let proxy = |url: &str| {
        RouterHttpClient::builder().transport(Transport::Ehbp {
            proxy_url: Some(url.into()),
        })
    };
    let cases: Vec<(RouterHttpClientBuilder, &str)> = vec![
        (proxy(""), "invalid proxy URL"),
        (proxy("http://proxy.invalid/"), "HTTP is allowed only"),
        (proxy("https://user:hunter2@proxy.invalid/"), "user name"),
        (
            RouterHttpClient::builder().user_cache_secret(""),
            "user cache secret is empty",
        ),
        (
            RouterHttpClient::builder().timeout(Duration::ZERO),
            "timeout is zero",
        ),
    ];
    for (builder, reason) in cases {
        let message = router_refusal(builder).await;
        assert!(message.contains(reason), "{message}");
        assert!(!message.contains("hunter2"), "{message}");
    }
}

#[test]
fn a_gateway_client_checks_its_options() {
    let url = |url: &str| GatewayHttpClient::builder().url(url);
    let pin = |model: &str, project: &str| {
        GatewayHttpClient::builder().model_pin(model, ModelPin::project(project))
    };
    let exact = format!("tinfoil-inference/m@v1@sha256:{}", "ab".repeat(32));
    for accepted in [pin("m", "tinfoil-inference/m"), pin("m", &exact)] {
        accepted.build().expect("a client");
    }
    let cases: Vec<(GatewayHttpClientBuilder, &str)> = vec![
        (url(""), "invalid gateway URL"),
        (url("gateway.invalid"), "invalid gateway URL"),
        (url("http://gateway.invalid/"), "HTTP is allowed only"),
        (url("https://user:hunter2@gateway.invalid/"), "user name"),
        (url("https://gateway.invalid/?key=hunter2"), "query"),
        (url("https://gateway.invalid/#"), "fragment"),
        (
            GatewayHttpClient::builder().user_cache_secret(""),
            "user cache secret is empty",
        ),
        (
            GatewayHttpClient::builder().timeout(Duration::ZERO),
            "timeout is zero",
        ),
        (pin("", "tinfoil-inference/m"), "empty model"),
        (pin(" ", "tinfoil-inference/m"), "empty model"),
        (pin("m", ""), "must belong to tinfoil-inference/"),
        (pin("m", "tinfoilsh/m"), "must belong to tinfoil-inference/"),
        (pin("m", "tinfoil-inference/m@"), "reference"),
        (pin("m", "tinfoil-inference/m@sha256:bad"), "reference"),
    ];
    for (builder, reason) in cases {
        let error = builder.build().expect_err("no client");
        assert_eq!(error.kind(), ErrorKind::Configuration, "{error}");
        let message = error.to_string();
        assert!(message.contains(reason), "{message}");
        assert!(!message.contains("hunter2"), "{message}");
    }
}

/// A local HTTP server that counts its connections and answers each
/// request, once it has read the request's head, with `status` and `body`.
async fn http_server(status: &'static str, body: &'static str) -> (String, Arc<AtomicUsize>) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("a local port");
    let host = format!(
        "127.0.0.1:{}",
        listener.local_addr().expect("an address").port()
    );
    let accepted = Arc::new(AtomicUsize::new(0));
    let count = Arc::clone(&accepted);
    tokio::spawn(async move {
        loop {
            let Ok((mut socket, _)) = listener.accept().await else {
                return;
            };
            count.fetch_add(1, Ordering::SeqCst);
            tokio::spawn(async move {
                let mut head = Vec::new();
                let mut buffer = [0u8; 4096];
                while !head.windows(4).any(|window| window == b"\r\n\r\n") {
                    match socket.read(&mut buffer).await {
                        Ok(0) | Err(_) => return,
                        Ok(read) => head.extend_from_slice(buffer.get(..read).unwrap_or_default()),
                    }
                }
                let answer = format!(
                    "HTTP/1.1 {status}\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = socket.write_all(answer.as_bytes()).await;
                let _ = socket.shutdown().await;
            });
        }
    });
    (host, accepted)
}

#[tokio::test]
async fn a_gateway_client_is_built_without_io_and_stays_on_its_gateway() {
    let (host, accepted) = http_server("200 OK", r#"{"object":"list","data":[]}"#).await;
    let default = GatewayHttpClient::builder().build().expect("a client");
    assert_eq!(
        default.base_url().as_str(),
        "https://inference-gateway.tinfoil.sh/"
    );
    for mount in ["mount", "mount/"] {
        let client = GatewayHttpClient::builder()
            .url(format!("http://{host}/{mount}"))
            .model_pin("unserved", ModelPin::project("tinfoil-inference/unserved"))
            .build()
            .expect("a client");
        assert_eq!(client.base_url().as_str(), format!("http://{host}/mount/"));
        assert!(client.replicas().is_empty());
    }
    let client = GatewayHttpClient::builder()
        .url(format!("http://{host}/mount"))
        .catalog(|| Arc::new(Catalog::new()))
        .build()
        .expect("a client");
    assert_eq!(
        accepted.load(Ordering::SeqCst),
        0,
        "a gateway client is built without network I/O"
    );

    // A model that the catalog does not list is refused without I/O, and
    // so is a request to another origin.
    let unlisted = client
        .ensure_verified("unlisted")
        .await
        .expect_err("no entry");
    assert_eq!(unlisted.kind(), ErrorKind::Configuration, "{unlisted}");
    let elsewhere = client
        .get("https://elsewhere.invalid/v1/models")
        .bearer_auth("key")
        .send()
        .await
        .expect_err("another origin");
    assert_eq!(elsewhere.kind(), ErrorKind::Configuration, "{elsewhere}");
    assert_eq!(accepted.load(Ordering::SeqCst), 0);

    // The model list is the gateway's own answer.
    let listing = client
        .get(client.base_url().join("v1/models").expect("a URL"))
        .bearer_auth("key")
        .send();
    let listed = tokio::time::timeout(PATIENCE, listing)
        .await
        .expect("the gateway answers in time")
        .expect("a response");
    assert_eq!(listed.status(), 200);
    let body = tokio::time::timeout(PATIENCE, listed.text())
        .await
        .expect("the body arrives in time")
        .expect("a body");
    assert_eq!(body, r#"{"object":"list","data":[]}"#);
    assert_eq!(accepted.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn a_gateway_that_does_not_serve_a_model_answers_the_request_itself() {
    const NOT_SERVED: &str = r#"{"error":{"message":"model not found"}}"#;
    let (host, accepted) = http_server("404 Not Found", NOT_SERVED).await;
    let client = GatewayHttpClient::builder()
        .url(format!("http://{host}/"))
        .build()
        .expect("a client");
    let request = client
        .post(
            client
                .base_url()
                .join("v1/chat/completions")
                .expect("a URL"),
        )
        .bearer_auth("key")
        .json(&serde_json::json!({"model": "unserved", "messages": []}))
        .send();
    let response = tokio::time::timeout(PATIENCE, request)
        .await
        .expect("the gateway answers in time")
        .expect("the gateway's answer");
    assert_eq!(response.status(), 404);
    let body = tokio::time::timeout(PATIENCE, response.text())
        .await
        .expect("the body arrives in time")
        .expect("a body");
    assert_eq!(body, NOT_SERVED);
    assert_eq!(accepted.load(Ordering::SeqCst), 1);
    assert!(client.replicas().is_empty());

    // A verification that no request started has no response to return.
    let error = tokio::time::timeout(PATIENCE, client.ensure_verified("unserved"))
        .await
        .expect("the gateway answers in time")
        .expect_err("no replica");
    assert_eq!(error.kind(), ErrorKind::Configuration, "{error}");
    assert!(error.to_string().contains("unserved"), "{error}");
}

#[tokio::test]
async fn a_catalog_is_fetched_under_the_gateways_url() {
    const CATALOG: &str = r#"{"served":{"project":"tinfoil-inference/served","repo":"tinfoilsh/served","hosts":["a.example"]},"legacy":{"repo":"tinfoilsh/legacy","hosts":["b.example"]}}"#;
    let (host, accepted) = http_server("200 OK", CATALOG).await;
    let fetching = fetch_catalog(format!("http://{host}/mount"));
    let catalog = tokio::time::timeout(PATIENCE, fetching)
        .await
        .expect("the gateway answers in time")
        .expect("a catalog");
    assert_eq!(accepted.load(Ordering::SeqCst), 1);
    let served = CatalogEntry {
        project: Some("tinfoil-inference/served".to_owned()),
        hosts: vec!["a.example".to_owned()],
    };
    assert_eq!(catalog, Catalog::from([("served".to_owned(), served)]));

    let refused = fetch_catalog("http://gateway.invalid/")
        .await
        .expect_err("a plaintext URL");
    assert_eq!(refused.kind(), ErrorKind::Configuration, "{refused}");
}

#[tokio::test]
async fn an_empty_repository_pin_is_refused_before_any_io() {
    // `.invalid` never resolves, so a connection attempt could not pass
    // for the refusal.
    let error = EnclaveHttpClient::connect("enclave.invalid", Trust::repo(""))
        .await
        .expect_err("an empty pin is refused");
    assert_eq!(error.kind(), ErrorKind::Configuration);
    assert!(
        error.to_string().contains("requires a repository"),
        "{error}"
    );

    let error = EnclaveHttpClient::builder("enclave.invalid", Trust::repo(""))
        .connect()
        .await
        .expect_err("an empty pin is refused");
    assert!(
        error.to_string().contains("requires a repository"),
        "{error}"
    );
}

#[test]
fn the_callers_of_the_async_surface_compile() {
    // The functions above are compiled, which is the check; they are not
    // run, because they would open connections.
    let _ = enclave_client;
    let _ = router_client;
    let _ = gateway_client;
}

#[cfg(feature = "openai")]
mod openai {
    use super::*;

    use futures_core::Stream;
    use serde_json::{Value, json};
    use tinfoil::async_openai::config::OpenAIConfig;
    use tinfoil::async_openai::error::OpenAIError;
    use tinfoil::audio::{CreateTranscriptionRequest, CreateTranscriptionResponseJson};
    use tinfoil::chat::{ImageUrl, InputAudio, InputAudioFormat};
    use tinfoil::embeddings::CreateEmbeddingRequestArgs;
    use tinfoil::multimodal::{ImageUrlExt, InputAudioExt};
    use tinfoil::sse::{EventStream, parse_event_stream};
    use tinfoil::{
        AttestedHttpClient, Client, OpenAIClient, OpenAIOptions, RelaxedChat,
        RelaxedChatRequestBuilder, RelaxedResponse, RelaxedStream, RelaxedStreamChunk,
        RelaxedToolCall,
    };

    type OpenAI = tinfoil::async_openai::Client<OpenAIConfig>;

    fn derefs<T: std::ops::Deref<Target = OpenAI>>() {}

    #[test]
    fn the_openai_client_is_a_handle_that_derefs_to_async_openai() {
        handle::<OpenAIClient>();
        handle::<AttestedHttpClient>();
        derefs::<OpenAIClient>();
        // The drop-in name is the same type.
        let _: fn(Client) -> OpenAIClient = |client| client;

        // `new` takes either HTTP client, or the enum itself.
        let _: fn(EnclaveHttpClient, OpenAIOptions, OpenAIConfig) -> Result<OpenAIClient, Error> =
            |http, options, config| OpenAIClient::new(http, options, config);
        let _: fn(RouterHttpClient, OpenAIOptions, OpenAIConfig) -> Result<OpenAIClient, Error> =
            |http, options, config| OpenAIClient::new(http, options, config);
        let _: fn(AttestedHttpClient, OpenAIOptions, OpenAIConfig) -> Result<OpenAIClient, Error> =
            |http, options, config| OpenAIClient::new(http, options, config);
        let _: for<'a> fn(&'a OpenAIClient) -> &'a AttestedHttpClient = OpenAIClient::http_client;
        let _: for<'a> fn(&'a OpenAIClient) -> &'a Url = OpenAIClient::base_url;
        let _: for<'a> fn(&'a OpenAIClient) -> RelaxedChat<'a> = OpenAIClient::chat_relaxed;
        let _: for<'a> fn(&'a OpenAIError) -> Option<&'a Error> = Error::from_openai;

        let _: for<'a> fn(&'a AttestedHttpClient) -> &'a Url = AttestedHttpClient::base_url;
        let _: for<'a> fn(&'a AttestedHttpClient) -> &'a str = AttestedHttpClient::enclave;
        let _: fn(&AttestedHttpClient) -> Result<VerificationReport, Error> =
            AttestedHttpClient::last_verification_attempt;
        let _: fn(&AttestedHttpClient) -> Option<VerificationReport> =
            AttestedHttpClient::current_verification;

        let options = OpenAIOptions {
            api_path: Some("/v1/".into()),
        };
        assert_eq!(OpenAIOptions::default().api_path, None);
        let _ = options;
    }

    #[test]
    fn the_relaxed_types_and_the_multimodal_helpers_need_no_client() {
        let body: Value = RelaxedChatRequestBuilder::new()
            .model("m")
            .messages([json!({"role": "user", "content": "hi"})])
            .push_message(json!({"role": "user", "content": "more"}))
            .web_search()
            .web_search_with_options(json!({}))
            .pii_check()
            .pii_check_with_options(json!({}))
            .structured_outputs_choice(["yes", "no"])
            .structured_outputs_regex("a+")
            .response_format_json_schema("answer", json!({"type": "object"}))
            .set("seed", 7)
            .build();
        assert_eq!(body.get("model"), Some(&json!("m")));
        let _: Value = RelaxedChatRequestBuilder::default().into();

        let response = RelaxedResponse::from_value(json!({"choices": []}));
        let _: Option<&str> = response.content();
        let _: Option<&str> = response.finish_reason();
        let _: &[Value] = response.tool_calls();
        let _: &[Value] = response.annotations();
        let _: Option<&str> = response.model();
        let _: Option<&str> = response.id();
        let _: usize = response.choices_len();
        let calls: Vec<RelaxedToolCall> = response.typed_tool_calls();
        for call in &calls {
            let _: (&Option<String>, &Option<String>, &String) =
                (&call.id, &call.function_name, &call.arguments_raw);
            let _: Result<Value, serde_json::Error> = call.arguments();
        }
        let _: &Value = response.raw();
        let _: Value = response.into_raw();

        let chunk = RelaxedStreamChunk::from_value(json!({"type": "web_search_call"}));
        let _: Option<&str> = chunk.event_type();
        let _: bool = chunk.is_vendor_event();
        let _: Option<&str> = chunk.delta_content();
        let _: &[Value] = chunk.tool_call_deltas();
        let _: &[Value] = chunk.annotation_deltas();
        let _: Option<&str> = chunk.finish_reason();
        let _: &Value = chunk.raw();
        let _: Value = chunk.into_raw();

        let image: ImageUrl = ImageUrl::from_bytes(b"abc", "image/png");
        assert!(image.url.starts_with("data:image/png;base64,"));
        let _: ImageUrl = ImageUrl::from_base64("YWJj", "image/png");
        let _: std::io::Result<ImageUrl> = ImageUrl::from_path("missing.png");
        let audio: InputAudio = InputAudio::from_bytes(b"abc", InputAudioFormat::Mp3);
        assert_eq!(audio.data, "YWJj");
        let _: std::io::Result<InputAudio> = InputAudio::from_path("missing.mp3");
    }

    /// The OpenAI clients, as a caller writes them.
    async fn openai_clients(
        key: String,
        transcription: CreateTranscriptionRequest,
    ) -> Result<(), Box<dyn StdError>> {
        // The drop-in.
        let client: Client = send(Client::connect(OpenAIConfig::new().with_api_key(&key))).await?;
        let router: &AttestedHttpClient = client.http_client();
        let _: VerificationReport = router.ensure_verified().await?;
        let _: VerificationReport = router.reverify().await?;
        match router {
            AttestedHttpClient::Router(router) => {
                let _: &RouterHttpClient = router;
            }
            AttestedHttpClient::Enclave(_) => unreachable!("the drop-in is over a router"),
            _ => {}
        }
        let _: Response = router.get(client.base_url().join("models")?).send().await?;

        // `async_openai`'s own API, through `Deref`.
        let request = CreateEmbeddingRequestArgs::default()
            .model("nomic-embed-text")
            .input("hello")
            .build()?;
        match client.embeddings().create(request).await {
            Ok(_) => {}
            Err(error) => match Error::from_openai(&error) {
                Some(cause) => assert_ne!(cause.kind(), ErrorKind::Configuration),
                None => return Err(error.into()),
            },
        }

        // The shortcuts.
        let text: CreateTranscriptionResponseJson = send(client.transcribe(transcription)).await?;
        let vectors: Vec<Vec<f32>> =
            send(client.embed_batch("nomic-embed-text", ["a", "b"])).await?;
        let _ = (text, vectors);

        // The relaxed chat.
        let relaxed: RelaxedChat<'_> = client.chat_relaxed();
        let body: RelaxedChatRequestBuilder = relaxed.request().model("m");
        let response: RelaxedResponse = relaxed.create(body.clone()).await?;
        let stream: RelaxedStream = relaxed.create_stream(body.build()).await?;
        fn chunks(_: &impl Stream<Item = Result<RelaxedStreamChunk, OpenAIError>>) {}
        chunks(&stream);
        let _ = response;

        // A raw event stream of the caller's own.
        let raw: Response = router.get(client.base_url().clone()).send().await?;
        let events: EventStream = parse_event_stream(raw.bytes_stream());
        fn values(_: &impl Stream<Item = Result<Value, OpenAIError>>) {}
        values(&events);

        // An explicit enclave, through a proxy, with its own API path.
        let config = OpenAIConfig::new().with_api_key(&key);
        let http = send(
            EnclaveHttpClient::builder("enclave.example.com", Trust::repo("org/repo"))
                .transport(Transport::Ehbp {
                    proxy_url: Some("https://proxy.example.com/".into()),
                })
                .connect(),
        )
        .await?;
        let options = OpenAIOptions {
            api_path: Some("/openai/v1/".into()),
        };
        let enclave: OpenAIClient = OpenAIClient::new(http, options, config.clone())?;
        let _: &AttestedHttpClient = enclave.http_client();

        // The router, configured.
        let http = send(
            RouterHttpClient::builder()
                .transport(Transport::Tls)
                .policy(Policy::default())
                .verification_check(check)
                .user_cache_secret("opaque-random-value")
                .timeout(Duration::from_secs(60))
                .connect(),
        )
        .await?;
        let configured = OpenAIClient::new(http, OpenAIOptions::default(), config)?;
        let _ = configured.chat_relaxed();
        Ok(())
    }

    /// Each `openai-*` feature adds its API family to the OpenAI clients.
    fn api_families(client: &OpenAIClient) {
        // In the `openai` feature itself.
        let _ = client.chat();
        let _ = client.embeddings();
        let _ = client.audio();
        let _ = client.responses();
        #[cfg(feature = "openai-administration")]
        let _ = client.admin();
        #[cfg(feature = "openai-batches")]
        let _ = client.batches();
        #[cfg(feature = "openai-chatkit")]
        let _ = client.chatkit();
        #[cfg(feature = "openai-completions")]
        let _ = client.completions();
        #[cfg(feature = "openai-containers")]
        let _ = client.containers();
        #[cfg(feature = "openai-evals")]
        let _ = client.evals();
        #[cfg(feature = "openai-files")]
        let _ = client.files();
        #[cfg(feature = "openai-fine-tuning")]
        let _ = client.fine_tuning();
        #[cfg(feature = "openai-models")]
        let _ = client.models();
        #[cfg(feature = "openai-moderations")]
        let _ = client.moderations();
        #[cfg(feature = "openai-skills")]
        let _ = client.skills();
        #[cfg(feature = "openai-uploads")]
        let _ = client.uploads();
        #[cfg(feature = "openai-vector-stores")]
        let _ = client.vector_stores();
        #[cfg(feature = "openai-safety")]
        let _ = client.safety();
        #[cfg(feature = "openai-content-provenance-checks")]
        let _ = client.content_provenance_checks();
    }

    #[test]
    fn the_callers_of_the_openai_surface_compile() {
        let _ = openai_clients;
        let _ = api_families;
    }
}
