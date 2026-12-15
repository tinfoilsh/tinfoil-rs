//! The gateway client over the real EHBP mode, the real selection request
//! and the real carrier of the model list, against a local server that
//! plays the gateway and, behind it, replicas that share one HPKE key.

use std::sync::atomic::{AtomicUsize, Ordering};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

use super::*;
use crate::fetchers::AttestationRelay;
use crate::internal::gateway::routes::select_at;
use crate::internal::transport::ehbp::tests::{
    Key, PATIENCE, Reply, Seen, Server, evidence, key, mode, serve,
};

const SECRET: &str = "test-secret";
const CALLER: &str = "Bearer test-api-key";
const BODY: &str = r#"{"model":"test-model","prompt_cache_key":"spec","messages":[{"role":"user","content":"hello"}]}"#;
const SALT: &str = "DpKycpNLBpMrAyjpNCVBx66rSpZVwsZJPz5Ty66bBy8";
const PREFIX: &str = "bb740d0959bbedefd64313c549e35475238b35a15920b0e05745a5e7a1895ec0";
/// Two access tokens of the subject `test-api-key`.
const TOKEN: &str = "Bearer eyJhbGciOiJFUzI1NiIsInR5cCI6ImF0K2p3dCJ9.eyJzdWIiOiJ0ZXN0LWFwaS1rZXkiLCJleHAiOjF9.c2lnbmF0dXJl";
const RENEWED_TOKEN: &str = "Bearer eyJhbGciOiJFUzI1NiIsInR5cCI6ImFwcGxpY2F0aW9uL0FUK0pXVCJ9.eyJleHAiOjIsInN1YiI6InRlc3QtYXBpLWtleSJ9.YW5vdGhlciBzaWduYXR1cmU";
const ONE: &str = "0123456789abcdef0123456789abcdef";
const TWO: &str = "fedcba9876543210fedcba9876543210";
const SELECTED_DOCUMENT: &str = "the document of the selected replica";

/// Replicas that hold `hpke`. A replica verifies from the document that
/// comes with its selection, and otherwise from the answer of the
/// gateway's attestation relay, fetched as the clients fetch it.
fn replicas(gateway_url: &Url, hpke: &Key, clock: &Clock) -> EnclaveFor<Record> {
    let relay = AttestationRelay::new(gateway_url.as_str()).unwrap();
    let (hpke, clock) = (hpke.public_hex.clone(), clock.clone());
    Arc::new(move |replica: &ReplicaKey, notify: Notify<Record>| {
        authority_url(&replica.label)?;
        let name = leaked(&replica.label);
        let verified = Record {
            expires: Some(clock() + HOUR),
            ..evidence(name, Some(&hpke))
        };
        let source: EvidenceSource<Record> = {
            let (relay, verified) = (relay.clone(), verified.clone());
            Arc::new(move || {
                let (relay, verified) = (relay.clone(), verified.clone());
                Box::pin(async move {
                    let nonce = crate::verifier::random_nonce().unwrap();
                    let document = fetch::relayed(relay.document_url(name, &nonce)?).await?;
                    let relayed = format!("relayed for {name} and {}", lower_hex(&nonce));
                    if document != relayed.as_bytes() {
                        return Err(Error::attestation("another replica's document"));
                    }
                    Ok(verified)
                })
            })
        };
        let documents: VerifyDocument<Record> = Arc::new(move |document, _| {
            if document != SELECTED_DOCUMENT.as_bytes() {
                return Err(Error::attestation("another document"));
            }
            Ok(verified.clone())
        });
        Ok(
            Enclave::from_source(&replica.label, source, None, clock.clone())
                .verifying_documents(documents)
                .notifying(notify),
        )
    })
}

/// The value of the query parameter `name` of a request target.
fn query(target: &str, name: &str) -> Option<String> {
    let url = Url::parse(&format!("http://gateway.example{target}")).ok()?;
    url.query_pairs()
        .find(|(have, _)| have == name)
        .map(|(_, value)| value.into_owned())
}

/// What the gateway itself answers: a selection of `ONE` for the
/// `tinfoil-inference` project of the model, a relayed document, and the
/// model list. `None` for a request that it forwards to a replica.
fn gateway_answer(seen: &Seen) -> Option<Reply> {
    let path = seen.target.split('?').next().unwrap_or_default();
    if path == "/mount/replica-attestation" {
        return Some(
            Reply::ok(SELECTED_DOCUMENT)
                .header("x-tinfoil-seal", ONE)
                .header("x-tinfoil-project", PROJECT)
                .plaintext(),
        );
    }
    if path == "/mount/.well-known/tinfoil-attestation" {
        let (label, nonce) = (
            query(&seen.target, "enclave")?,
            query(&seen.target, "nonce")?,
        );
        return Some(Reply::ok(&format!("relayed for {label} and {nonce}")).plaintext());
    }
    if seen.method == "GET" && !seen.sealed && path.ends_with("/models") {
        return Some(Reply::ok(r#"{"object":"list","data":[]}"#).plaintext());
    }
    None
}

/// A client of the gateway that `server` plays, mounted under `/mount/`,
/// with the caller's `catalog` when there is one.
fn client(server: &Server, hpke: &Key, catalog: Option<Catalog>) -> GatewayClient<Record> {
    let gateway_url = server.url("mount/");
    let source = match catalog {
        Some(catalog) => {
            let catalog = Arc::new(catalog);
            Source::Catalog(Arc::new(move || Arc::clone(&catalog)))
        }
        None => Source::Gateway {
            select: select_at(gateway_url.clone()),
            routes: Routes::default(),
        },
    };
    let config = Config {
        source,
        pins: Pins::default(),
        enclave_for: replicas(&gateway_url, hpke, &tokio_clock()),
        observer: None,
        mode: Arc::new(mode()),
        secret: Some(Secret::new(SECRET)),
        plain: plain_carrier(&gateway_url).unwrap(),
        gateway_url,
    };
    GatewayClient::new(config, Some(PATIENCE)).unwrap()
}

fn chat(server: &Server) -> Request {
    let mut request = json(server.url("mount/v1/chat/completions").as_str(), BODY);
    request
        .headers_mut()
        .insert(AUTHORIZATION, HeaderValue::from_static(CALLER));
    request
}

#[tokio::test]
async fn a_request_is_sealed_to_the_replica_that_the_gateway_selects() {
    let hpke = key(1);
    let server = serve(&hpke, |seen| {
        gateway_answer(seen).unwrap_or_else(|| Reply::ok("a sealed answer"))
    })
    .await;
    let client = client(&server, &hpke, None);
    assert_eq!(server.accepted(), 0, "a client is made without network I/O");

    let response = client.execute(chat(&server)).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(response.text().await.unwrap(), "a sealed answer");

    let seen = server.seen();
    assert_eq!(seen.len(), 2, "{seen:?}");
    let selection = &seen[0];
    assert_eq!(selection.method, "GET");
    let nonce = query(&selection.target, "nonce").unwrap();
    assert_eq!(
        selection.target,
        format!("/mount/replica-attestation?nonce={nonce}")
    );
    assert_eq!(nonce.len(), 2 * NONCE_SIZE);
    assert_eq!(selection.header("x-tinfoil-model"), Some(MODEL));
    assert_eq!(selection.header("authorization"), Some(CALLER));
    assert_eq!(selection.header("x-tinfoil-cache-prefix"), Some(PREFIX));
    assert!(selection.header("tinfoil-sdk").is_some());
    assert!(!selection.sealed);

    let sealed = &seen[1];
    assert_eq!(
        (sealed.method.as_str(), sealed.target.as_str()),
        ("POST", "/mount/v1/chat/completions")
    );
    assert!(sealed.sealed);
    assert_eq!(sealed.header("x-tinfoil-seal"), Some(ONE));
    assert_eq!(sealed.header("x-tinfoil-model"), Some(MODEL));
    assert_eq!(sealed.header("x-tinfoil-cache-prefix"), Some(PREFIX));
    assert_eq!(
        sealed.header("x-tinfoil-enclave-url"),
        Some(format!("https://{ONE}").as_str())
    );
    assert_eq!(sealed.header("expect"), None);
    assert_eq!(
        String::from_utf8(sealed.body.clone()).unwrap(),
        format!(
            r#"{{"model":"test-model","prompt_cache_key":"spec","messages":[{{"role":"user","content":"hello"}}],"cache_salt":"{SALT}"}}"#
        )
    );
    for request in &seen {
        let wire = String::from_utf8_lossy(&request.wire);
        assert!(!wire.contains(SECRET) && !wire.contains("hello"));
        for (name, value) in &request.headers {
            assert!(!value.contains(SECRET), "{name}");
        }
    }

    // The caller's replica serves its next request without the gateway's
    // help, and another credential asks for its own.
    client.execute(chat(&server)).await.unwrap();
    assert_eq!(server.seen().len(), 3);
    let mut other = chat(&server);
    other
        .headers_mut()
        .insert(AUTHORIZATION, HeaderValue::from_static("Bearer another"));
    client.execute(other).await.unwrap();
    let seen = server.seen();
    assert_eq!(seen.len(), 5);
    assert_eq!(seen[3].header("authorization"), Some("Bearer another"));
    assert!(
        seen[3]
            .target
            .starts_with("/mount/replica-attestation?nonce=")
    );
    assert_ne!(query(&seen[3].target, "nonce").unwrap(), nonce);
}

/// Two access tokens of one subject share a cache salt and a cache prefix,
/// and nothing else: each is its own caller, asks for its own replica and
/// goes to the gateway as it is.
#[tokio::test]
async fn tokens_of_one_subject_share_a_cache_scope_and_nothing_else() {
    let hpke = key(6);
    let server = serve(&hpke, |seen| {
        gateway_answer(seen).unwrap_or_else(|| Reply::ok("a sealed answer"))
    })
    .await;
    let client = client(&server, &hpke, None);
    for authorization in [TOKEN, RENEWED_TOKEN] {
        let mut request = chat(&server);
        request
            .headers_mut()
            .insert(AUTHORIZATION, HeaderValue::from_static(authorization));
        client.execute(request).await.unwrap();
    }

    let seen = server.seen();
    let sent: Vec<_> = seen
        .iter()
        .map(|seen| {
            (
                seen.target.split('?').next().unwrap(),
                seen.header("authorization"),
                seen.header("x-tinfoil-cache-prefix"),
            )
        })
        .collect();
    let selection = "/mount/replica-attestation";
    let sealed = "/mount/v1/chat/completions";
    assert_eq!(
        sent,
        [
            (selection, Some(TOKEN), Some(PREFIX)),
            (sealed, Some(TOKEN), Some(PREFIX)),
            (selection, Some(RENEWED_TOKEN), Some(PREFIX)),
            (sealed, Some(RENEWED_TOKEN), Some(PREFIX)),
        ],
        "a renewed token is another caller, with the prefix of the subject"
    );
    for sealed in [&seen[1], &seen[3]] {
        let body: serde_json::Value = serde_json::from_slice(&sealed.body).unwrap();
        assert_eq!(body["cache_salt"], SALT);
    }
}

/// The gateway's refusal to select a replica is its answer to the request:
/// the caller gets it as the response, and nothing is verified or sealed.
/// A verification that no request started has no response, and fails.
#[tokio::test]
async fn a_refusal_to_select_a_replica_is_the_response_of_the_request() {
    const NOT_SERVED: &str = r#"{"error":{"message":"model not found","code":"model_not_found"}}"#;
    const UNAVAILABLE: &str = r#"{"error":{"message":"no healthy replica","code":"unavailable"}}"#;
    let cases = [
        (StatusCode::NOT_FOUND, NOT_SERVED, ErrorKind::Configuration),
        (
            StatusCode::SERVICE_UNAVAILABLE,
            UNAVAILABLE,
            ErrorKind::Network,
        ),
    ];
    for (status, body, unverified) in cases {
        let hpke = key(7);
        let server = serve(&hpke, move |_| {
            Reply::ok(body)
                .status(status.as_u16())
                .header("content-type", "application/json")
                .header("retry-after", "7")
                .plaintext()
        })
        .await;
        let client = client(&server, &hpke, None);
        let response = client.execute(chat(&server)).await.unwrap();
        assert_eq!(response.status(), status);
        assert_eq!(response.headers()["content-type"], "application/json");
        assert_eq!(response.headers()["retry-after"], "7");
        assert_eq!(response.text().await.unwrap(), body);

        let seen = server.seen();
        assert_eq!(seen.len(), 1, "{status}: {seen:?}");
        assert!(
            seen[0]
                .target
                .starts_with("/mount/replica-attestation?nonce="),
            "{status}: {}",
            seen[0].target
        );
        assert_eq!(seen[0].header("authorization"), Some(CALLER));
        assert!(!seen[0].sealed);
        assert!(client.replicas().is_empty(), "{status}");

        // Where the client has not yet guarded the body, the response
        // names the request that it answers.
        let request = chat(&server);
        let url = request.url().clone();
        let unguarded = client.chain.round_trip(request).await.unwrap();
        assert_eq!((unguarded.status(), unguarded.url()), (status, &url));

        for error in [
            client.ensure_verified(MODEL).await.unwrap_err(),
            client.reverify(MODEL).await.unwrap_err(),
        ] {
            assert_eq!(error.kind(), unverified, "{status}: {error}");
            assert!(error.to_string().contains(MODEL), "{error}");
        }
        assert!(client.replicas().is_empty(), "{status}");
    }
}

/// A refusal does not replace the failure of a replica that the gateway
/// selected before, for a request or for a verification that no request
/// started.
#[tokio::test]
async fn a_refusal_after_a_replica_failed_verification_does_not_replace_the_failure() {
    let hpke = key(10);
    let server = serve(&hpke, |seen| {
        if query(&seen.target, "exclude").is_some() {
            Reply::ok(r#"{"error":{"message":"no healthy replica"}}"#)
                .status(503)
                .header("retry-after", "7")
                .plaintext()
        } else {
            Reply::ok("the document of another replica")
                .header("x-tinfoil-seal", ONE)
                .header("x-tinfoil-project", PROJECT)
                .plaintext()
        }
    })
    .await;
    let client = client(&server, &hpke, None);
    let error = client.execute(chat(&server)).await.unwrap_err();
    assert_eq!(error.kind(), ErrorKind::Attestation, "{error}");
    assert!(error.to_string().contains(ONE), "{error}");
    let seen = server.seen();
    assert_eq!(seen.len(), 2, "{seen:?}");
    assert_eq!(query(&seen[0].target, "exclude"), None);
    assert_eq!(query(&seen[1].target, "exclude").as_deref(), Some(ONE));

    let error = client.ensure_verified(MODEL).await.unwrap_err();
    assert_eq!(error.kind(), ErrorKind::Attestation, "{error}");
    assert_eq!(server.seen().len(), 4);
}

/// A redirect of the selection is not the gateway's answer to the request:
/// the selection carries the credential, and fails.
#[tokio::test]
async fn a_redirect_of_the_selection_fails_the_request() {
    let hpke = key(8);
    let server = serve(&hpke, |seen| {
        if seen.target.starts_with("/mount/replica-attestation?") {
            Reply::ok("moved")
                .status(307)
                .header("location", "/mount/elsewhere")
                .plaintext()
        } else {
            Reply::ok("the answer of a redirect's target").plaintext()
        }
    })
    .await;
    let client = client(&server, &hpke, None);
    let error = client.execute(chat(&server)).await.unwrap_err();
    assert_eq!(error.kind(), ErrorKind::Network, "{error}");
    assert_eq!(server.seen().len(), 1, "the redirect is not followed");
}

#[tokio::test]
async fn a_request_that_names_no_model_reaches_no_gateway() {
    let hpke = key(9);
    let server = serve(&hpke, |_| Reply::ok("an answer").plaintext()).await;
    let client = client(&server, &hpke, None);
    for body in [r#"{"messages":[]}"#, r#"{"model":7}"#, "[]", "not JSON"] {
        let mut request = json(server.url("mount/v1/chat/completions").as_str(), body);
        request
            .headers_mut()
            .insert(AUTHORIZATION, HeaderValue::from_static(CALLER));
        let error = client.execute(request).await.unwrap_err();
        assert_eq!(error.kind(), ErrorKind::Configuration, "{body}: {error}");
        assert!(error.to_string().contains("names no model"), "{error}");
    }
    assert_eq!(server.accepted(), 0, "nothing is sent to the gateway");
}

#[tokio::test]
async fn a_seal_redirect_fetches_the_named_replicas_document_through_the_gateway() {
    let hpke = key(2);
    let server = serve(&hpke, |seen| {
        gateway_answer(seen).unwrap_or_else(|| {
            if seen.header("x-tinfoil-seal") == Some(ONE) {
                Reply::ok("")
                    .status(412)
                    .header("x-tinfoil-seal", TWO)
                    .plaintext()
            } else {
                Reply::ok("the second replica's answer")
            }
        })
    })
    .await;
    let client = client(&server, &hpke, None);
    let response = client.execute(chat(&server)).await.unwrap();
    assert_eq!(
        response.text().await.unwrap(),
        "the second replica's answer"
    );

    let seen = server.seen();
    let targets: Vec<&str> = seen
        .iter()
        .map(|seen| seen.target.split('?').next().unwrap())
        .collect();
    assert_eq!(
        targets,
        [
            "/mount/replica-attestation",
            "/mount/v1/chat/completions",
            "/mount/.well-known/tinfoil-attestation",
            "/mount/v1/chat/completions",
        ]
    );
    let relayed = &seen[2];
    assert_eq!(query(&relayed.target, "enclave").as_deref(), Some(TWO));
    assert_eq!(
        relayed.header("authorization"),
        None,
        "no credential is relayed"
    );
    assert_eq!(relayed.header("x-tinfoil-model"), None);
    let (first, second) = (&seen[1], &seen[3]);
    assert_eq!(first.header("x-tinfoil-seal"), Some(ONE));
    assert_eq!(second.header("x-tinfoil-seal"), Some(TWO));
    assert_eq!(
        second.header("x-tinfoil-enclave-url"),
        Some(format!("https://{TWO}").as_str())
    );
    assert!(first.sealed && second.sealed);
    assert_eq!(
        first.body, second.body,
        "the identical body is sealed again"
    );
    assert_ne!(first.wire, second.wire, "under a fresh context");

    // The prefix stays on the replica that the gateway moved it to.
    client.execute(chat(&server)).await.unwrap();
    let seen = server.seen();
    assert_eq!(seen.len(), 5);
    assert_eq!(seen[4].header("x-tinfoil-seal"), Some(TWO));
}

#[tokio::test]
async fn with_a_catalog_a_replicas_document_comes_through_the_gateway() {
    let hpke = key(3);
    let server = serve(&hpke, |seen| {
        gateway_answer(seen).unwrap_or_else(|| Reply::ok("a sealed answer"))
    })
    .await;
    let entry = CatalogEntry {
        project: Some(PROJECT.to_owned()),
        hosts: vec![ONE.to_owned()],
    };
    let catalog = Catalog::from([(MODEL.to_owned(), entry)]);
    let client = client(&server, &hpke, Some(catalog));
    assert_eq!(server.accepted(), 0);
    let response = client.execute(chat(&server)).await.unwrap();
    assert_eq!(response.text().await.unwrap(), "a sealed answer");
    let seen = server.seen();
    assert_eq!(seen.len(), 2, "the gateway is not asked to select");
    assert_eq!(
        seen[0].target.split('?').next(),
        Some("/mount/.well-known/tinfoil-attestation")
    );
    assert_eq!(query(&seen[0].target, "enclave").as_deref(), Some(ONE));
    assert_eq!(seen[1].header("x-tinfoil-seal"), Some(ONE));
}

#[tokio::test]
async fn the_model_list_is_the_gateways_answer_and_a_redirect_is_not_followed() {
    let hpke = key(4);
    let server = serve(&hpke, |seen| {
        if seen.target.ends_with("/moved/models") {
            return Reply::ok("moved")
                .status(302)
                .header("location", "https://elsewhere.example/v1/models")
                .plaintext();
        }
        gateway_answer(seen).unwrap_or_else(|| Reply::ok("a sealed answer"))
    })
    .await;
    let client = client(&server, &hpke, None);
    let list = |path: &str| {
        let mut request = Request::new(Method::GET, server.url(path));
        request
            .headers_mut()
            .insert(AUTHORIZATION, HeaderValue::from_static(CALLER));
        client.execute(request)
    };
    let response = list("mount/v1/models?limit=2").await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(
        response.text().await.unwrap(),
        r#"{"object":"list","data":[]}"#
    );
    let seen = server.seen();
    assert_eq!(seen.len(), 1, "no replica is selected or verified");
    assert_eq!(seen[0].target, "/mount/v1/models?limit=2");
    assert_eq!(seen[0].header("authorization"), Some(CALLER));
    for name in [
        "x-tinfoil-seal",
        "x-tinfoil-model",
        "x-tinfoil-cache-prefix",
        "ehbp-encapsulated-key",
    ] {
        assert_eq!(seen[0].header(name), None, "{name}");
    }

    // The gateway's redirect is the response: the credential goes nowhere
    // else.
    let response = list("mount/moved/models").await.unwrap();
    assert_eq!(response.status(), StatusCode::FOUND);
    assert_eq!(
        response.headers()["location"],
        "https://elsewhere.example/v1/models"
    );
    assert_eq!(server.seen().len(), 2);

    let elsewhere = Request::new(
        Method::GET,
        Url::parse("https://elsewhere.example/v1/models").unwrap(),
    );
    let error = client.execute(elsewhere).await.unwrap_err();
    assert_eq!(error.kind(), ErrorKind::Configuration);
    assert_eq!(server.seen().len(), 2);

    // A `GET` to the same path that carries a body is sealed to a replica:
    // the body does not reach the gateway as it is.
    let mut with_body = Request::new(Method::GET, server.url("mount/v1/models"));
    *with_body.body_mut() = Some("not for the gateway".into());
    let headers = with_body.headers_mut();
    headers.insert(AUTHORIZATION, HeaderValue::from_static(CALLER));
    headers.insert(MODEL_HEADER, HeaderValue::from_static(MODEL));
    let response = client.execute(with_body).await.unwrap();
    assert_eq!(response.text().await.unwrap(), "a sealed answer");
    let seen = server.seen();
    assert_eq!(seen.len(), 4, "{seen:?}");
    assert!(seen[2].target.starts_with("/mount/replica-attestation?"));
    let sealed = &seen[3];
    assert_eq!(
        (sealed.method.as_str(), sealed.target.as_str()),
        ("GET", "/mount/v1/models")
    );
    assert!(sealed.sealed);
    assert_eq!(sealed.header("x-tinfoil-seal"), Some(ONE));
    // Over HTTP/1.1 the HTTP stack sends no body of undeclared length with
    // a `GET`, so the sealed body does not arrive either. Nothing of the
    // body arrives as it is.
    assert!(!String::from_utf8_lossy(&sealed.wire).contains("not for the gateway"));
    for request in &seen {
        assert!(!String::from_utf8_lossy(&request.wire).contains("not for the gateway"));
    }
}

/// The size of the body of
/// [`a_seal_redirect_that_arrives_while_the_body_is_sent_is_followed`]:
/// more than the buffers of a loopback connection hold, so that the body
/// is still being sent when the gateway answers.
const LARGE_BODY_BYTES: usize = 16 << 20;

/// How long the gateway keeps a connection that it gave up before it
/// closes it for good.
const LINGER: Duration = Duration::from_secs(2);

/// A gateway answers a seal mismatch from the request's headers and gives
/// the connection up, so the `412` reaches the client while it still
/// sends the body. The client follows the redirect as it follows one that
/// arrives after the body.
#[tokio::test]
async fn a_seal_redirect_that_arrives_while_the_body_is_sent_is_followed() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let gateway_url = Url::parse(&format!("http://{}/", listener.local_addr().unwrap())).unwrap();
    let received = Arc::new(AtomicUsize::new(0));
    let heads = Arc::new(Mutex::new(Vec::new()));
    let (count, log) = (Arc::clone(&received), Arc::clone(&heads));
    tokio::spawn(async move {
        loop {
            let Ok((mut socket, _)) = listener.accept().await else {
                return;
            };
            let (count, log) = (Arc::clone(&count), Arc::clone(&log));
            tokio::spawn(async move {
                let mut read = Vec::new();
                let mut buffer = vec![0u8; 64 * 1024];
                let end = loop {
                    if let Some(end) = read.windows(4).position(|w| w == b"\r\n\r\n") {
                        break end + 4;
                    }
                    match socket.read(&mut buffer).await {
                        Ok(0) | Err(_) => return,
                        Ok(n) => read.extend_from_slice(&buffer[..n]),
                    }
                };
                let head = String::from_utf8_lossy(&read[..end]).to_ascii_lowercase();
                log.lock().unwrap().push(head.clone());
                if head.contains(&format!("x-tinfoil-seal: {ONE}\r\n")) {
                    // The mismatch is decided from the headers: the rest of
                    // the body is never read. The connection is given up
                    // as an HTTP server gives one up, by closing its own
                    // side first, so that the answer is not lost to a
                    // reset.
                    let answer = format!(
                        "HTTP/1.1 412 Precondition Failed\r\nx-tinfoil-seal: {TWO}\r\ncontent-length: 0\r\nconnection: close\r\n\r\n"
                    );
                    let _ = socket.write_all(answer.as_bytes()).await;
                    let _ = socket.shutdown().await;
                    tokio::time::sleep(LINGER).await;
                    return;
                }
                // The named replica's request: read to the end of its
                // body, and answer as a proxy that refuses it.
                let declared = head
                    .lines()
                    .find_map(|line| line.strip_prefix("content-length: "))
                    .and_then(|length| length.trim().parse::<usize>().ok());
                let mut body = read.len() - end;
                let mut tail = read[end..].to_vec();
                while declared.map_or(!tail.ends_with(b"\r\n0\r\n\r\n"), |length| body < length) {
                    match socket.read(&mut buffer).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            body += n;
                            tail.extend_from_slice(&buffer[..n]);
                            let keep = tail.len().saturating_sub(16);
                            tail.drain(..keep);
                        }
                    }
                }
                count.store(body, Ordering::SeqCst);
                let answer = "HTTP/1.1 409 Conflict\r\ncontent-length: 8\r\nconnection: close\r\n\r\nreceived";
                let _ = socket.write_all(answer.as_bytes()).await;
                let _ = socket.shutdown().await;
            });
        }
    });

    let hpke = key(5);
    let entry = CatalogEntry {
        project: Some(PROJECT.to_owned()),
        hosts: vec![ONE.to_owned()],
    };
    let catalog = Arc::new(Catalog::from([(MODEL.to_owned(), entry)]));
    let clock = tokio_clock();
    let verified = {
        let (hpke, clock) = (hpke.public_hex.clone(), clock.clone());
        move |label: &str| Record {
            expires: Some(clock() + HOUR),
            ..evidence(leaked(label), Some(&hpke))
        }
    };
    let enclave_for: EnclaveFor<Record> = {
        let clock = clock.clone();
        Arc::new(move |replica: &ReplicaKey, notify: Notify<Record>| {
            let verified = verified(&replica.label);
            let source: EvidenceSource<Record> = Arc::new(move || {
                let verified = verified.clone();
                Box::pin(async move { Ok(verified) })
            });
            Ok(Enclave::from_source(&replica.label, source, None, clock.clone()).notifying(notify))
        })
    };
    let config = Config {
        source: Source::Catalog(Arc::new(move || Arc::clone(&catalog))),
        pins: Pins::default(),
        enclave_for,
        observer: None,
        mode: Arc::new(mode()),
        secret: None,
        plain: plain_carrier(&gateway_url).unwrap(),
        gateway_url: gateway_url.clone(),
    };
    let client = GatewayClient::new(config, Some(3 * PATIENCE)).unwrap();

    let mut request = Request::new(
        Method::POST,
        gateway_url.join("v1/audio/transcriptions").unwrap(),
    );
    *request.body_mut() = Some(vec![7u8; LARGE_BODY_BYTES].into());
    let headers = request.headers_mut();
    headers.insert(MODEL_HEADER, HeaderValue::from_static(MODEL));
    headers.insert(
        CONTENT_TYPE,
        HeaderValue::from_static("application/octet-stream"),
    );
    let response = client.execute(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::CONFLICT);
    assert_eq!(response.text().await.unwrap(), "received");

    let heads = heads.lock().unwrap().clone();
    assert_eq!(heads.len(), 2, "{heads:?}");
    assert!(heads[0].contains(&format!("x-tinfoil-seal: {ONE}\r\n")));
    assert!(heads[1].contains(&format!("x-tinfoil-seal: {TWO}\r\n")));
    for head in &heads {
        assert!(!head.contains("expect:"), "{head}");
    }
    assert!(
        received.load(Ordering::SeqCst) >= LARGE_BODY_BYTES,
        "the replica that the gateway named receives the whole body"
    );
}
