use std::sync::atomic::{AtomicUsize, Ordering};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

use super::*;
use crate::error::ErrorKind;
use crate::internal::fetch::lower_hex;
use crate::internal::sdkinfo;

fn replica(label: &str) -> ReplicaKey {
    ReplicaKey {
        label: label.to_owned(),
        reference: "tinfoil-inference/m".to_owned(),
        model: "m".to_owned(),
    }
}

fn caller(authorization: &str) -> Caller {
    Caller::new("m", Some(&HeaderValue::from_str(authorization).unwrap()))
}

#[test]
fn a_caller_is_a_model_and_an_authorization_header() {
    assert_eq!(caller("Bearer one"), caller("Bearer one"));
    assert_ne!(caller("Bearer one"), caller("Bearer two"));
    assert_ne!(caller("Bearer one"), Caller::new("m", None));
    let other = Caller::new("other", Some(&HeaderValue::from_static("Bearer one")));
    assert_ne!(caller("Bearer one"), other);
    assert!(
        !format!("{:?}", caller("Bearer hunter2")).contains("hunter2"),
        "the table holds no credential"
    );
}

#[test]
fn the_routes_keep_a_bounded_number_of_callers_and_replicas() {
    let routes = Routes::default();
    let one = Caller::new("m", None);
    for i in 0..=MAX_CALLER_REPLICAS {
        routes.learn(&one, &replica(&"r".repeat(i + 1)));
    }
    routes.learn(&one, &replica("rr"));
    let known = routes.of(&one);
    assert_eq!(known.len(), MAX_CALLER_REPLICAS);
    assert!(
        !known.contains(&replica("r")),
        "a full list gives up its oldest replica"
    );
    assert_eq!(
        known.last(),
        Some(&replica(&"r".repeat(MAX_CALLER_REPLICAS + 1)))
    );

    routes.forget(&one, &replica("rr"));
    assert!(!routes.of(&one).contains(&replica("rr")));
    let only = Caller::new("one", None);
    routes.learn(&only, &replica("r"));
    assert_eq!(routes.callers(), 2);
    routes.forget(&only, &replica("r"));
    assert_eq!(
        routes.callers(),
        1,
        "a caller without a replica left takes no place in the table"
    );

    for i in 0..MAX_CALLERS {
        routes.learn(&caller(&"k".repeat(i + 1)), &replica("r"));
    }
    assert_eq!(
        routes.callers(),
        MAX_CALLERS,
        "a new caller takes the place of one other, not of all"
    );
    assert_eq!(routes.of(&caller(&"k".repeat(MAX_CALLERS))), [replica("r")]);
}

#[test]
fn a_replica_that_is_given_up_is_forgotten_for_every_caller() {
    let routes = Routes::default();
    let (one, two, three) = (
        caller("Bearer one"),
        caller("Bearer two"),
        caller("Bearer 3"),
    );
    routes.learn(&one, &replica("shared"));
    routes.learn(&one, &replica("own"));
    routes.learn(&two, &replica("shared"));
    routes.learn(&three, &replica("other"));
    routes.forget_everywhere(&replica("shared"));
    assert_eq!(routes.of(&one), [replica("own")]);
    assert!(routes.of(&two).is_empty());
    assert_eq!(routes.of(&three), [replica("other")]);
    assert_eq!(
        routes.callers(),
        2,
        "a caller without a replica left takes no place in the table"
    );
    // Under another project the same label is another replica.
    let other_project = ReplicaKey {
        reference: "tinfoil-inference/other".to_owned(),
        ..replica("own")
    };
    routes.forget_everywhere(&other_project);
    assert_eq!(routes.of(&one), [replica("own")]);
}

#[test]
fn replicas_are_tried_by_descending_rendezvous_score() {
    // SHA-256("prefix" || 0x00 || label), first 8 bytes, big-endian.
    let expected = |label: &str| {
        let digest = Sha256::digest(format!("prefix\0{label}").as_bytes());
        u64::from_be_bytes(digest[..8].try_into().unwrap())
    };
    let labels = ["a.example", "b.example", "c.example", "d.example"];
    for label in labels {
        assert_eq!(score(b"prefix", label), expected(label));
    }
    let mut by_score = labels.to_vec();
    by_score.sort_by_key(|label| std::cmp::Reverse(expected(label)));
    let ranked = rank(labels.to_vec(), |label| label, "prefix", None);
    assert_eq!(ranked, by_score);
    assert_ne!(
        rank(labels.to_vec(), |label| label, "another prefix", None),
        ranked,
        "another prefix has another order"
    );

    // The replica that the prefix was redirected to goes first, and the
    // others keep their order.
    let last = by_score[3];
    let moved = rank(labels.to_vec(), |label| label, "prefix", Some(last));
    assert_eq!(moved, [last, by_score[0], by_score[1], by_score[2]]);
    let absent = rank(labels.to_vec(), |label| label, "prefix", Some("z.example"));
    assert_eq!(absent, by_score);
}

#[test]
fn without_a_prefix_the_order_is_random() {
    let labels: Vec<String> = (0..16).map(|i| format!("r{i}.example")).collect();
    let orders: std::collections::HashSet<Vec<String>> = (0..16)
        .map(|_| rank(labels.clone(), String::as_str, "", None))
        .collect();
    assert!(orders.len() > 1, "sixteen requests took one order");
    for order in orders {
        let mut sorted = order.clone();
        sorted.sort();
        let mut all = labels.clone();
        all.sort();
        assert_eq!(sorted, all);
    }
}

#[test]
fn the_selection_url_joins_under_the_gateways_path() {
    let nonce = crate::verifier::random_nonce().unwrap();
    let hex = lower_hex(&nonce);
    for (gateway, root) in [
        ("https://gateway.example/", "https://gateway.example/"),
        (
            "https://gateway.example/mount/",
            "https://gateway.example/mount/",
        ),
    ] {
        let gateway = Url::parse(gateway).unwrap();
        assert_eq!(
            selection_request_url(&gateway, &nonce, &[]).as_str(),
            format!("{root}replica-attestation?nonce={hex}")
        );
        let exclude = ["a".to_owned(), "b.example:8443".to_owned()];
        assert_eq!(
            selection_request_url(&gateway, &nonce, &exclude).as_str(),
            format!("{root}replica-attestation?nonce={hex}&exclude=a,b.example%3A8443")
        );
    }
}

/// A local gateway that answers every request with `answer` and records
/// the head of each request.
async fn gateway(answer: String) -> (Url, Arc<Mutex<Vec<String>>>, Arc<AtomicUsize>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = Url::parse(&format!("http://{}/mount/", listener.local_addr().unwrap())).unwrap();
    let seen = Arc::new(Mutex::new(Vec::new()));
    let accepted = Arc::new(AtomicUsize::new(0));
    let (log, count) = (Arc::clone(&seen), Arc::clone(&accepted));
    tokio::spawn(async move {
        loop {
            let Ok((mut socket, _)) = listener.accept().await else {
                return;
            };
            count.fetch_add(1, Ordering::SeqCst);
            let (log, answer) = (Arc::clone(&log), answer.clone());
            tokio::spawn(async move {
                let mut head = Vec::new();
                let mut buffer = [0u8; 4096];
                while !head.windows(4).any(|w| w == b"\r\n\r\n") {
                    match socket.read(&mut buffer).await {
                        Ok(0) | Err(_) => return,
                        Ok(n) => head.extend_from_slice(&buffer[..n]),
                    }
                }
                log.lock()
                    .unwrap()
                    .push(String::from_utf8_lossy(&head).to_ascii_lowercase());
                let _ = socket.write_all(answer.as_bytes()).await;
                let _ = socket.shutdown().await;
            });
        }
    });
    (url, seen, accepted)
}

fn answer(status: &str, headers: &[(&str, &str)], body: &str) -> String {
    let mut answer = format!(
        "HTTP/1.1 {status}\r\ncontent-length: {}\r\nconnection: close\r\n",
        body.len()
    );
    for (name, value) in headers {
        answer.push_str(&format!("{name}: {value}\r\n"));
    }
    answer.push_str("\r\n");
    answer.push_str(body);
    answer
}

/// The error of a selection that failed.
fn failure(selected: Result<Selected, Unselected>) -> Error {
    match selected {
        Err(Unselected::Failed(error)) => error,
        Err(Unselected::Refused(answer)) => panic!("a refusal: {answer:?}"),
        Ok(selected) => panic!("the replica {:?}", selected.label),
    }
}

fn selection(exclude: &[&str]) -> Selection {
    Selection {
        model: "m".to_owned(),
        authorization: Some(HeaderValue::from_static("Bearer key")),
        prefix: Some(HeaderValue::from_static("prefix")),
        nonce: crate::verifier::random_nonce().unwrap(),
        exclude: exclude.iter().map(|label| (*label).to_owned()).collect(),
    }
}

#[tokio::test]
async fn a_selection_asks_the_gateway_and_reads_its_answer() {
    let label = "0123456789abcdef0123456789abcdef";
    let (url, seen, _) = gateway(answer(
        "200 OK",
        &[
            ("X-Tinfoil-Seal", label),
            ("X-Tinfoil-Project", "tinfoil-inference/m"),
            ("X-Tinfoil-Repo", "tinfoilsh/m"),
        ],
        "document",
    ))
    .await;
    let asked = selection(&["a", "b"]);
    let nonce = lower_hex(&asked.nonce);
    let selected = select(&url, asked).await.unwrap();
    assert_eq!(selected.label, label);
    assert_eq!(selected.document, b"document");
    assert_eq!(
        selected.entry,
        CatalogEntry {
            project: Some("tinfoil-inference/m".to_owned()),
            hosts: vec![label.to_owned()],
        }
    );
    let head = seen.lock().unwrap().pop().unwrap();
    assert!(
        head.starts_with(&format!(
            "get /mount/replica-attestation?nonce={nonce}&exclude=a,b http/1.1\r\n"
        )),
        "{head}"
    );
    for line in [
        "x-tinfoil-model: m\r\n".to_owned(),
        "authorization: bearer key\r\n".to_owned(),
        "x-tinfoil-cache-prefix: prefix\r\n".to_owned(),
        format!("{}: {}\r\n", sdkinfo::SDK_NAME_HEADER, sdkinfo::NAME).to_ascii_lowercase(),
        format!("{}: {}\r\n", sdkinfo::SDK_VERSION_HEADER, sdkinfo::VERSION).to_ascii_lowercase(),
    ] {
        assert!(head.contains(&line), "{line:?} in {head}");
    }

    // A caller without a credential or a prefix sends neither, and an
    // answer may name no project.
    let (url, seen, _) = gateway(answer("200 OK", &[("X-Tinfoil-Seal", label)], "d")).await;
    let plain = Selection {
        authorization: None,
        prefix: None,
        ..selection(&[])
    };
    let nonce = lower_hex(&plain.nonce);
    let selected = select(&url, plain).await.unwrap();
    assert_eq!(selected.entry.project, None);
    let head = seen.lock().unwrap().pop().unwrap();
    assert!(
        head.starts_with(&format!(
            "get /mount/replica-attestation?nonce={nonce} http/1.1\r\n"
        )),
        "{head}"
    );
    assert!(!head.contains("authorization"), "{head}");
    assert!(!head.contains("x-tinfoil-cache-prefix"), "{head}");
}

#[tokio::test]
async fn an_answer_without_one_valid_label_is_a_network_error() {
    let cases = [
        ("no label", answer("200 OK", &[], "document")),
        (
            "two labels",
            answer(
                "200 OK",
                &[("X-Tinfoil-Seal", "a"), ("X-Tinfoil-Seal", "b")],
                "document",
            ),
        ),
        (
            "a label that is no host",
            answer("200 OK", &[("X-Tinfoil-Seal", "a/b")], "document"),
        ),
        (
            "an empty label",
            answer("200 OK", &[("X-Tinfoil-Seal", "")], "document"),
        ),
    ];
    for (case, answer) in cases {
        let (url, _, accepted) = gateway(answer).await;
        let error = failure(select(&url, selection(&[])).await);
        assert_eq!(error.kind(), ErrorKind::Network, "{case}: {error}");
        assert_eq!(accepted.load(Ordering::SeqCst), 1, "{case}");
    }
}

/// The selection carries the caller's credential, so no redirect of it is
/// followed: not to another origin, and not to the gateway's own.
#[tokio::test]
async fn a_redirect_of_a_selection_is_a_network_error_and_is_not_followed() {
    let document = answer("200 OK", &[("X-Tinfoil-Seal", "a")], "document");
    let (elsewhere, sent_elsewhere, reached_elsewhere) = gateway(document).await;
    let locations = [
        // Another origin, which would answer with a replica.
        elsewhere.join("replica-attestation").unwrap().to_string(),
        // The gateway's own origin, by a path and by a query alone.
        "/mount/replica-attestation?again=1".to_owned(),
        "?again=1".to_owned(),
    ];
    for location in locations {
        for status in [
            "301 Moved Permanently",
            "302 Found",
            "303 See Other",
            "307 Temporary Redirect",
            "308 Permanent Redirect",
        ] {
            let redirect = answer(
                status,
                &[("X-Tinfoil-Seal", "a"), ("Location", &location)],
                "",
            );
            let (url, seen, reached) = gateway(redirect).await;
            let error = failure(select(&url, selection(&[])).await);
            assert_eq!(error.kind(), ErrorKind::Network, "{status} {location}");
            assert_eq!(
                reached.load(Ordering::SeqCst),
                1,
                "{status} {location}: the gateway is asked once"
            );
            assert_eq!(seen.lock().unwrap().len(), 1);
        }
    }
    assert_eq!(
        reached_elsewhere.load(Ordering::SeqCst),
        0,
        "nothing is sent to a redirect's target"
    );
    assert!(sent_elsewhere.lock().unwrap().is_empty());
}

/// A `4xx` or a `5xx` is the gateway's answer to the request that the
/// selection was made for, and an error only for a verification that no
/// request started.
#[tokio::test]
async fn an_error_status_is_the_gateways_refusal_with_its_headers_and_its_body() {
    let cases = [
        ("404 Not Found", ErrorKind::Configuration),
        ("401 Unauthorized", ErrorKind::Network),
        ("503 Service Unavailable", ErrorKind::Network),
    ];
    for (status, kind) in cases {
        let body = format!(r#"{{"error":{{"message":"{status}"}}}}"#);
        let headers = [
            ("Content-Type", "application/json"),
            ("Retry-After", "7"),
            ("X-Tinfoil-Seal", "a"),
        ];
        let (url, _, accepted) = gateway(answer(status, &headers, &body)).await;
        let Err(Unselected::Refused(refused)) = select(&url, selection(&[])).await else {
            panic!("{status}: no refusal");
        };
        assert_eq!(status, refused.status.to_string());
        assert_eq!(refused.headers["content-type"], "application/json");
        assert_eq!(refused.headers["retry-after"], "7");
        assert_eq!(refused.body, body.as_bytes());
        assert_eq!(accepted.load(Ordering::SeqCst), 1, "{status}");

        let error = Unselected::Refused(refused).into_error("m");
        assert_eq!(error.kind(), kind, "{status}: {error}");
        assert!(error.to_string().contains(r#"the model "m""#), "{error}");
    }
}
