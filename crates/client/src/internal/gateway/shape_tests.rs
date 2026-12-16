use reqwest::Url;
use reqwest::header::AUTHORIZATION;

use super::*;

/// The vectors of the client specification: the client's secret, a
/// request body, and what is sent for them.
const SPEC_SECRET: &str = "test-secret";
const SPEC_BODY: &str = r#"{"model":"test-model","prompt_cache_key":"spec","tools":[{"strict":true,"name":"f","n":1.5}],"messages":[{"role":"system","content":"sys"},{"role":"user","content":"hello"}]}"#;
const SENT_SECRET: &str = "KqdnLRGE_WzkenhJak71wArWVJYxTL01IFGkqxcX3Q4";
const SENT_SALT: &str = "F2pNViQ1aUPagy4IE_5pVQqz2FJKADsdYuTEsV0tFes";
const SPEC_HINTS: &str = "v=1; p=2887dac03c29918ecc3f73d87cbdcb32; k=51bdb59471bd66de059ebb31078d37a3; t=6d8e0eab54c5877e6fddf427d0ad6bc0; s=f182391294f72c108830a4841b5eecc1; u=547ca5cd239b55d21b629ae556826be4; c=36a2a06026fdd9f98935dbc585c5c944; n=174";

/// The members of the hints of the vectors: of the partition, of the
/// `prompt_cache_key` `spec`, of the system message `sys`, and of the user
/// message `hello`.
const P: &str = "p=2887dac03c29918ecc3f73d87cbdcb32";
const K: &str = "k=51bdb59471bd66de059ebb31078d37a3";
const S: &str = "s=f182391294f72c108830a4841b5eecc1";
const U: &str = "u=547ca5cd239b55d21b629ae556826be4; c=36a2a06026fdd9f98935dbc585c5c944";

const CHAT: &str = "https://gateway.example/v1/chat/completions";
const COMPLETIONS: &str = "https://gateway.example/v1/completions";
const RESPONSES: &str = "https://gateway.example/v1/responses";
const EMBEDDINGS: &str = "https://gateway.example/v1/embeddings";

fn secret(value: &str) -> Option<Secret> {
    Some(Secret::new(value))
}

fn post(url: &str, content_type: &str, body: impl Into<reqwest::Body>) -> Request {
    let mut request = Request::new(Method::POST, Url::parse(url).unwrap());
    request
        .headers_mut()
        .insert(CONTENT_TYPE, HeaderValue::from_str(content_type).unwrap());
    *request.body_mut() = Some(body.into());
    request
}

fn json(url: &str, authorization: &str, body: &str) -> Request {
    let mut request = post(url, JSON_MEDIA_TYPE, body.to_owned());
    if !authorization.is_empty() {
        request
            .headers_mut()
            .insert(AUTHORIZATION, HeaderValue::from_str(authorization).unwrap());
    }
    request
}

/// A body that is a stream of `chunks`.
fn stream(chunks: &[&'static str]) -> reqwest::Body {
    let chunks: Vec<_> = chunks.iter().map(|c| Ok::<_, std::io::Error>(*c)).collect();
    reqwest::Body::wrap_stream(futures_util::stream::iter(chunks))
}

fn header<'a>(request: &'a Request, name: &HeaderName) -> Option<&'a str> {
    request.headers().get(name).map(|v| v.to_str().unwrap())
}

/// The body of a shaped request, which is held in memory.
fn sent(request: &Request) -> &str {
    let bytes = request.body().and_then(reqwest::Body::as_bytes);
    std::str::from_utf8(bytes.expect("a body in memory")).unwrap()
}

/// The two cache members as they are written with the values `sent`, of
/// `user_cache_secret` and of `cache_salt`.
fn members(sent: [&str; 2]) -> String {
    format!(
        r#""user_cache_secret":"{}","cache_salt":"{}""#,
        sent[0], sent[1]
    )
}

/// The members of a JSON object other than the cache members.
fn others(body: &str) -> serde_json::Value {
    let mut value: serde_json::Value = serde_json::from_str(body).unwrap();
    let object = value.as_object_mut().unwrap();
    object.remove(FIELD);
    object.remove(SALT_FIELD);
    value
}

/// What a gateway client sends for a request with `body` to `url`: the
/// cache hints, and the body.
async fn shaped(url: &str, authorization: &str, body: &str) -> (Option<String>, String) {
    let request = json(url, authorization, body);
    let shaped = shape(request, secret(SPEC_SECRET).as_ref()).await.unwrap();
    let hints = header(&shaped, &CACHE_HINTS_HEADER).map(str::to_owned);
    (hints, sent(&shaped).to_owned())
}

/// The shared fixtures of a gateway client whose secret is
/// [`SPEC_SECRET`]: a request, and the hints that it gets, without their
/// size. A fixture without hints is sent as it is.
fn fixtures() -> Vec<(&'static str, &'static str, String, Option<String>)> {
    let hello = r#"{"model":"test-model","messages":[{"role":"user","content":"hello"}]}"#;
    let tool = |i: usize| {
        format!(
            r#"{{"type":"function","function":{{"name":"lookup_{i}","description":"{}","parameters":{{"type":"object","properties":{{}}}}}}}}"#,
            format!("Look a word up in dictionary {i}. ").repeat(16)
        )
    };
    let hints = |members: &[&str]| Some(format!("v=1; {}", members.join("; ")));
    let fixture = |name, url, body: &str, hints| (name, url, body.to_owned(), hints);
    vec![
        fixture(
            "all tokens",
            CHAT,
            SPEC_BODY,
            hints(&[P, K, "t=6d8e0eab54c5877e6fddf427d0ad6bc0", S, U]),
        ),
        fixture(
            "a later turn, another model and members in another order",
            CHAT,
            r#"{"temperature":0.2,"model":"another-model","prompt_cache_key":"spec","tools":[{"name":"f","n":1.5,"strict":true}],"messages":[{"role":"system","content":"sys"},{"role":"user","content":"hello"},{"role":"assistant","content":"hi"},{"role":"user","content":"and then?"}]}"#,
            hints(&[P, K, "t=6d8e0eab54c5877e6fddf427d0ad6bc0", S, U]),
        ),
        fixture(
            "no tools",
            CHAT,
            r#"{"model":"test-model","prompt_cache_key":"spec","messages":[{"role":"system","content":"sys"},{"role":"user","content":"hello"}]}"#,
            hints(&[P, K, S, U]),
        ),
        fixture("the first message only", CHAT, hello, hints(&[P, U])),
        fixture(
            "a path prefix",
            "https://gateway.example/proxy/chat/completions",
            hello,
            hints(&[P, U]),
        ),
        fixture(
            "the partition only",
            CHAT,
            r#"{"model":"test-model","messages":[]}"#,
            hints(&[P]),
        ),
        fixture(
            "the prompt_cache_key only",
            CHAT,
            r#"{"model":"test-model","prompt_cache_key":"spec","messages":[]}"#,
            hints(&[P, K]),
        ),
        fixture(
            "a prompt_cache_key that is not a string",
            CHAT,
            r#"{"model":"test-model","prompt_cache_key":7,"messages":[{"role":"user","content":"hello"}]}"#,
            hints(&[P, U]),
        ),
        fixture(
            "the system message only",
            CHAT,
            r#"{"model":"test-model","messages":[{"role":"system","content":"sys"}]}"#,
            hints(&[P, S]),
        ),
        fixture(
            "the developer role",
            CHAT,
            r#"{"model":"test-model","messages":[{"role":"developer","content":"sys"},{"role":"user","content":"hello"}]}"#,
            hints(&[P, S, U]),
        ),
        fixture(
            "an empty system string",
            CHAT,
            r#"{"model":"test-model","messages":[{"role":"system","content":""},{"role":"user","content":"hello"}]}"#,
            hints(&[P, "s=8668325156c9250d544536b60537cfb3", U]),
        ),
        fixture(
            "fields that flatten to nothing",
            CHAT,
            r#"{"model":"test-model","prompt_cache_key":"","tools":[],"messages":[{"role":"system","content":null},{"role":"user","content":"hello"}]}"#,
            hints(&[P, U]),
        ),
        fixture(
            "the tools only",
            CHAT,
            r#"{"model":"test-model","tools":[{"type":"function","function":{"name":"lookup","description":"Look a word up.","parameters":{"type":"object","properties":{}}}}],"messages":[]}"#,
            hints(&[P, "t=9dbdca2a980b22d40987b4c1ffdb2d68"]),
        ),
        fixture(
            "numbers as they are written",
            CHAT,
            r#"{"model":"test-model","tools":[{"name":"f","ratio":1.50e0,"seed":12345678901234567890}],"messages":[{"role":"user","content":"hello"}]}"#,
            hints(&[P, "t=f3e9c604443eeb9fe69f5ac32b0df0dd", U]),
        ),
        fixture(
            "content parts",
            CHAT,
            r#"{"model":"test-model","messages":[{"role":"user","content":[{"type":"text","text":"hello"},{"type":"text","text":"world"}]}]}"#,
            hints(&[
                P,
                "u=04d4348f2e5f386576e3949cadb5ddde; c=a50aa66363ed4b64163da53babd9827e",
            ]),
        ),
        fixture(
            "tools past their budget",
            CHAT,
            &format!(
                r#"{{"model":"test-model","tools":[{},{},{}],"messages":[{{"role":"system","content":"sys"}},{{"role":"user","content":"hello"}}]}}"#,
                tool(0),
                tool(1),
                tool(2)
            ),
            hints(&[P, "t=899b9a21877a6d5f7cc47d8fbf068226", S, U]),
        ),
        fixture(
            "a system message past its budget",
            CHAT,
            &format!(
                r#"{{"model":"test-model","messages":[{{"role":"system","content":"{}"}},{{"role":"user","content":"hello"}}]}}"#,
                "rule ".repeat(600)
            ),
            hints(&[P, "s=33ff153203ddce91f30f3e4de6910541", U]),
        ),
        fixture(
            "a first message past its budget",
            CHAT,
            &format!(
                r#"{{"model":"test-model","messages":[{{"role":"user","content":"{}"}}]}}"#,
                "word ".repeat(400)
            ),
            hints(&[
                P,
                "u=5e9ba26abd879cd7f132ab411c54cb89; c=b2ba624e9fd5a2fa25182d000a0c3017",
            ]),
        ),
        fixture(
            "a cut inside a character",
            CHAT,
            &format!(
                r#"{{"model":"test-model","messages":[{{"role":"user","content":"{}{}z"}}]}}"#,
                "a".repeat(1019),
                '\u{e9}'
            ),
            hints(&[
                P,
                "u=1c2dbb47c96c6e50f35e5bfe6d8271df; c=9bf179f426972a780936ed6acb634e18",
            ]),
        ),
        fixture(
            "a budget that ends after a frame",
            COMPLETIONS,
            &format!(
                r#"{{"model":"test-model","prompt":["{}","b"]}}"#,
                "a".repeat(1016)
            ),
            hints(&[
                P,
                "u=c1584d2666d23298235f9e262f1399b3; c=c79ae848df2f9ea950ece52276a18bf5",
            ]),
        ),
        fixture(
            "a budget that cuts a second frame",
            COMPLETIONS,
            &format!(
                r#"{{"model":"test-model","prompt":["{}","bc"]}}"#,
                "a".repeat(1015)
            ),
            hints(&[
                P,
                "u=01fa846d8884961fdae4000b3b8b2815; c=4afa785becc22f61344180f395279c89",
            ]),
        ),
        fixture(
            "completions",
            COMPLETIONS,
            r#"{"model":"test-model","prompt":"hello"}"#,
            hints(&[P, U]),
        ),
        fixture(
            "responses with a string input",
            RESPONSES,
            r#"{"model":"test-model","input":"hello"}"#,
            hints(&[P, U]),
        ),
        fixture(
            "responses with instructions",
            RESPONSES,
            r#"{"model":"test-model","instructions":"sys","input":[{"role":"developer","content":"other"},{"role":"user","content":"hello"}]}"#,
            hints(&[P, S, U]),
        ),
        fixture(
            "responses with a developer item",
            RESPONSES,
            r#"{"model":"test-model","input":[{"role":"developer","content":"sys"},{"role":"user","content":"hello"}]}"#,
            hints(&[P, S, U]),
        ),
        fixture(
            "responses with a system item",
            RESPONSES,
            r#"{"model":"test-model","instructions":null,"input":[{"role":"user","content":"hello"},{"role":"system","content":"sys"},{"role":"developer","content":"other"}]}"#,
            hints(&[P, S, U]),
        ),
        fixture(
            "a cache salt in the body",
            CHAT,
            r#"{"model":"test-model","cache_salt":"caller-salt","messages":[{"role":"user","content":"hello"}]}"#,
            hints(&[P, U]),
        ),
        fixture(
            "an empty secret in the body",
            CHAT,
            r#"{"model":"test-model","user_cache_secret":"","messages":[{"role":"user","content":"hello"}]}"#,
            hints(&[P, U]),
        ),
        fixture(
            "a secret in the body that is not a string",
            CHAT,
            r#"{"model":"test-model","user_cache_secret":7,"messages":[{"role":"user","content":"hello"}]}"#,
            hints(&[P, U]),
        ),
        fixture(
            "an endpoint without a prompt",
            EMBEDDINGS,
            r#"{"model":"test-model","input":"hello","user_cache_secret":"caller-secret"}"#,
            None,
        ),
        fixture("a body that is not an object", CHAT, r#"["hello"]"#, None),
    ]
}

#[tokio::test]
async fn the_shared_fixtures_give_their_members_and_their_hints() {
    for (name, url, body, hints) in fixtures() {
        let (got, sent) = shaped(url, "Bearer test-api-key", &body).await;
        let Some(hints) = hints else {
            assert_eq!((got, sent.as_str()), (None, body.as_str()), "{name}");
            continue;
        };
        assert_eq!(got, Some(format!("{hints}; n={}", body.len())), "{name}");
        let written = members([SENT_SECRET, SENT_SALT]);
        assert!(sent.ends_with(&format!("{written}}}")), "{name}: {sent}");
        assert_eq!(others(&sent), others(&body), "{name}");
        assert!(!sent.contains(SPEC_SECRET), "{name}");
    }
}

#[tokio::test]
async fn the_specifications_vector_is_sent_with_its_members_and_its_hints() {
    for url in [CHAT, "https://gateway.example/mount/v1/chat/completions"] {
        for content_type in ["application/json", "Application/JSON; charset=utf-8"] {
            let request = post(url, content_type, SPEC_BODY);
            let shaped = shape(request, secret(SPEC_SECRET).as_ref()).await.unwrap();
            assert_eq!(header(&shaped, &MODEL_HEADER), Some("test-model"));
            assert_eq!(header(&shaped, &CACHE_HINTS_HEADER), Some(SPEC_HINTS));
            let written = members([SENT_SECRET, SENT_SALT]);
            assert_eq!(
                sent(&shaped),
                format!("{},{written}}}", &SPEC_BODY[..SPEC_BODY.len() - 1])
            );
            for value in shaped.headers().values() {
                let value = value.to_str().unwrap();
                assert!(!value.contains(SPEC_SECRET) && !value.contains(SENT_SECRET));
                assert!(!value.contains(SENT_SALT));
            }
        }
    }
}

#[tokio::test]
async fn a_secret_in_the_body_is_the_root_secret_of_the_members_and_of_the_hints() {
    let body = r#"{"model":"test-model","user_cache_secret":"caller-secret","messages":[{"role":"user","content":"hello"}]}"#;
    let (hints, sent) = shaped(CHAT, "", body).await;
    assert_eq!(
        hints.as_deref(),
        Some(
            "v=1; p=96f672e71f7fa02128d81fabc7801905; u=cf5c904624e953db49539030eef33813; \
             c=7be92938aa5fc77e498ab3c437baeb4d; n=105"
        )
    );
    let written = members([
        "Jibuw_wNvK28zqAh_9574GMrWImuWxyQlLYeDjiM8io",
        "_hQA1NEVjP6qj5RKjRbMnGLFgtOrjrPfz7_F41FzHZA",
    ]);
    assert_eq!(
        sent,
        format!(
            r#"{{"model":"test-model","messages":[{{"role":"user","content":"hello"}}],{written}}}"#
        )
    );
}

#[tokio::test]
async fn no_credential_changes_the_members_or_the_hints() {
    let token = "Bearer eyJhbGciOiJFUzI1NiIsInR5cCI6ImF0K2p3dCJ9.eyJzdWIiOiJ0ZXN0LWFwaS1rZXkiLCJleHAiOjF9.c2lnbmF0dXJl";
    let without = shaped(CHAT, "", SPEC_BODY).await;
    assert_eq!(without.0.as_deref(), Some(SPEC_HINTS));
    for authorization in [
        "Bearer test-api-key",
        "Bearer another-key",
        token,
        "Basic dTpw",
    ] {
        assert_eq!(
            shaped(CHAT, authorization, SPEC_BODY).await,
            without,
            "{authorization}"
        );
    }
}

#[tokio::test]
async fn every_other_byte_of_a_rewritten_body_is_the_callers() {
    let body = r#"{ "seed": 12345678901234567890123, "cache_salt": "theirs", "n": 1.50e0, "user_cache_secret": "", "model": "m", "nested": {"cache_salt": [ 1 ]} }"#;
    let request = json(CHAT, "", body);
    let shaped = shape(request, secret(SPEC_SECRET).as_ref()).await.unwrap();
    assert_eq!(
        sent(&shaped),
        format!(
            r#"{{"seed":12345678901234567890123,"n":1.50e0,"model":"m","nested":{{"cache_salt": [ 1 ]}},{}}}"#,
            members([SENT_SECRET, SENT_SALT])
        )
    );
    assert_eq!(header(&shaped, &MODEL_HEADER), Some("m"));
    assert_eq!(
        header(&shaped, &CACHE_HINTS_HEADER),
        Some(format!("v=1; {P}; n={}", body.len()).as_str())
    );
}

#[tokio::test]
async fn without_a_secret_a_body_is_not_changed_and_a_callers_hints_are_kept() {
    let mut request = json(CHAT, "", SPEC_BODY);
    request
        .headers_mut()
        .insert(CACHE_HINTS_HEADER, HeaderValue::from_static("theirs"));
    for no_secret in [None, secret("")] {
        let shaped = shape(request.try_clone().unwrap(), no_secret.as_ref())
            .await
            .unwrap();
        assert_eq!(header(&shaped, &MODEL_HEADER), Some("test-model"));
        assert_eq!(header(&shaped, &CACHE_HINTS_HEADER), Some("theirs"));
        assert_eq!(sent(&shaped), SPEC_BODY);
    }
}

#[tokio::test]
async fn a_callers_hints_are_replaced_where_the_body_gets_its_members_and_kept_elsewhere() {
    let with = |url: &str, body: &str| {
        let mut request = json(url, "", body);
        let headers = request.headers_mut();
        headers.insert(MODEL_HEADER, HeaderValue::from_static("theirs"));
        headers.insert(CACHE_HINTS_HEADER, HeaderValue::from_static("theirs"));
        request
    };
    let replaced = shape(with(CHAT, SPEC_BODY), secret(SPEC_SECRET).as_ref())
        .await
        .unwrap();
    assert_eq!(header(&replaced, &MODEL_HEADER), Some("theirs"));
    assert_eq!(header(&replaced, &CACHE_HINTS_HEADER), Some(SPEC_HINTS));

    let body = r#"{"model":"embedder","input":"text","user_cache_secret":"theirs"}"#;
    for (url, body) in [(EMBEDDINGS, body), (CHAT, "not json")] {
        let kept = shape(with(url, body), secret(SPEC_SECRET).as_ref())
            .await
            .unwrap();
        assert_eq!(header(&kept, &MODEL_HEADER), Some("theirs"));
        assert_eq!(header(&kept, &CACHE_HINTS_HEADER), Some("theirs"));
        assert_eq!(sent(&kept), body);
    }
}

#[tokio::test]
async fn a_body_that_is_not_one_json_object_is_sent_as_it_is_without_headers() {
    for body in [
        "",
        "not json",
        "[]",
        r#"[{"model":"a"}]"#,
        "null",
        r#""model""#,
        r#"{"model":"a""#,
        r#"{"model":"a"} {}"#,
    ] {
        let shaped = shape(
            json(CHAT, "Bearer test-api-key", body),
            secret(SPEC_SECRET).as_ref(),
        )
        .await
        .unwrap();
        assert_eq!(header(&shaped, &MODEL_HEADER), None, "{body:?}");
        assert_eq!(header(&shaped, &CACHE_HINTS_HEADER), None, "{body:?}");
        assert_eq!(sent(&shaped), body);
    }
    let not_utf8 = post(CHAT, JSON_MEDIA_TYPE, b"{\"model\":\"\xff\"}".to_vec());
    let shaped = shape(not_utf8, secret(SPEC_SECRET).as_ref()).await.unwrap();
    assert_eq!(header(&shaped, &MODEL_HEADER), None);
    assert_eq!(
        shaped.body().and_then(reqwest::Body::as_bytes),
        Some(b"{\"model\":\"\xff\"}".as_slice())
    );
}

#[tokio::test]
async fn a_model_that_is_no_string_names_no_model() {
    for body in [r#"{"model":7}"#, r#"{"model":null}"#, r#"{"input":"x"}"#] {
        let shaped = shape(json(EMBEDDINGS, "", body), None).await.unwrap();
        assert_eq!(header(&shaped, &MODEL_HEADER), None, "{body}");
    }
    let unsendable = shape(json(EMBEDDINGS, "", r#"{"model":"a\nb"}"#), None).await;
    assert_eq!(unsendable.unwrap_err().kind(), ErrorKind::Configuration);
}

#[tokio::test]
async fn a_body_that_repeats_a_member_that_the_client_reads_is_refused() {
    let cases = [
        (
            r#"{"model":"test-model","model":"other-model"}"#,
            r#"the request body repeats the "model" member"#,
        ),
        (
            r#"{"model":"test-model","user_cache_secret":"a","user_cache_secret":"b"}"#,
            r#"the request body repeats the "user_cache_secret" member"#,
        ),
        (
            r#"{"model":"test-model","cache_salt":"a","cache_salt":"b"}"#,
            r#"the request body repeats the "cache_salt" member"#,
        ),
        (
            r#"{"model":"test-model","model":"other-model"}"#,
            r#"the request body repeats the "model" member"#,
        ),
        (
            r#"{"cache_salt":"a","model":"x","cache_salt":"b","model":"y","messages":[]}"#,
            r#"the request body repeats the "model", "cache_salt" members"#,
        ),
    ];
    for (body, message) in cases {
        for url in [CHAT, EMBEDDINGS] {
            let mut request = json(url, "Bearer test-api-key", body);
            request
                .headers_mut()
                .insert(MODEL_HEADER, HeaderValue::from_static("test-model"));
            let error = shape(request, secret(SPEC_SECRET).as_ref())
                .await
                .unwrap_err();
            assert_eq!(error.kind(), ErrorKind::Configuration, "{url} {body}");
            assert_eq!(
                error.to_string(),
                format!("configuration error: {message}"),
                "{url} {body}"
            );
        }
    }
}

#[tokio::test]
async fn other_repeats_are_sent_as_they_are() {
    for body in [
        r#"{"model":"test-model","temperature":0,"temperature":1}"#,
        r#"{"model":"test-model","n":{"model":"a","model":"b"}}"#,
    ] {
        let shaped = shape(json(EMBEDDINGS, "", body), secret(SPEC_SECRET).as_ref())
            .await
            .unwrap();
        assert_eq!(header(&shaped, &MODEL_HEADER), Some("test-model"));
        assert_eq!(sent(&shaped), body);
    }
}

#[tokio::test]
async fn a_streamed_json_body_is_read_and_can_be_sent_again() {
    let request = post(
        CHAT,
        JSON_MEDIA_TYPE,
        stream(&[r#"{"model":"test-model","prompt_"#, r#"cache_key":"k"}"#]),
    );
    let shaped = shape(request, secret(SPEC_SECRET).as_ref()).await.unwrap();
    assert_eq!(header(&shaped, &MODEL_HEADER), Some("test-model"));
    assert!(header(&shaped, &CACHE_HINTS_HEADER).is_some());
    assert!(sent(&shaped).contains(&members([SENT_SECRET, SENT_SALT])));
    assert!(shaped.try_clone().is_some());

    let unchanged = post(
        EMBEDDINGS,
        JSON_MEDIA_TYPE,
        stream(&["{\"model\":", "\"m\"}"]),
    );
    let shaped = shape(unchanged, secret(SPEC_SECRET).as_ref())
        .await
        .unwrap();
    assert_eq!(sent(&shaped), r#"{"model":"m"}"#);
    assert!(shaped.try_clone().is_some());

    // A stream that produces no data is still a stream afterwards.
    let empty = post(CHAT, JSON_MEDIA_TYPE, stream(&[]));
    let shaped = shape(empty, secret(SPEC_SECRET).as_ref()).await.unwrap();
    assert!(shaped.body().is_some());
    assert!(shaped.try_clone().is_none());
}

#[tokio::test]
async fn a_body_that_fails_to_be_read_is_a_network_error() {
    let failing = || {
        let chunks = vec![Ok("{"), Err(std::io::Error::other("the stream broke"))];
        reqwest::Body::wrap_stream(futures_util::stream::iter(chunks))
    };
    let error = shape(post(CHAT, JSON_MEDIA_TYPE, failing()), None)
        .await
        .unwrap_err();
    assert_eq!(error.kind(), ErrorKind::Network);
    let upload = post(CHAT, "multipart/form-data; boundary=b", failing());
    assert_eq!(
        shape(upload, None).await.unwrap_err().kind(),
        ErrorKind::Network
    );
}

#[tokio::test]
async fn only_a_post_with_a_json_or_multipart_body_is_shaped() {
    let mut get = Request::new(Method::GET, Url::parse(CHAT).unwrap());
    *get.body_mut() = Some(SPEC_BODY.into());
    get.headers_mut()
        .insert(CONTENT_TYPE, HeaderValue::from_static(JSON_MEDIA_TYPE));
    let shaped = shape(get, secret(SPEC_SECRET).as_ref()).await.unwrap();
    assert_eq!(header(&shaped, &MODEL_HEADER), None);
    assert_eq!(sent(&shaped), SPEC_BODY);

    for content_type in [
        "text/plain",
        "application/problem+json",
        "application/octet-stream",
    ] {
        let request = post(CHAT, content_type, SPEC_BODY);
        let shaped = shape(request, secret(SPEC_SECRET).as_ref()).await.unwrap();
        assert_eq!(header(&shaped, &MODEL_HEADER), None, "{content_type}");
        assert_eq!(sent(&shaped), SPEC_BODY, "{content_type}");
    }
    let mut untyped = Request::new(Method::POST, Url::parse(CHAT).unwrap());
    *untyped.body_mut() = Some(SPEC_BODY.into());
    let shaped = shape(untyped, secret(SPEC_SECRET).as_ref()).await.unwrap();
    assert_eq!(header(&shaped, &MODEL_HEADER), None);

    // A stream that is not shaped stays a stream.
    let streamed = post(CHAT, "application/octet-stream", stream(&["data"]));
    let shaped = shape(streamed, secret(SPEC_SECRET).as_ref()).await.unwrap();
    assert!(shaped.try_clone().is_none());
}

const UPLOAD_URL: &str = "https://gateway.example/v1/audio/transcriptions";

/// A multipart body with the boundary `b` and these parts: a name, a file
/// name if the part is a file, and the content.
fn upload(parts: &[(&str, Option<&str>, &str)]) -> String {
    let mut body = String::new();
    for (name, file_name, content) in parts {
        body.push_str("--b\r\nContent-Disposition: form-data; name=\"");
        body.push_str(name);
        body.push('"');
        if let Some(file_name) = file_name {
            body.push_str(&format!("; filename=\"{file_name}\""));
        }
        body.push_str("\r\n\r\n");
        body.push_str(content);
        body.push_str("\r\n");
    }
    body.push_str("--b--\r\n");
    body
}

#[tokio::test]
async fn an_upload_names_its_one_model_field_and_is_sent_as_it_is() {
    let body = upload(&[
        ("file", Some("audio.wav"), "RIFF"),
        ("model", None, "whisper"),
        ("language", None, "en"),
    ]);
    for request in [
        post(UPLOAD_URL, "multipart/form-data; boundary=b", body.clone()),
        post(
            UPLOAD_URL,
            "Multipart/Form-Data; boundary=\"b\"",
            reqwest::Body::wrap_stream(futures_util::stream::iter(vec![Ok::<_, std::io::Error>(
                body.clone(),
            )])),
        ),
    ] {
        let shaped = shape(request, secret(SPEC_SECRET).as_ref()).await.unwrap();
        assert_eq!(header(&shaped, &MODEL_HEADER), Some("whisper"));
        assert_eq!(header(&shaped, &CACHE_HINTS_HEADER), None);
        assert_eq!(sent(&shaped), body);
        assert!(shaped.try_clone().is_some(), "the upload can be sent again");
    }
}

#[tokio::test]
async fn an_upload_without_exactly_one_model_field_is_refused() {
    let refused = [
        ("no model", upload(&[("file", Some("a.wav"), "RIFF")])),
        (
            "two models",
            upload(&[("model", None, "a"), ("model", None, "b")]),
        ),
        ("an empty model", upload(&[("model", None, "")])),
        ("a blank model", upload(&[("model", None, " \t")])),
        (
            "a model that is a file",
            upload(&[("model", Some("model.txt"), "a")]),
        ),
        (
            "a model and a file named model",
            upload(&[("model", None, "a"), ("model", Some("model.txt"), "b")]),
        ),
        (
            "no closing boundary",
            "--b\r\nContent-Disposition: form-data; name=\"model\"\r\n\r\nwhisper".to_owned(),
        ),
        ("no part at all", "not an upload".to_owned()),
    ];
    for (case, body) in refused {
        let request = post(UPLOAD_URL, "multipart/form-data; boundary=b", body);
        let error = shape(request, None).await.unwrap_err();
        assert_eq!(error.kind(), ErrorKind::Configuration, "{case}: {error}");
    }
    let body = upload(&[("model", None, "whisper")]);
    for content_type in ["multipart/form-data", "multipart/form-data; boundary="] {
        let request = post(UPLOAD_URL, content_type, body.clone());
        let error = shape(request, None).await.unwrap_err();
        assert_eq!(error.kind(), ErrorKind::Configuration, "{content_type}");
        assert!(error.to_string().contains("boundary"), "{error}");
    }
}

#[tokio::test]
async fn an_upload_whose_caller_names_the_model_is_not_read() {
    let mut request = post(
        UPLOAD_URL,
        "multipart/form-data",
        stream(&["neither an upload ", "nor read"]),
    );
    request
        .headers_mut()
        .insert(MODEL_HEADER, HeaderValue::from_static("theirs"));
    let shaped = shape(request, None).await.unwrap();
    assert_eq!(header(&shaped, &MODEL_HEADER), Some("theirs"));
    assert!(shaped.try_clone().is_none(), "the body is still a stream");
}

#[tokio::test]
async fn a_body_over_its_limit_is_refused_as_it_is_read() {
    let mut request = post(
        UPLOAD_URL,
        "multipart/form-data; boundary=b",
        stream(&["12345", "6789"]),
    );
    let error = buffer(&mut request, Some(8)).await.unwrap_err();
    assert_eq!(error.kind(), ErrorKind::Configuration);
    let mut request = post(
        UPLOAD_URL,
        "multipart/form-data; boundary=b",
        stream(&["1234", "5678"]),
    );
    assert_eq!(
        buffer(&mut request, Some(8)).await.unwrap().as_ref(),
        b"12345678"
    );
    let mut request = post(UPLOAD_URL, "multipart/form-data; boundary=b", "123456789");
    let error = buffer(&mut request, Some(8)).await.unwrap_err();
    assert_eq!(error.kind(), ErrorKind::Configuration);
}
