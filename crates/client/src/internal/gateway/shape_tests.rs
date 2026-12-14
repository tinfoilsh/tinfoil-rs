use reqwest::Url;

use super::*;

/// The vector of the client specification: its secret, its credential, its
/// body, and the salt and the prefix that they give.
const SPEC_SECRET: &str = "test-secret";
const SPEC_CALLER: &str = "Bearer test-api-key";
const SPEC_BODY: &str = r#"{"model":"test-model","prompt_cache_key":"spec","messages":[{"role":"user","content":"hello"}]}"#;
const SPEC_SALT: &str = "DpKycpNLBpMrAyjpNCVBx66rSpZVwsZJPz5Ty66bBy8";
const SPEC_PREFIX: &str = "bb740d0959bbedefd64313c549e35475238b35a15920b0e05745a5e7a1895ec0";

const CHAT: &str = "https://gateway.example/v1/chat/completions";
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

fn member(request: &Request, name: &str) -> Option<serde_json::Value> {
    let value: serde_json::Value = serde_json::from_str(sent(request)).unwrap();
    value.get(name).cloned()
}

/// The cache salt and the cache prefix of a chat request with `body`.
async fn scope(client_secret: &str, authorization: &str, body: &str) -> (String, Option<String>) {
    let shaped = shape(
        json(CHAT, authorization, body),
        secret(client_secret).as_ref(),
    )
    .await
    .unwrap();
    assert_eq!(
        member(&shaped, FIELD),
        None,
        "the secret never leaves the client"
    );
    let salt = member(&shaped, CACHE_SALT_FIELD).expect("a salt");
    (
        salt.as_str().unwrap().to_owned(),
        header(&shaped, &CACHE_PREFIX_HEADER).map(str::to_owned),
    )
}

#[tokio::test]
async fn the_specifications_vector_gives_its_salt_and_its_prefix() {
    for url in [CHAT, "https://gateway.example/mount/v1/chat/completions"] {
        for content_type in ["application/json", "Application/JSON; charset=utf-8"] {
            let mut request = post(url, content_type, SPEC_BODY);
            request
                .headers_mut()
                .insert(AUTHORIZATION, HeaderValue::from_static(SPEC_CALLER));
            let shaped = shape(request, secret(SPEC_SECRET).as_ref()).await.unwrap();
            assert_eq!(header(&shaped, &MODEL_HEADER), Some("test-model"));
            assert_eq!(header(&shaped, &CACHE_PREFIX_HEADER), Some(SPEC_PREFIX));
            assert_eq!(
                sent(&shaped),
                format!(
                    r#"{{"model":"test-model","prompt_cache_key":"spec","messages":[{{"role":"user","content":"hello"}}],"cache_salt":"{SPEC_SALT}"}}"#
                )
            );
            for value in shaped.headers().values() {
                assert!(!value.to_str().unwrap().contains(SPEC_SECRET));
            }
        }
    }
}

#[tokio::test]
async fn a_secret_in_the_body_wins_over_the_clients_and_is_removed() {
    let (got_salt, got_prefix) = scope(
        "client-secret",
        SPEC_CALLER,
        r#"{"model":"m","prompt_cache_key":"k","user_cache_secret":"end-user"}"#,
    )
    .await;
    let (want_salt, want_prefix) = scope(
        "end-user",
        SPEC_CALLER,
        r#"{"model":"m","prompt_cache_key":"k"}"#,
    )
    .await;
    assert_eq!(got_salt, want_salt);
    assert_eq!(got_prefix, want_prefix);
    assert!(got_prefix.is_some());
    let (client_salt, client_prefix) = scope(
        "client-secret",
        SPEC_CALLER,
        r#"{"model":"m","prompt_cache_key":"k"}"#,
    )
    .await;
    assert_ne!(client_salt, got_salt);
    assert_ne!(client_prefix, got_prefix);

    // An empty string, and a value that is no string, select the client's
    // secret, and the member is removed all the same.
    for unset in [r#""""#, "7", "null"] {
        let body = format!(r#"{{"model":"m","prompt_cache_key":"k","user_cache_secret":{unset}}}"#);
        let (salt, prefix) = scope("client-secret", SPEC_CALLER, &body).await;
        assert_eq!(salt, client_salt, "{unset}");
        assert_eq!(prefix, client_prefix, "{unset}");
    }
}

#[tokio::test]
async fn the_cache_scope_uses_the_bearer_credential() {
    for authorization in [SPEC_CALLER, "bearer test-api-key", " BEARER  test-api-key "] {
        let (salt, prefix) = scope(SPEC_SECRET, authorization, SPEC_BODY).await;
        assert_eq!(salt, SPEC_SALT, "{authorization:?}");
        assert_eq!(prefix.as_deref(), Some(SPEC_PREFIX), "{authorization:?}");
    }
    let (no_key_salt, no_key_prefix) = scope(SPEC_SECRET, "", SPEC_BODY).await;
    for authorization in ["Basic test-api-key", "Bearertest-api-key", "Bearer"] {
        let (salt, prefix) = scope(SPEC_SECRET, authorization, SPEC_BODY).await;
        assert_eq!(salt, no_key_salt, "{authorization:?}");
        assert_eq!(prefix, no_key_prefix, "{authorization:?}");
    }
    let (other_salt, other_prefix) = scope(SPEC_SECRET, "Bearer other-api-key", SPEC_BODY).await;
    assert_ne!(no_key_salt, SPEC_SALT);
    assert_ne!(other_salt, SPEC_SALT);
    assert_ne!(no_key_salt, other_salt);
    assert_ne!(no_key_prefix.as_deref(), Some(SPEC_PREFIX));
    assert_ne!(other_prefix.as_deref(), Some(SPEC_PREFIX));
    assert_ne!(no_key_prefix, other_prefix);
}

#[tokio::test]
async fn a_request_that_is_not_keyed_gets_the_salt_and_no_prefix() {
    let (salt, prefix) = scope(
        SPEC_SECRET,
        SPEC_CALLER,
        r#"{"model":"m","messages":[{"role":"user","content":"hello"}]}"#,
    )
    .await;
    assert_eq!(salt, SPEC_SALT);
    assert_eq!(prefix, None);
}

#[tokio::test]
async fn every_other_byte_of_a_rewritten_body_is_the_callers() {
    let body = r#"{ "seed": 12345678901234567890123, "cache_salt": "theirs", "n": 1.50e0, "user_cache_secret": "s", "model": "m", "nested": {"cache_salt": [ 1 ]} }"#;
    let shaped = shape(json(CHAT, "", body), None).await.unwrap();
    let salt = member(&shaped, CACHE_SALT_FIELD).unwrap();
    assert_eq!(
        sent(&shaped),
        format!(
            r#"{{"seed":12345678901234567890123,"n":1.50e0,"model":"m","nested":{{"cache_salt": [ 1 ]}},"cache_salt":{salt}}}"#
        )
    );
    assert_eq!(header(&shaped, &MODEL_HEADER), Some("m"));
}

#[tokio::test]
async fn without_a_secret_a_body_is_not_changed_and_a_callers_prefix_is_kept() {
    let mut request = json(CHAT, SPEC_CALLER, SPEC_BODY);
    request
        .headers_mut()
        .insert(CACHE_PREFIX_HEADER, HeaderValue::from_static("theirs"));
    for no_secret in [None, secret("")] {
        let shaped = shape(request.try_clone().unwrap(), no_secret.as_ref())
            .await
            .unwrap();
        assert_eq!(header(&shaped, &MODEL_HEADER), Some("test-model"));
        assert_eq!(header(&shaped, &CACHE_PREFIX_HEADER), Some("theirs"));
        assert_eq!(sent(&shaped), SPEC_BODY);
    }
}

#[tokio::test]
async fn an_endpoint_without_a_prompt_gets_the_model_and_nothing_else() {
    let body = r#"{"model":"embedder","input":"text","user_cache_secret":"theirs"}"#;
    let mut request = json(EMBEDDINGS, SPEC_CALLER, body);
    request
        .headers_mut()
        .insert(CACHE_PREFIX_HEADER, HeaderValue::from_static("theirs"));
    let shaped = shape(request, secret(SPEC_SECRET).as_ref()).await.unwrap();
    assert_eq!(header(&shaped, &MODEL_HEADER), Some("embedder"));
    assert_eq!(header(&shaped, &CACHE_PREFIX_HEADER), Some("theirs"));
    assert_eq!(sent(&shaped), body);
}

#[tokio::test]
async fn a_callers_headers_are_kept_or_replaced_as_the_secret_says() {
    let with = |prefix: &'static str, body: &str| {
        let mut request = json(CHAT, SPEC_CALLER, body);
        let headers = request.headers_mut();
        headers.insert(MODEL_HEADER, HeaderValue::from_static("theirs"));
        headers.insert(CACHE_PREFIX_HEADER, HeaderValue::from_static(prefix));
        request
    };
    let keyed = shape(with("theirs", SPEC_BODY), secret(SPEC_SECRET).as_ref())
        .await
        .unwrap();
    assert_eq!(header(&keyed, &MODEL_HEADER), Some("theirs"));
    assert_eq!(header(&keyed, &CACHE_PREFIX_HEADER), Some(SPEC_PREFIX));

    let unkeyed = shape(
        with("theirs", r#"{"model":"m","messages":[]}"#),
        secret(SPEC_SECRET).as_ref(),
    )
    .await
    .unwrap();
    assert_eq!(header(&unkeyed, &MODEL_HEADER), Some("theirs"));
    assert_eq!(header(&unkeyed, &CACHE_PREFIX_HEADER), None);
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
        let shaped = shape(json(CHAT, SPEC_CALLER, body), secret(SPEC_SECRET).as_ref())
            .await
            .unwrap();
        assert_eq!(header(&shaped, &MODEL_HEADER), None, "{body:?}");
        assert_eq!(header(&shaped, &CACHE_PREFIX_HEADER), None, "{body:?}");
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
            let mut request = json(url, SPEC_CALLER, body);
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
    assert!(header(&shaped, &CACHE_PREFIX_HEADER).is_some());
    assert!(member(&shaped, CACHE_SALT_FIELD).is_some());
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
        assert_eq!(header(&shaped, &CACHE_PREFIX_HEADER), None);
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

#[test]
fn the_bearer_credential_is_trimmed_and_its_scheme_is_in_any_case() {
    let credential = |authorization: &'static str| {
        let mut headers = HeaderMap::new();
        headers.insert(AUTHORIZATION, HeaderValue::from_static(authorization));
        bearer_credential(&headers).to_vec()
    };
    assert_eq!(credential("Bearer key"), b"key");
    assert_eq!(credential("bEaReR \t key \t"), b"key");
    assert_eq!(credential("Bearer a b"), b"a b");
    for other in ["Basic key", "Bearer", "Bearerkey", "", "key"] {
        assert_eq!(credential(other), b"", "{other:?}");
    }
    assert_eq!(bearer_credential(&HeaderMap::new()), b"");
}
