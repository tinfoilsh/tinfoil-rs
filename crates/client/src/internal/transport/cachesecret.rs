//! Sets the cache secret and the cache salt of request bodies.

use std::fmt;
use std::sync::Arc;

use aws_lc_rs::hkdf;
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use http_body_util::BodyExt;
use reqwest::header::{CONTENT_LENGTH, HeaderValue};
use reqwest::{Method, Request, Response};
use serde::de::{Deserialize, Deserializer, MapAccess, Visitor};
use serde_json::value::RawValue;

use crate::error::{Error, ErrorKind};
use crate::internal::BoxFuture;
use crate::internal::transport::{Failure, RoundTrip};
use crate::options::Secret;

/// The request-body members that scope the prompt cache: the secret that a
/// replica reads, and the salt for a replica that does not read it yet.
pub(crate) const FIELD: &str = "user_cache_secret";
pub(crate) const SALT_FIELD: &str = "cache_salt";

/// What the value of each member is derived under, from the root secret.
const FIELD_INFO: &[u8] = b"tinfoil/client-cache-secret/v1";
const SALT_FIELD_INFO: &[u8] = b"tinfoil/client-cache-salt/v2";

/// The size of a value that is derived from the root secret.
pub(crate) const DERIVED_BYTES: usize = 32;

/// The endings of the paths whose bodies carry the members.
const PATHS: [&str; 3] = ["/chat/completions", "/completions", "/responses"];

/// `next` behind a layer that sets the cache members of the bodies of the
/// requests that carry them, under `secret`; `next` itself when there is
/// no secret, or an empty one.
///
/// A request carries the members when it is a `POST` with a body whose
/// path ends in `/chat/completions`, `/completions` or `/responses`. The
/// suffix match needs no `/v1` prefix, so a base URL with a path prefix
/// still qualifies. Other endpoints are left alone: they do not use the
/// cache and may reject an unknown member.
///
/// The body is written anew with the members ([`inject`]), and a
/// `Content-Length` header that the request carries follows. A replay
/// sends the body with the members.
///
/// A body that is a stream is read to its end first, into memory, so that
/// it gets the members like any other. With them it is sent from
/// memory, and can be sent again after a key rejection. Without a change
/// it stays a stream, of the bytes that were read: it cannot be sent
/// again, and a stream that produced no data is still a body to the
/// transport mode, which matters where bodies are sealed. A stream that
/// fails is a network error, and nothing is sent.
pub(crate) fn with_cache_secret(
    next: Arc<dyn RoundTrip>,
    secret: Option<Secret>,
) -> Arc<dyn RoundTrip> {
    match secret {
        Some(secret) if !secret.expose().is_empty() => Arc::new(CacheSecret { secret, next }),
        _ => next,
    }
}

/// The layer of [`with_cache_secret`].
struct CacheSecret {
    secret: Secret,
    next: Arc<dyn RoundTrip>,
}

/// Whether `request` is one whose body carries the members.
fn eligible(request: &Request) -> bool {
    request.method() == Method::POST
        && request.body().is_some()
        && PATHS
            .iter()
            .any(|path| request.url().path().ends_with(path))
}

impl RoundTrip for CacheSecret {
    fn round_trip(&self, mut request: Request) -> BoxFuture<Result<Response, Failure>> {
        if !eligible(&request) {
            return self.next.round_trip(request);
        }
        let injected = match request.body().and_then(reqwest::Body::as_bytes) {
            Some(body) => inject(body, &self.secret),
            None => {
                // A stream. Reading it needs an await.
                let (secret, next) = (self.secret.clone(), Arc::clone(&self.next));
                return Box::pin(async move {
                    let Some(stream) = request.body_mut().take() else {
                        return next.round_trip(request).await;
                    };
                    let read = stream.collect().await.map_err(|error| {
                        Error::wrap(ErrorKind::Network, Unread(error.without_url()))
                    })?;
                    let read = read.to_bytes();
                    match inject(&read, &secret)? {
                        Some(body) => set_body(&mut request, body),
                        // Still a stream, of what was read: the layers
                        // below treat it as they would have treated the
                        // caller's stream.
                        None => {
                            let again = futures_util::stream::once(async move {
                                Ok::<_, std::convert::Infallible>(read)
                            });
                            *request.body_mut() = Some(reqwest::Body::wrap_stream(again));
                        }
                    }
                    next.round_trip(request).await
                });
            }
        };
        match injected {
            Ok(Some(body)) => set_body(&mut request, body),
            Ok(None) => {}
            Err(error) => return Box::pin(std::future::ready(Err(error.into()))),
        }
        self.next.round_trip(request)
    }
}

/// Makes `body` the body of `request`. A `Content-Length` header that the
/// request carries is set to the new length; none is added, since the
/// transport writes the length of a body in memory by itself.
fn set_body(request: &mut Request, body: Vec<u8>) {
    if request.headers().contains_key(CONTENT_LENGTH) {
        request
            .headers_mut()
            .insert(CONTENT_LENGTH, HeaderValue::from(body.len()));
    }
    *request.body_mut() = Some(reqwest::Body::from(body));
}

/// A request body that could not be read to its end.
#[derive(Debug)]
pub(crate) struct Unread(pub(crate) reqwest::Error);

impl fmt::Display for Unread {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("the request body could not be read")
    }
}

impl std::error::Error for Unread {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(&self.0)
    }
}

/// The members of a JSON object in the order of its text, repeated names
/// included: each name decoded, each value as it is written.
pub(crate) struct Members<'a>(pub(crate) Vec<(String, &'a RawValue)>);

impl<'de: 'a, 'a> Deserialize<'de> for Members<'a> {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct Collect<'a>(std::marker::PhantomData<&'a ()>);

        impl<'de: 'a, 'a> Visitor<'de> for Collect<'a> {
            type Value = Members<'a>;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a JSON object")
            }

            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
                let mut members = Vec::new();
                while let Some(member) = map.next_entry::<String, &'a RawValue>()? {
                    members.push(member);
                }
                Ok(Members(members))
            }
        }

        deserializer.deserialize_map(Collect(std::marker::PhantomData))
    }
}

/// `HKDF-SHA256` of the root secret `root`, without a salt, for `info`.
pub(crate) fn derive(root: &[u8], info: &[u8]) -> Result<[u8; DERIVED_BYTES], Error> {
    let mut derived = [0u8; DERIVED_BYTES];
    hkdf::Salt::new(hkdf::HKDF_SHA256, &[])
        .extract(root)
        .expand(&[info], hkdf::HKDF_SHA256)
        .and_then(|output| output.fill(&mut derived))
        .map_err(|_| Error::configuration("the cache secret cannot be used to derive a key"))?;
    Ok(derived)
}

/// The root secret of a request whose body has `members`: the body's
/// `user_cache_secret` when it is a non-empty string, and otherwise
/// `client`, when that is not empty. Of a member that repeats, the last
/// one counts. The root secret never leaves the client.
pub(crate) fn root_secret(
    members: &[(String, &RawValue)],
    client: Option<&Secret>,
) -> Option<String> {
    let own = members
        .iter()
        .rev()
        .find(|(name, _)| name == FIELD)
        .and_then(|(_, value)| serde_json::from_str::<String>(value.get()).ok());
    own.into_iter()
        .chain(client.map(|secret| secret.expose().to_owned()))
        .find(|secret| !secret.is_empty())
}

/// The object of `members` with [`FIELD`] and [`SALT_FIELD`] set to the
/// values that are derived from `root`, in place of any that it had: each
/// the unpadded base64url of [`derive`] under the member's own label.
/// Every other member keeps its place and its value as the caller wrote
/// it, numbers beyond double precision included.
pub(crate) fn scoped(members: &[(String, &RawValue)], root: &str) -> Result<Vec<u8>, Error> {
    let unwritable = |_| Error::configuration("the request body cannot be written");
    let mut written = Vec::new();
    for (name, value) in members {
        if name != FIELD && name != SALT_FIELD {
            let name = serde_json::to_string(name).map_err(unwritable)?;
            written.push(format!("{name}:{}", value.get()));
        }
    }
    for (name, info) in [(FIELD, FIELD_INFO), (SALT_FIELD, SALT_FIELD_INFO)] {
        let value = URL_SAFE_NO_PAD.encode(derive(root.as_bytes(), info)?);
        written.push(format!(r#""{name}":"{value}""#));
    }
    Ok(format!("{{{}}}", written.join(",")).into_bytes())
}

/// The body to send in place of `body`: the same JSON object with its
/// cache members set ([`scoped`]) under its root secret
/// ([`root_secret`]), which is `secret` unless the body names its own.
///
/// `None`, meaning "send the original bytes", for a body that is not valid
/// UTF-8, or is not one JSON object with only whitespace around it.
pub(crate) fn inject(body: &[u8], secret: &Secret) -> Result<Option<Vec<u8>>, Error> {
    let members = std::str::from_utf8(body)
        .ok()
        .and_then(|text| serde_json::from_str(text).ok());
    let Some(Members(members)) = members else {
        return Ok(None);
    };
    match root_secret(&members, Some(secret)) {
        Some(root) => scoped(&members, &root).map(Some),
        None => Ok(None),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The vectors of the client specification: the values that are sent
    /// for the root secrets `test-secret` and `caller-secret`.
    const SECRET: &str = "test-secret";
    const SENT_SECRET: &str = "KqdnLRGE_WzkenhJak71wArWVJYxTL01IFGkqxcX3Q4";
    const SENT_SALT: &str = "F2pNViQ1aUPagy4IE_5pVQqz2FJKADsdYuTEsV0tFes";
    const CALLER_SENT_SECRET: &str = "Jibuw_wNvK28zqAh_9574GMrWImuWxyQlLYeDjiM8io";
    const CALLER_SENT_SALT: &str = "_hQA1NEVjP6qj5RKjRbMnGLFgtOrjrPfz7_F41FzHZA";

    fn injected(body: &str) -> Option<String> {
        inject(body.as_bytes(), &Secret::new(SECRET))
            .unwrap()
            .map(|out| String::from_utf8(out).unwrap())
    }

    /// The two members as they are written for the client's secret.
    fn sent() -> String {
        format!(r#""user_cache_secret":"{SENT_SECRET}","cache_salt":"{SENT_SALT}""#)
    }

    #[test]
    fn a_body_that_is_not_one_json_object_is_left_alone() {
        for body in [
            "",
            " ",
            "[]",
            "[{}]",
            "null",
            "\"text\"",
            "42",
            "{",
            "{}}",
            "{} {}",
            "{} x",
            "{\"a\":1,}",
            "{\"a\" 1}",
            "{a:1}",
            "{\"a\":1}\u{0}",
            "\u{feff}{}",
            "not json",
        ] {
            assert_eq!(injected(body), None, "{body:?}");
        }
        let not_utf8 = inject(b"{\"a\":\"\xff\"}", &Secret::new(SECRET)).unwrap();
        assert_eq!(not_utf8, None);
    }

    #[test]
    fn the_members_are_derived_from_the_clients_secret_and_written_last() {
        assert_eq!(injected("{}"), Some(format!("{{{}}}", sent())));
        assert_eq!(injected(" {\n} \n"), Some(format!("{{{}}}", sent())));
        // Every other member keeps its place and its text: a number beyond
        // double precision, a repeated name and a brace inside a string.
        let body =
            r#"{ "seed": 12345678901234567890123, "b": {"x": "}"}, "a": 1.0e0, "a": [ 2 ] }"#;
        assert_eq!(
            injected(body),
            Some(format!(
                r#"{{"seed":12345678901234567890123,"b":{{"x": "}}"}},"a":1.0e0,"a":[ 2 ],{}}}"#,
                sent()
            ))
        );
        // A member of a nested object is not the object's own, and names
        // differ by case.
        let body = r#"{"metadata":{"user_cache_secret":"inner"},"Cache_Salt":"x"}"#;
        assert_eq!(
            injected(body),
            Some(format!(
                r#"{{"metadata":{{"user_cache_secret":"inner"}},"Cache_Salt":"x",{}}}"#,
                sent()
            ))
        );
        assert!(!injected(r#"{"model":"m"}"#).unwrap().contains(SECRET));
    }

    #[test]
    fn a_callers_values_are_replaced_whatever_they_are() {
        for body in [
            r#"{"user_cache_secret":""}"#,
            r#"{"user_cache_secret":null}"#,
            r#"{"user_cache_secret":0}"#,
            r#"{"user_cache_secret":[""]}"#,
            r#"{"cache_salt":"theirs"}"#,
            r#"{"cache_salt":7,"user_cache_secret":{}}"#,
            // Written with an escape, it is the same member.
            r#"{"user_cache_\u0073ecret":"","cache_\u0073alt":"theirs"}"#,
            // Each occurrence of a member that repeats goes.
            r#"{"user_cache_secret":"","cache_salt":"a","user_cache_secret":"","cache_salt":"b"}"#,
            r#"{"user_cache_secret":"theirs","user_cache_secret":""}"#,
        ] {
            assert_eq!(injected(body), Some(format!("{{{}}}", sent())), "{body}");
        }
    }

    #[test]
    fn a_secret_in_the_body_is_the_root_secret_and_is_not_sent() {
        let caller = format!(
            r#""user_cache_secret":"{CALLER_SENT_SECRET}","cache_salt":"{CALLER_SENT_SALT}""#
        );
        for body in [
            r#"{"model":"m","user_cache_secret":"caller-secret"}"#,
            r#"{"user_cache_secret":"caller-secret","model":"m","cache_salt":"theirs"}"#,
            // Of a member that repeats, the last one counts.
            r#"{"user_cache_secret":"","model":"m","user_cache_secret":"caller-secret"}"#,
        ] {
            let sent = injected(body).unwrap();
            assert_eq!(sent, format!(r#"{{"model":"m",{caller}}}"#), "{body}");
            assert!(!sent.contains("caller-secret"));
        }
    }

    /// A carrier that keeps the request that reaches it.
    #[derive(Default)]
    struct Capture(std::sync::Mutex<Option<Request>>);

    impl RoundTrip for Capture {
        fn round_trip(&self, request: Request) -> BoxFuture<Result<Response, Failure>> {
            *self.0.lock().unwrap() = Some(request);
            let response = Response::from(http::Response::new(reqwest::Body::from("")));
            Box::pin(std::future::ready(Ok(response)))
        }
    }

    #[tokio::test]
    async fn the_shared_fixtures_of_a_router_client() {
        let cases = [
            (
                "/v1/chat/completions",
                r#"{"model":"test-model","prompt_cache_key":"spec","tools":[{"strict":true,"name":"f","n":1.5}],"messages":[{"role":"system","content":"sys"},{"role":"user","content":"hello"}]}"#,
                r#"{"model":"test-model","prompt_cache_key":"spec","tools":[{"strict":true,"name":"f","n":1.5}],"messages":[{"role":"system","content":"sys"},{"role":"user","content":"hello"}],"#,
                Some((SENT_SECRET, SENT_SALT)),
            ),
            (
                "/v1/chat/completions",
                r#"{"model":"test-model","user_cache_secret":"caller-secret","messages":[{"role":"user","content":"hello"}]}"#,
                r#"{"model":"test-model","messages":[{"role":"user","content":"hello"}],"#,
                Some((CALLER_SENT_SECRET, CALLER_SENT_SALT)),
            ),
            (
                "/v1/embeddings",
                r#"{"model":"test-model","input":"hello"}"#,
                r#"{"model":"test-model","input":"hello"}"#,
                None,
            ),
        ];
        for (path, body, others, members) in cases {
            let capture = Arc::new(Capture::default());
            let carrier: Arc<dyn RoundTrip> = capture.clone();
            let layer = with_cache_secret(carrier, Some(Secret::new(SECRET)));
            let url = format!("https://router.example{path}");
            let mut request = Request::new(Method::POST, url.parse().unwrap());
            *request.body_mut() = Some(body.into());
            layer.round_trip(request).await.unwrap();
            let sent = capture.0.lock().unwrap().take().unwrap();
            assert!(sent.headers().is_empty(), "a router client sets no header");
            let expected = match members {
                Some((secret, salt)) => {
                    format!(r#"{others}"user_cache_secret":"{secret}","cache_salt":"{salt}"}}"#)
                }
                None => others.to_owned(),
            };
            let sent = sent.body().and_then(reqwest::Body::as_bytes).unwrap();
            assert_eq!(std::str::from_utf8(sent).unwrap(), expected, "{path}");
        }
    }

    #[test]
    fn only_a_post_with_a_body_to_a_cached_endpoint_carries_the_member() {
        let request = |method: Method, url: &str, body: Option<&'static str>| {
            let mut request = Request::new(method, url.parse().unwrap());
            *request.body_mut() = body.map(reqwest::Body::from);
            request
        };
        let host = "https://enclave.example.com";
        for path in [
            "/v1/chat/completions",
            "/chat/completions",
            "/v1/completions",
            "/v1/responses",
            "/prefix/api/v1/responses",
            "/responses",
        ] {
            let url = format!("{host}{path}");
            assert!(eligible(&request(Method::POST, &url, Some("{}"))), "{path}");
            // The query is no part of the path.
            let url = format!("{host}{path}?stream=true");
            assert!(eligible(&request(Method::POST, &url, Some("{}"))), "{path}");
            let url = format!("{host}{path}");
            assert!(!eligible(&request(Method::POST, &url, None)), "{path}");
            assert!(!eligible(&request(Method::PUT, &url, Some("{}"))), "{path}");
            assert!(!eligible(&request(Method::GET, &url, Some("{}"))), "{path}");
        }
        for path in [
            "/v1/embeddings",
            "/v1/audio/transcriptions",
            "/v1/responses/",
            "/v1/responses/resp_1",
            "/v1/chat/completions/x",
            "/",
        ] {
            let url = format!("{host}{path}");
            assert!(
                !eligible(&request(Method::POST, &url, Some("{}"))),
                "{path}"
            );
        }
        // The path, not the query, decides.
        let url = format!("{host}/v1/embeddings?next=/responses");
        assert!(!eligible(&request(Method::POST, &url, Some("{}"))));
    }
}
