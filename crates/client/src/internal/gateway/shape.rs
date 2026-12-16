//! Shapes a request for a gateway: the routing headers that the gateway
//! reads in place of the sealed body, and the cache members of the body.

use bytes::Bytes;
use http_body_util::{BodyExt, LengthLimitError, Limited};
use reqwest::header::{CONTENT_TYPE, HeaderMap, HeaderName, HeaderValue};
use reqwest::{Method, Request};
use serde_json::value::RawValue;

use crate::error::{Error, ErrorKind};
use crate::internal::gateway::hints::{Endpoint, cache_hints};
use crate::internal::transport::cachesecret::{
    FIELD, Members, SALT_FIELD, Unread, root_secret, scoped,
};
use crate::options::Secret;

/// The request header that names the model of a sealed body.
pub(crate) const MODEL_HEADER: HeaderName = HeaderName::from_static("x-tinfoil-model");

/// The request header that carries the cache hints.
pub(crate) const CACHE_HINTS_HEADER: HeaderName = HeaderName::from_static("x-tinfoil-cache-hints");

/// The largest multipart upload that is read into memory to find its
/// model.
pub(crate) const MAX_MULTIPART_BODY_BYTES: usize = 64 << 20;

/// The request-body member that names the model.
const MODEL_FIELD: &str = "model";

const JSON_MEDIA_TYPE: &str = "application/json";
const MULTIPART_MEDIA_TYPE: &str = "multipart/form-data";

/// Shapes `request` for the gateway, with `secret` as the client's cache
/// secret. Only a `POST` with a body is shaped, by its media type:
///
/// - **JSON.** The body is read into memory, so that it can be sent again;
///   a stream that produces no data stays a stream.
///   A body that is one JSON object names its model in
///   [`MODEL_HEADER`], unless the caller set the header. On the endpoints
///   that carry a prompt, the object gets its cache members ([`scoped`])
///   and the request its cache hints ([`cache_hints`]), under the body's
///   root secret ([`root_secret`]). A caller's [`CACHE_HINTS_HEADER`] is
///   replaced there, and kept everywhere else. Any other body is sent as
///   it is, without headers.
/// - **Multipart.** An upload without a caller's [`MODEL_HEADER`] is read
///   into memory, up to [`MAX_MULTIPART_BODY_BYTES`], and names its one
///   `model` field in the header. With the header it is sent as it is.
///
/// A configuration error for a JSON object that repeats a member that the
/// client reads, for an upload that does not hold exactly one non-empty
/// `model` field that is no file, and for a model that cannot be a header
/// value. A body that fails to be read is a network error.
pub(crate) async fn shape(mut request: Request, secret: Option<&Secret>) -> Result<Request, Error> {
    if request.method() != Method::POST || request.body().is_none() {
        return Ok(request);
    }
    let Some(media_type) = media_type(request.headers()) else {
        return Ok(request);
    };
    if media_type == MULTIPART_MEDIA_TYPE {
        if !names_model(request.headers()) {
            shape_multipart(&mut request).await?;
        }
        return Ok(request);
    }
    if media_type != JSON_MEDIA_TYPE {
        return Ok(request);
    }
    // A body in memory stays where it is unless it changes.
    let read = match request.body().and_then(reqwest::Body::as_bytes) {
        Some(_) => None,
        None => Some(buffer(&mut request, None).await?),
    };
    let body = match &read {
        Some(read) => read.as_ref(),
        None => request
            .body()
            .and_then(reqwest::Body::as_bytes)
            .unwrap_or_default(),
    };
    let endpoint = Endpoint::of(request.url().path());
    let shaped = shape_json(body, request.headers(), endpoint, secret)?;
    let Shaped { model, hints, body } = shaped;
    if let Some(model) = model {
        request.headers_mut().insert(MODEL_HEADER, model);
    }
    if let Some(hints) = hints {
        request.headers_mut().insert(CACHE_HINTS_HEADER, hints);
    }
    match (body, read) {
        (Some(body), _) => *request.body_mut() = Some(reqwest::Body::from(body)),
        // A stream that produced no data stays one: it is still a body to
        // the sealing transport, which holds the response to the rules for
        // a sealed request.
        (None, Some(read)) if read.is_empty() => {
            let empty = futures_util::stream::empty::<Result<Bytes, std::convert::Infallible>>();
            *request.body_mut() = Some(reqwest::Body::wrap_stream(empty));
        }
        (None, Some(read)) => *request.body_mut() = Some(reqwest::Body::from(read)),
        (None, None) => {}
    }
    Ok(request)
}

/// The media type of a request, in lowercase and without its parameters.
fn media_type(headers: &HeaderMap) -> Option<String> {
    let value = headers.get(CONTENT_TYPE)?.to_str().ok()?;
    let media_type = value.split(';').next()?.trim();
    Some(media_type.to_ascii_lowercase())
}

/// Whether the caller named the model in [`MODEL_HEADER`].
fn names_model(headers: &HeaderMap) -> bool {
    headers
        .get(MODEL_HEADER)
        .is_some_and(|model| !model.is_empty())
}

/// Takes the body of `request` into memory, refusing one over `limit`
/// bytes with a configuration error. A body that fails is a network
/// error.
async fn buffer(request: &mut Request, limit: Option<usize>) -> Result<Bytes, Error> {
    let Some(body) = request.body_mut().take() else {
        return Ok(Bytes::new());
    };
    let unread =
        |error: reqwest::Error| Error::wrap(ErrorKind::Network, Unread(error.without_url()));
    let Some(limit) = limit else {
        return Ok(body.collect().await.map_err(unread)?.to_bytes());
    };
    match Limited::new(body, limit).collect().await {
        Ok(read) => Ok(read.to_bytes()),
        Err(error) if error.is::<LengthLimitError>() => Err(Error::configuration(format!(
            "the multipart upload exceeds {limit} bytes"
        ))),
        Err(error) => Err(match error.downcast::<reqwest::Error>() {
            Ok(error) => unread(*error),
            Err(error) => Error::wrap(ErrorKind::Network, error),
        }),
    }
}

/// Reads an upload into memory and names its model in [`MODEL_HEADER`].
/// The body is sent as it was, from memory.
async fn shape_multipart(request: &mut Request) -> Result<(), Error> {
    let content_type = request
        .headers()
        .get(CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .unwrap_or_default();
    let boundary = multer::parse_boundary(content_type)
        .ok()
        .filter(|boundary| !boundary.is_empty())
        .ok_or_else(|| Error::configuration("the multipart upload is missing its boundary"))?;
    let body = buffer(request, Some(MAX_MULTIPART_BODY_BYTES)).await?;
    let model = multipart_model(body.clone(), boundary).await?;
    let model = model_value(&model)?;
    request.headers_mut().insert(MODEL_HEADER, model);
    *request.body_mut() = Some(reqwest::Body::from(body));
    Ok(())
}

/// The one `model` field of the upload `body`. A configuration error for
/// a body that is no well-formed upload, and unless it holds exactly one
/// `model` field that is not empty and no `model` part that is a file.
async fn multipart_model(body: Bytes, boundary: String) -> Result<String, Error> {
    let invalid = |error: multer::Error| {
        Error::configuration(format!("the multipart upload is invalid: {error}"))
    };
    let parts = futures_util::stream::once(async move { Ok::<_, std::convert::Infallible>(body) });
    let mut upload = multer::Multipart::new(parts, boundary);
    let mut models = Vec::new();
    let mut file = false;
    while let Some(part) = upload.next_field().await.map_err(invalid)? {
        if part.name() != Some(MODEL_FIELD) {
            continue;
        }
        if part.file_name().is_some() {
            file = true;
        } else {
            models.push(part.text().await.map_err(invalid)?);
        }
    }
    match (models.pop(), models.is_empty(), file) {
        (Some(model), true, false) if !model.trim().is_empty() => Ok(model),
        _ => Err(Error::configuration(
            "the multipart upload must contain exactly one non-empty model field",
        )),
    }
}

/// `model` as the value of [`MODEL_HEADER`].
fn model_value(model: &str) -> Result<HeaderValue, Error> {
    HeaderValue::from_bytes(model.as_bytes())
        .map_err(|_| Error::configuration("the model of the request cannot be sent in a header"))
}

/// What a JSON body does to its request.
#[derive(Debug, PartialEq)]
struct Shaped {
    /// The value of [`MODEL_HEADER`], when the body sets it.
    model: Option<HeaderValue>,
    /// The value of [`CACHE_HINTS_HEADER`], for a body that gets its cache
    /// members.
    hints: Option<HeaderValue>,
    /// The body to send in place of the caller's.
    body: Option<Vec<u8>>,
}

/// Reads the JSON `body` of a request with `headers` to `endpoint`.
fn shape_json(
    body: &[u8],
    headers: &HeaderMap,
    endpoint: Option<Endpoint>,
    secret: Option<&Secret>,
) -> Result<Shaped, Error> {
    let unshaped = Shaped {
        model: None,
        hints: None,
        body: None,
    };
    let Some(Members(members)) = std::str::from_utf8(body)
        .ok()
        .and_then(|text| serde_json::from_str(text).ok())
    else {
        return Ok(unshaped);
    };
    refuse_repeated_members(&members)?;
    // Of a member that repeats, the last one counts.
    let member = |name: &str| {
        members
            .iter()
            .rev()
            .find(|(member, _)| member == name)
            .map(|(_, value)| *value)
    };
    let string =
        |name: &str| member(name).and_then(|raw| serde_json::from_str::<String>(raw.get()).ok());
    let model = match string(MODEL_FIELD) {
        Some(model) if !names_model(headers) => Some(model_value(&model)?),
        _ => None,
    };
    let Some(endpoint) = endpoint else {
        return Ok(Shaped { model, ..unshaped });
    };
    let Some(root) = root_secret(&members, secret) else {
        return Ok(Shaped { model, ..unshaped });
    };
    let hints = cache_hints(endpoint, member, root.as_bytes(), body.len())?;
    let hints = HeaderValue::from_str(&hints)
        .map_err(|_| Error::configuration("the cache hints cannot be sent in a header"))?;
    Ok(Shaped {
        model,
        hints: Some(hints),
        body: Some(scoped(&members, &root)?),
    })
}

/// Refuses a JSON object that repeats a member that the client reads. The
/// client and a server could each read another of the repeats, so that the
/// model that the client verified, or the cache scope that it derived,
/// would not be the one that the server uses.
fn refuse_repeated_members(members: &[(String, &RawValue)]) -> Result<(), Error> {
    let repeated: Vec<String> = [MODEL_FIELD, FIELD, SALT_FIELD]
        .into_iter()
        .filter(|name| members.iter().filter(|(member, _)| member == name).count() > 1)
        .map(|name| format!("{name:?}"))
        .collect();
    match repeated.len() {
        0 => Ok(()),
        1 => Err(Error::configuration(format!(
            "the request body repeats the {} member",
            repeated.join(", ")
        ))),
        _ => Err(Error::configuration(format!(
            "the request body repeats the {} members",
            repeated.join(", ")
        ))),
    }
}

#[cfg(test)]
#[path = "shape_tests.rs"]
mod tests;
