//! Shapes a request for a gateway: the routing headers that the gateway
//! reads in place of the sealed body, and the cache salt that the client
//! derives because no router sits between it and the engine.

use std::borrow::Cow;

use aws_lc_rs::{hkdf, hmac};
use base64::Engine;
use base64::engine::DecodePaddingMode;
use base64::engine::general_purpose::{GeneralPurpose, GeneralPurposeConfig, URL_SAFE_NO_PAD};
use bytes::Bytes;
use http_body_util::{BodyExt, LengthLimitError, Limited};
use reqwest::header::{AUTHORIZATION, CONTENT_TYPE, HeaderMap, HeaderName, HeaderValue};
use reqwest::{Method, Request};
use serde_json::value::RawValue;

use crate::error::{Error, ErrorKind};
use crate::internal::fetch::lower_hex;
use crate::internal::gateway::prefix::{Endpoint, prefix_input};
use crate::internal::transport::cachesecret::{FIELD, Members, Unread};
use crate::options::Secret;

/// The request header that names the model of a sealed body.
pub(crate) const MODEL_HEADER: HeaderName = HeaderName::from_static("x-tinfoil-model");

/// The request header that carries the cache prefix.
pub(crate) const CACHE_PREFIX_HEADER: HeaderName =
    HeaderName::from_static("x-tinfoil-cache-prefix");

/// The largest multipart upload that is read into memory to find its
/// model.
pub(crate) const MAX_MULTIPART_BODY_BYTES: usize = 64 << 20;

/// The request-body member that carries the derived cache salt.
const CACHE_SALT_FIELD: &str = "cache_salt";

/// The request-body member that names the model.
const MODEL_FIELD: &str = "model";

/// What the cache salt and the key of the cache prefix are derived under,
/// from the secret and the caller's identity.
const CACHE_SALT_INFO: &[u8] = b"tinfoil/client-cache-salt/v2";
const CACHE_ROUTE_INFO: &[u8] = b"tinfoil/client-cache-route/v3";

/// The size of a derived salt or key.
const DERIVED_BYTES: usize = 32;

const JSON_MEDIA_TYPE: &str = "application/json";
const MULTIPART_MEDIA_TYPE: &str = "multipart/form-data";
const BEARER_SCHEME: &[u8] = b"bearer";

/// An access token is a JWT whose parts [`TOKEN_PART_SEPARATOR`] separates
/// and whose header names the type [`ACCESS_TOKEN_TYPE`], with or without
/// [`MEDIA_TYPE_PREFIX`].
const TOKEN_PART_SEPARATOR: u8 = b'.';
const ACCESS_TOKEN_TYPE: &str = "at+jwt";
const MEDIA_TYPE_PREFIX: &str = "application/";

/// The members of a token's header and payload that name its type and its
/// subject.
const TOKEN_TYPE_MEMBER: &str = "typ";
const TOKEN_SUBJECT_MEMBER: &str = "sub";

/// Decodes a part of a token: base64url without padding, whose last
/// character may hold bits that belong to no byte.
const TOKEN_PART: GeneralPurpose = GeneralPurpose::new(
    &base64::alphabet::URL_SAFE,
    GeneralPurposeConfig::new()
        .with_decode_padding_mode(DecodePaddingMode::RequireNone)
        .with_decode_allow_trailing_bits(true),
);

/// Shapes `request` for the gateway, with `secret` as the client's cache
/// secret. Only a `POST` with a body is shaped, by its media type:
///
/// - **JSON.** The body is read into memory, so that it can be sent again;
///   a stream that produces no data stays a stream.
///   A body that is one JSON object names its model in
///   [`MODEL_HEADER`], unless the caller set the header. On the endpoints
///   that carry a prompt, the object gets the derived `cache_salt` in
///   place of its `user_cache_secret`, and the request gets its cache
///   prefix when it is keyed ([`prefix_input`]). A caller's
///   [`CACHE_PREFIX_HEADER`] is replaced or removed there, and kept
///   everywhere else. Any other body is sent as it is, without headers.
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
    let Shaped {
        model,
        prefix,
        body,
    } = shaped;
    if let Some(model) = model {
        request.headers_mut().insert(MODEL_HEADER, model);
    }
    match prefix {
        Prefix::Kept => {}
        Prefix::Removed => {
            request.headers_mut().remove(CACHE_PREFIX_HEADER);
        }
        Prefix::Derived(prefix) => {
            request.headers_mut().insert(CACHE_PREFIX_HEADER, prefix);
        }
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

/// What becomes of a request's [`CACHE_PREFIX_HEADER`].
#[derive(Debug, PartialEq)]
enum Prefix {
    /// The caller's header, or none, stays.
    Kept,
    /// The caller's header is removed: the request is not keyed.
    Removed,
    /// The header is the derived prefix.
    Derived(HeaderValue),
}

/// What a JSON body does to its request.
#[derive(Debug, PartialEq)]
struct Shaped {
    /// The value of [`MODEL_HEADER`], when the body sets it.
    model: Option<HeaderValue>,
    prefix: Prefix,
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
        prefix: Prefix::Kept,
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
    let secret = match string(FIELD).filter(|secret| !secret.is_empty()) {
        Some(secret) => secret,
        None => match secret {
            Some(secret) if !secret.expose().is_empty() => secret.expose().to_owned(),
            _ => return Ok(Shaped { model, ..unshaped }),
        },
    };
    let identity = cache_identity(bearer_credential(headers));
    let salt = derive(secret.as_bytes(), &identity, CACHE_SALT_INFO)?;
    let prefix =
        match prefix_input(endpoint, member) {
            Some(input) => {
                let key = derive(secret.as_bytes(), &identity, CACHE_ROUTE_INFO)?;
                let key = hmac::Key::new(hmac::HMAC_SHA256, &key);
                let prefix = lower_hex(hmac::sign(&key, &input).as_ref());
                Prefix::Derived(HeaderValue::from_str(&prefix).map_err(|_| {
                    Error::configuration("the cache prefix cannot be sent in a header")
                })?)
            }
            None => Prefix::Removed,
        };
    let body = with_cache_salt(&members, &URL_SAFE_NO_PAD.encode(salt))?;
    Ok(Shaped {
        model,
        prefix,
        body: Some(body),
    })
}

/// Refuses a JSON object that repeats a member that the client reads. The
/// client and a server could each read another of the repeats, so that the
/// model that the client verified, or the cache scope that it derived,
/// would not be the one that the server uses.
fn refuse_repeated_members(members: &[(String, &RawValue)]) -> Result<(), Error> {
    let repeated: Vec<String> = [MODEL_FIELD, FIELD, CACHE_SALT_FIELD]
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

/// The credential of the first `Authorization` header when its scheme is
/// `Bearer`, in any case, without the whitespace around it; empty for any
/// other header and without one.
fn bearer_credential(headers: &HeaderMap) -> &[u8] {
    let Some(authorization) = headers.get(AUTHORIZATION) else {
        return &[];
    };
    let authorization = authorization.as_bytes().trim_ascii();
    let mut parts = authorization.splitn(2, |byte| *byte == b' ');
    match (parts.next(), parts.next()) {
        (Some(scheme), Some(credential)) if scheme.eq_ignore_ascii_case(BEARER_SCHEME) => {
            credential.trim_ascii()
        }
        _ => &[],
    }
}

/// Whom the cache salt and the cache prefix of a request with `credential`
/// are derived for: the subject of an access token, so that a caller keeps
/// both when its token is renewed, and the credential itself otherwise.
/// Nothing in the token is verified, and the subject authorizes nothing:
/// the replica verifies the token before it serves the request.
fn cache_identity(credential: &[u8]) -> Cow<'_, [u8]> {
    match access_token_subject(credential) {
        Some(subject) => Cow::Owned(subject.into_bytes()),
        None => Cow::Borrowed(credential),
    }
}

/// The subject of `credential` when it is an access token: three parts, of
/// which the last encodes at least one byte, the first a JSON object whose
/// type is that of an access token, and the second a JSON object whose
/// subject is a string that is not empty.
fn access_token_subject(credential: &[u8]) -> Option<String> {
    let parts: Vec<&[u8]> = credential
        .split(|byte| *byte == TOKEN_PART_SEPARATOR)
        .collect();
    let [header, payload, signature] = parts.as_slice() else {
        return None;
    };
    if TOKEN_PART.decode(signature).ok()?.is_empty() {
        return None;
    }
    let token_type = token_member(header, TOKEN_TYPE_MEMBER)?.to_ascii_lowercase();
    let token_type = token_type
        .strip_prefix(MEDIA_TYPE_PREFIX)
        .unwrap_or(&token_type);
    if token_type != ACCESS_TOKEN_TYPE {
        return None;
    }
    token_member(payload, TOKEN_SUBJECT_MEMBER).filter(|subject| !subject.is_empty())
}

/// The string member `name` of the JSON object that `part` encodes.
fn token_member(part: &[u8], name: &str) -> Option<String> {
    let decoded = TOKEN_PART.decode(part).ok()?;
    let Members(members) = serde_json::from_slice(&decoded).ok()?;
    let (_, value) = members.iter().rev().find(|(member, _)| member == name)?;
    serde_json::from_str(value.get()).ok()
}

/// `HKDF-SHA256` of `secret` with `identity` as the salt, for `info`.
fn derive(secret: &[u8], identity: &[u8], info: &[u8]) -> Result<[u8; DERIVED_BYTES], Error> {
    let mut derived = [0u8; DERIVED_BYTES];
    hkdf::Salt::new(hkdf::HKDF_SHA256, identity)
        .extract(secret)
        .expand(&[info], hkdf::HKDF_SHA256)
        .and_then(|output| output.fill(&mut derived))
        .map_err(|_| Error::configuration("the cache secret cannot be used to derive a key"))?;
    Ok(derived)
}

/// The object of `members` with `cache_salt` set to `salt` and without
/// `user_cache_secret`: the engine needs only the salt, so the secret
/// never leaves the client. Every other member keeps its place and its
/// value as the caller wrote it.
fn with_cache_salt(members: &[(String, &RawValue)], salt: &str) -> Result<Vec<u8>, Error> {
    let unwritable = |_| Error::configuration("the request body cannot be written");
    let mut out = String::from("{");
    for (name, value) in members {
        if name == FIELD || name == CACHE_SALT_FIELD {
            continue;
        }
        out.push_str(&serde_json::to_string(name).map_err(unwritable)?);
        out.push(':');
        out.push_str(value.get());
        out.push(',');
    }
    out.push_str(&serde_json::to_string(CACHE_SALT_FIELD).map_err(unwritable)?);
    out.push(':');
    out.push_str(&serde_json::to_string(salt).map_err(unwritable)?);
    out.push('}');
    Ok(out.into_bytes())
}

#[cfg(test)]
#[path = "shape_tests.rs"]
mod tests;
