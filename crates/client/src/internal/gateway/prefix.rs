//! The input of a request's cache prefix: what Tinfoil's inference router
//! keys a request on, under the router's bounds, so that a gateway keeps
//! on one replica the requests that a router keeps on one.

use std::collections::BTreeMap;

use serde_json::value::RawValue;

use crate::internal::transport::cachesecret::Members;

/// The bytes that the flattened tools, system message and first user
/// message share.
pub(crate) const PREFIX_WINDOW_BYTES: usize = 1024;

/// The least prompt size that carries a prefix without a
/// `prompt_cache_key`.
pub(crate) const MIN_PREFIX_PROMPT_BYTES: usize = 4096;

/// The size of the length that goes in front of each frame.
const LENGTH_BYTES: usize = 4;

/// How deep the values of a body are read. A value that nests deeper is
/// read as missing, so that no body can exhaust the stack.
const MAX_DEPTH: usize = 128;

const PROMPT_CACHE_KEY: &str = "prompt_cache_key";
const CHAT_COMPLETIONS_PATH: &str = "/chat/completions";
const COMPLETIONS_PATH: &str = "/completions";
const RESPONSES_PATH: &str = "/responses";

/// The roles of the message that holds the system prompt.
const SYSTEM_ROLES: [&str; 2] = ["system", "developer"];
const USER_ROLES: [&str; 1] = ["user"];

/// The endpoints whose requests carry a prompt.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Endpoint {
    ChatCompletions,
    Completions,
    Responses,
}

impl Endpoint {
    /// The endpoint that `path` ends in, if any. The match needs no `/v1`
    /// prefix, so a gateway that is mounted under a path qualifies.
    pub(crate) fn of(path: &str) -> Option<Self> {
        if path.ends_with(CHAT_COMPLETIONS_PATH) {
            Some(Endpoint::ChatCompletions)
        } else if path.ends_with(COMPLETIONS_PATH) {
            Some(Endpoint::Completions)
        } else if path.ends_with(RESPONSES_PATH) {
            Some(Endpoint::Responses)
        } else {
            None
        }
    }
}

/// A JSON value. A number is its token as the body writes it, so that a
/// prefix does not depend on how a language prints a number.
#[derive(Debug, PartialEq)]
enum Json<'a> {
    Null,
    Bool(bool),
    Number(&'a str),
    String(String),
    Array(Vec<Json<'a>>),
    /// The members by name. Of a name that repeats, the last value counts.
    Object(BTreeMap<String, Json<'a>>),
}

/// Reads `raw`, or `None` for a value that nests deeper than
/// [`MAX_DEPTH`] or holds a string that cannot be decoded.
fn read<'a>(raw: &'a RawValue, depth: usize) -> Option<Json<'a>> {
    let text = raw.get();
    let deeper = depth.checked_add(1).filter(|depth| *depth <= MAX_DEPTH)?;
    Some(match text.as_bytes().first()? {
        b'n' => Json::Null,
        b't' => Json::Bool(true),
        b'f' => Json::Bool(false),
        b'"' => Json::String(serde_json::from_str(text).ok()?),
        b'[' => {
            let items: Vec<&'a RawValue> = serde_json::from_str(text).ok()?;
            Json::Array(
                items
                    .into_iter()
                    .map(|item| read(item, deeper))
                    .collect::<Option<_>>()?,
            )
        }
        b'{' => {
            let Members(members) = serde_json::from_str(text).ok()?;
            let mut object = BTreeMap::new();
            for (name, value) in members {
                object.insert(name, read(value, deeper)?);
            }
            Json::Object(object)
        }
        _ => Json::Number(text),
    })
}

/// Whether `value` is there: neither absent nor `null`.
fn present(value: Option<&Json<'_>>) -> bool {
    !matches!(value, None | Some(Json::Null))
}

/// The `content` of the first element of `messages` that is an object
/// whose `role` is one of `roles`.
fn first_content<'j, 'a>(messages: &'j [Json<'a>], roles: &[&str]) -> Option<&'j Json<'a>> {
    messages.iter().find_map(|message| {
        let Json::Object(message) = message else {
            return None;
        };
        match message.get("role") {
            Some(Json::String(role)) if roles.contains(&role.as_str()) => {
                // The first message of the role decides, whatever it holds.
                Some(message.get("content"))
            }
            _ => None,
        }
    })?
}

/// The bytes of the strings in `value`, at any depth.
fn size(value: Option<&Json<'_>>) -> usize {
    match value {
        Some(Json::String(text)) => text.len(),
        Some(Json::Array(items)) => items
            .iter()
            .fold(0, |sum: usize, item| sum.saturating_add(size(Some(item)))),
        Some(Json::Object(members)) => members.values().fold(0, |sum: usize, member| {
            sum.saturating_add(size(Some(member)))
        }),
        _ => 0,
    }
}

/// The size of the `content` of each object element of a list of
/// messages, and of any other value itself.
fn content_size(value: Option<&Json<'_>>) -> usize {
    let Some(Json::Array(messages)) = value else {
        return size(value);
    };
    messages
        .iter()
        .fold(0, |sum: usize, message| match message {
            Json::Object(message) => sum.saturating_add(size(message.get("content"))),
            _ => sum,
        })
}

/// Appends `content` behind its length as a 4-byte big-endian integer.
fn append_length_prefixed(out: &mut Vec<u8>, content: &[u8]) {
    let length = u32::try_from(content.len()).unwrap_or(u32::MAX);
    out.extend_from_slice(&length.to_be_bytes());
    out.extend_from_slice(content);
}

/// Appends `content` as a frame that ends within `budget`: nothing unless
/// more than the length's bytes remain, and otherwise the content cut to
/// what remains after its length, which is the length of what is kept.
fn append_frame(out: &mut Vec<u8>, content: &[u8], budget: usize) {
    let room = budget
        .saturating_sub(out.len())
        .saturating_sub(LENGTH_BYTES);
    if room == 0 {
        return;
    }
    let kept = content.get(..room).unwrap_or(content);
    append_length_prefixed(out, kept);
}

/// Appends the frames of `value` within `budget`: a string, a boolean and
/// a number as one frame each, an array as its elements in order, and an
/// object as each member's name and value in the order of the names.
fn append_flattened(out: &mut Vec<u8>, value: &Json<'_>, budget: usize) {
    if out.len() >= budget {
        return;
    }
    match value {
        Json::Null => {}
        Json::Bool(true) => append_frame(out, b"true", budget),
        Json::Bool(false) => append_frame(out, b"false", budget),
        Json::Number(token) => append_frame(out, token.as_bytes(), budget),
        Json::String(text) => append_frame(out, text.as_bytes(), budget),
        Json::Array(items) => {
            for item in items {
                append_flattened(out, item, budget);
            }
        }
        Json::Object(members) => {
            for (name, member) in members {
                append_frame(out, name.as_bytes(), budget);
                append_flattened(out, member, budget);
            }
        }
    }
}

/// The bytes that the cache prefix of a request to `endpoint` is the HMAC
/// of, or `None` for a request that carries no prefix. `member` returns
/// the value of a member of the request's body.
///
/// The input is the `prompt_cache_key`, then the tools, the system
/// message and the first user message, each flattened into what the ones
/// before it left of [`PREFIX_WINDOW_BYTES`], and each behind its length.
/// A request is keyed, and so has an input, when its `prompt_cache_key`
/// is a non-empty string, or when its prompt measures at least
/// [`MIN_PREFIX_PROMPT_BYTES`] and one of the three fields is there.
pub(crate) fn prefix_input<'a>(
    endpoint: Endpoint,
    member: impl Fn(&str) -> Option<&'a RawValue>,
) -> Option<Vec<u8>> {
    let value = |name: &str| member(name).and_then(|raw| read(raw, 0));
    let key = match value(PROMPT_CACHE_KEY) {
        Some(Json::String(key)) => key,
        _ => String::new(),
    };
    let tools = value("tools");
    let (first, second) = match endpoint {
        Endpoint::ChatCompletions => (value("messages"), None),
        Endpoint::Completions => (value("prompt"), None),
        Endpoint::Responses => (value("instructions"), value("input")),
    };
    let (system, user, prompt_size) = match endpoint {
        Endpoint::ChatCompletions => {
            let (system, user) = match &first {
                Some(Json::Array(messages)) => (
                    first_content(messages, &SYSTEM_ROLES),
                    first_content(messages, &USER_ROLES),
                ),
                _ => (None, None),
            };
            (system, user, content_size(first.as_ref()))
        }
        Endpoint::Completions => (None, first.as_ref(), size(first.as_ref())),
        Endpoint::Responses => {
            let user = match &second {
                Some(Json::Array(input)) => first_content(input, &USER_ROLES),
                Some(Json::String(_)) => second.as_ref(),
                _ => None,
            };
            let measured = size(first.as_ref()).saturating_add(content_size(second.as_ref()));
            (first.as_ref(), user, measured)
        }
    };
    let prompt_size = prompt_size.saturating_add(size(tools.as_ref()));
    let fields = [tools.as_ref(), system, user];
    let covered = fields.iter().any(|field| present(*field));
    if key.is_empty() && (prompt_size < MIN_PREFIX_PROMPT_BYTES || !covered) {
        return None;
    }
    let mut input = Vec::new();
    append_length_prefixed(&mut input, key.as_bytes());
    let mut budget = PREFIX_WINDOW_BYTES;
    for field in fields {
        let mut flat = Vec::new();
        if let Some(field) = field {
            append_flattened(&mut flat, field, budget);
        }
        budget = budget.saturating_sub(flat.len());
        append_length_prefixed(&mut input, &flat);
    }
    Some(input)
}

#[cfg(test)]
#[path = "prefix_tests.rs"]
mod tests;
