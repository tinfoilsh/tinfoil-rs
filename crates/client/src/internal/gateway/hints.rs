//! The cache hints of a request: keyed tokens of what makes two requests
//! share a prompt prefix, by which a gateway keeps such requests on one
//! replica without learning what they say.

use std::collections::BTreeMap;

use aws_lc_rs::hmac;
use serde_json::value::RawValue;

use crate::error::Error;
use crate::internal::fetch::lower_hex;
use crate::internal::transport::cachesecret::{Members, derive};

/// What the key of the tokens is derived under, from the root secret.
const HINTS_INFO: &[u8] = b"tinfoil/client-cache-hints/v1";

/// The first member of the hints, which names their format.
const VERSION: &str = "v=1";

/// What leads the last member of the hints, the size of the body, which
/// grows with a conversation.
pub(crate) const SIZE_MEMBER: &str = "; n=";

/// The bytes of a keyed hash that make a token.
const TOKEN_BYTES: usize = 16;

/// The letters of the tokens: of the cache partition, of the
/// `prompt_cache_key`, of the tools, of the system message, of the first
/// user message within its budget, and of that whole message.
const PARTITION: &str = "p";
const CACHE_KEY: &str = "k";
const TOOLS: &str = "t";
const SYSTEM: &str = "s";
const USER: &str = "u";
const WHOLE_USER: &str = "c";

/// The bytes of the tools, of the system message and of the first user
/// message that a token covers, each for itself.
const FIELD_BUDGET_BYTES: usize = 1024;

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
/// hint does not depend on how a language prints a number.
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

/// The frames of one field as its token hashes them, within a budget.
struct Frames {
    hash: hmac::Context,
    /// The bytes of the frames that were written.
    written: usize,
    budget: usize,
}

impl Frames {
    /// Writes `content` as a frame, behind its length as a 4-byte
    /// big-endian integer: nothing unless more than the length's bytes
    /// remain of the budget, and otherwise the content cut to what remains
    /// after its length, which is the length of what is kept.
    fn frame(&mut self, content: &[u8]) {
        let room = self
            .budget
            .saturating_sub(self.written)
            .saturating_sub(LENGTH_BYTES);
        if room == 0 {
            return;
        }
        let kept = content.get(..room).unwrap_or(content);
        let length = u32::try_from(kept.len()).unwrap_or(u32::MAX);
        self.hash.update(&length.to_be_bytes());
        self.hash.update(kept);
        self.written = self
            .written
            .saturating_add(LENGTH_BYTES)
            .saturating_add(kept.len());
    }

    /// Writes the frames of `value`: a string, a boolean and a number as
    /// one frame each, an array as its elements in order, and an object as
    /// each member's name and value in the order of the names.
    fn flatten(&mut self, value: &Json<'_>) {
        if self.written >= self.budget {
            return;
        }
        match value {
            Json::Null => {}
            Json::Bool(true) => self.frame(b"true"),
            Json::Bool(false) => self.frame(b"false"),
            Json::Number(token) => self.frame(token.as_bytes()),
            Json::String(text) => self.frame(text.as_bytes()),
            Json::Array(items) => {
                for item in items {
                    self.flatten(item);
                }
            }
            Json::Object(members) => {
                for (name, member) in members {
                    self.frame(name.as_bytes());
                    self.flatten(member);
                }
            }
        }
    }
}

/// The cache hints of a request to `endpoint` whose body has `size` bytes,
/// under the root secret `root`. `member` returns the value of a member
/// of the body.
///
/// The hints are `v=1`, then a token for the cache partition (`p`), for
/// the `prompt_cache_key` (`k`), for the tools (`t`), the system message
/// (`s`) and the first user message (`u`), each flattened within
/// [`FIELD_BUDGET_BYTES`] of its own, and for the whole first user message
/// (`c`), then the size (`n`). A token is the first [`TOKEN_BYTES`] of the
/// HMAC of its letter, a zero byte and its input, under a key that is
/// derived from the root secret, and is left out when its input is empty.
/// A field is hashed as it is flattened, so that none is copied.
pub(crate) fn cache_hints<'a>(
    endpoint: Endpoint,
    member: impl Fn(&str) -> Option<&'a RawValue>,
    root: &[u8],
    size: usize,
) -> Result<String, Error> {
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
    let (system, user) = match endpoint {
        Endpoint::ChatCompletions => match &first {
            Some(Json::Array(messages)) => (
                first_content(messages, &SYSTEM_ROLES),
                first_content(messages, &USER_ROLES),
            ),
            _ => (None, None),
        },
        Endpoint::Completions => (None, first.as_ref()),
        Endpoint::Responses => {
            // Without `instructions`, the system prompt is an item of
            // `input`.
            let instructions = first.as_ref().filter(|json| **json != Json::Null);
            match &second {
                Some(Json::Array(input)) => (
                    instructions.or_else(|| first_content(input, &SYSTEM_ROLES)),
                    first_content(input, &USER_ROLES),
                ),
                Some(Json::String(_)) => (instructions, second.as_ref()),
                _ => (instructions, None),
            }
        }
    };
    let hmac_key = hmac::Key::new(hmac::HMAC_SHA256, &derive(root, HINTS_INFO)?);
    let start = |name: &str| {
        let mut hash = hmac::Context::with_key(&hmac_key);
        hash.update(name.as_bytes());
        hash.update(&[0]);
        hash
    };
    let token = |name: &str, hash: hmac::Context| {
        let hash = hash.sign();
        let token = hash.as_ref().get(..TOKEN_BYTES).unwrap_or_default();
        format!("; {name}={}", lower_hex(token))
    };
    let mut hints = format!("{VERSION}{}", token(PARTITION, start(PARTITION)));
    if !key.is_empty() {
        let mut hash = start(CACHE_KEY);
        hash.update(key.as_bytes());
        hints.push_str(&token(CACHE_KEY, hash));
    }
    let fields = [
        (TOOLS, tools.as_ref(), FIELD_BUDGET_BYTES),
        (SYSTEM, system, FIELD_BUDGET_BYTES),
        (USER, user, FIELD_BUDGET_BYTES),
        (WHOLE_USER, user, usize::MAX),
    ];
    for (name, value, budget) in fields {
        let mut frames = Frames {
            hash: start(name),
            written: 0,
            budget,
        };
        if let Some(value) = value {
            frames.flatten(value);
        }
        if frames.written > 0 {
            hints.push_str(&token(name, frames.hash));
        }
    }
    Ok(format!("{hints}{SIZE_MEMBER}{size}"))
}

#[cfg(test)]
#[path = "hints_tests.rs"]
mod tests;
