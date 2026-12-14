//! Attested HTTP and OpenAI clients for Tinfoil enclaves.
//!
//! A Tinfoil enclave proves what code it runs with an attestation
//! document. The clients of this crate fetch that document, verify it with
//! the [`verifier`], and then bind their traffic to the keys that the
//! verified document endorses, so that requests reach that enclave and
//! nothing else. A client verifies before its constructor returns, checks
//! its options before any network I/O, verifies again by itself when the
//! verification expires or the enclave's key changes, and refuses a
//! request to any origin other than the one that it is bound to.
//!
//! # Choosing a client
//!
//! | route | HTTP client |
//! |---|---|
//! | Tinfoil's router, discovered (recommended) | [`RouterHttpClient`] |
//! | an enclave that the caller names | [`EnclaveHttpClient`] |
//! | Tinfoil's gateway, which selects a replica of each request's model (experimental) | [`GatewayHttpClient`] |
//!
//! The OpenAI client, `OpenAIClient`, is a layer over either of the first
//! two HTTP clients:
//! `OpenAIClient::new(http, options, config)` builds one without further
//! network I/O, and `Client::connect(config)` (the same type) is the
//! one-line drop-in over a router. It needs the `openai` feature, which is
//! on by default; without it the crate is the HTTP clients and the
//! verifier, and does not depend on `async_openai`.
//!
#![cfg_attr(feature = "openai", doc = "```no_run")]
#![cfg_attr(not(feature = "openai"), doc = "```ignore")]
//! use tinfoil::async_openai::config::OpenAIConfig;
//! use tinfoil::chat::{ChatCompletionRequestUserMessageArgs, CreateChatCompletionRequestArgs};
//!
//! # async fn run() -> Result<(), Box<dyn std::error::Error>> {
//! let client = tinfoil::Client::connect(OpenAIConfig::new().with_api_key("...")).await?;
//! let request = CreateChatCompletionRequestArgs::default()
//!     .model("gpt-oss-120b")
//!     .messages([ChatCompletionRequestUserMessageArgs::default()
//!         .content("Hello!")
//!         .build()?
//!         .into()])
//!     .build()?;
//! let response = client.chat().create(request).await?;
//! # let _ = response;
//! # Ok(())
//! # }
//! ```
//!
//! # Shape
//!
//! - **Constructors that do I/O are named `connect`.** `connect(..)` uses
//!   the defaults; `builder(..)` returns a builder whose setters each set
//!   one option and whose `connect()` creates the client.
//! - **A client is a handle**: `Clone`, `Send` and `Sync` over shared
//!   state, with methods on `&self`. There is no `close`; dropping the
//!   last clone releases the connections, and no background task runs.
//! - **Requests use `reqwest`'s types.** The crate re-exports [`reqwest`]
//!   and, with the `openai` feature, `async_openai`, so that the types in
//!   its API are the ones that it was built with.
//! - **Cancellation is dropping the future.** Every async method says
//!   what a drop leaves behind. Deadlines are the builders' `timeout`
//!   option and [`RequestBuilder::timeout`]. There is no blocking API; the
//!   clients need a Tokio runtime.
//! - **Errors** are [`Error`] values with an [`ErrorKind`]: configuration,
//!   network or attestation; or, outside those categories, random, when the
//!   operating system's random number generator fails while a router client
//!   generates the cache secret of the process, and `connect` fails with
//!   the generator's error as the source. A response body is read with `reqwest`'s
//!   methods, whose error is `reqwest`'s; [`Error::from_reqwest`] returns
//!   the client's error inside it. Errors from the OpenAI API keep
//!   `async_openai`'s type; `Error::from_openai` returns the client's
//!   error inside one, except for a typed stream that fails after it
//!   started, whose error holds a message only.
//!
//! # What is protected
//!
//! In [`Transport::Tls`], the default, every connection is pinned to
//! the attested TLS key, which protects the whole request and response. In
//! [`Transport::Ehbp`], request and response bodies are sealed to the
//! attested HPKE key and stay private through a proxy; the method, URL and
//! headers are not sealed, and neither is a request without a body.
//!
//! # Limits of the protection
//!
//! - **[`Transport::Ehbp`] does not authenticate the end of a
//!   response.** Each part of a sealed response body is authenticated, and
//!   so is the order of the parts: the content cannot be forged, altered
//!   or reordered. Nothing marks the last part, so whoever controls the
//!   connection can end a sealed response early between two parts, or
//!   return a sealed `4xx` or `5xx` response with no parts, and the read
//!   ends without an error. A sealed `2xx` response is returned only once
//!   its first part has authenticated. A
//!   response that is cut inside a part is an error. A caller that needs
//!   to know that a response is complete checks the response's own
//!   terminator: that the JSON document is whole, or that the final event
//!   of a stream arrived. The event-stream parser reports a stream that
//!   is cut inside an event.
//! - **In [`Transport::Ehbp`] a request without a body is sent as it
//!   is**, and its response is returned as it arrives, neither encrypted
//!   nor authenticated. An error response to a sealed request that is not
//!   sealed itself is passed through as received, since a proxy may
//!   refuse a request before it reaches the enclave; nothing of it is
//!   authenticated. The exceptions return no response. A `2xx` response
//!   to a sealed request that is not sealed is refused. The enclave's key
//!   rejection, a `422` with the protocol's key-configuration problem, is
//!   an attestation error, after which the client verifies again and
//!   sends the request once more if its body can be sent again. A request
//!   whose streamed body turns out to be empty goes out unsealed and is
//!   held to the rules of a sealed one: a `2xx` response and a response
//!   that claims to be sealed are attestation errors. So is the
//!   key-configuration problem in answer to such a request, but it is not
//!   a key rejection, since nothing was sealed to a key: the current
//!   verification stays in place, the client does not verify again, and
//!   the request is not sent again.
//! - **A request without a cache secret uses the prompt-cache namespace
//!   that all such requests share.** An enclave client never adds a
//!   secret. A router client adds none to a request that is not a `POST`
//!   with a body to a path ending in `/chat/completions`, `/completions`
//!   or `/responses`; to a body that is not a single JSON object; or to a
//!   body in which `user_cache_secret` appears more than once or with a
//!   value that is not a string. A non-empty `user_cache_secret` string in
//!   the body is kept.
//! - **The router source is not trusted to make a router pass.**
//!   [`RouterHttpClient`] takes each candidate router, together with its
//!   attestation document, from Tinfoil's router endpoint over ordinary
//!   HTTPS, or from the caller's [`RouterAttestationFetcher`], and
//!   verifies the document like any other enclave's before it uses the
//!   router. A wrong answer can only cause attempts that fail, within the
//!   fixed time that discovery may take, except that the router source is
//!   trusted not to pair a host with another router's document (see
//!   [`RouterAttestationFetcher`]).
//! - **Fetchers are not trusted.** A document that an
//!   [`AttestationFetcher`] returns, such as an [`AttestationRelay`], is
//!   verified as a directly fetched one is.
//!
//! # Features
//!
//! | feature | what it adds |
//! |---|---|
//! | `openai` (default) | the OpenAI client over `async_openai`, with its chat completion, embedding, audio and responses APIs; the relaxed chat helper; the `sse` and `multimodal` modules |
//! | `serde` | `serde::Serialize` for [`verifier::VerificationReport`] and the types that it holds, in the JSON form that `to_json()` writes, through the verifier's feature of the same name |
//!
//! The other API families of `async_openai` are opt-in. Each feature below
//! implies `openai` and adds the family's calls to the OpenAI client,
//! where they go through the attested HTTP client like every other call.
//! Whether an enclave serves a family is up to the enclave.
//!
//! | feature | API family |
//! |---|---|
//! | `openai-administration` | organization administration: users, projects, API keys, audit logs |
//! | `openai-batches` | batches |
//! | `openai-byot` | the `_byot` variants of every call, which take and return the caller's own types |
//! | `openai-chatkit` | ChatKit sessions and threads |
//! | `openai-completions` | legacy text completions |
//! | `openai-containers` | containers and their files |
//! | `openai-content-provenance-checks` | content provenance checks |
//! | `openai-evals` | evals and their runs |
//! | `openai-files` | files |
//! | `openai-fine-tuning` | fine-tuning jobs |
//! | `openai-models` | listing and retrieving models |
//! | `openai-moderations` | moderations |
//! | `openai-safety` | safety alerts |
//! | `openai-skills` | skills |
//! | `openai-uploads` | multipart uploads |
//! | `openai-vector-stores` | vector stores |
//!
//! `async_openai`'s realtime API is not offered: it opens WebSocket
//! connections of its own, which the attested client cannot protect. Nor
//! is its images API, whose `ImagesResponse::save` downloads image URLs
//! outside the attested client; no Tinfoil model serves it. Its
//! webhook verification and OpenAPI schema generation make no request and
//! are not offered either, and neither is its videos API, which
//! `async_openai` has deprecated.

// Clippy has no test exemption for this lint, unlike the other denied
// lints (see clippy.toml). Overflow in a test is a test failure.
#![cfg_attr(test, allow(clippy::arithmetic_side_effects))]

mod attested_client;
mod enclave_client;
mod error;
mod fetchers;
mod gateway_client;
mod internal;
#[cfg(feature = "openai")]
mod openai;
mod options;
mod request;
mod router_client;
mod trust;

#[cfg(feature = "openai")]
pub mod multimodal;
#[cfg(feature = "openai")]
pub mod sse;

/// The verifier that the clients are built on: offline verification of
/// attestation documents, the verification policy and the verified facts.
pub use tinfoil_verifier as verifier;

#[cfg(feature = "openai")]
pub use async_openai;
pub use reqwest;

/// `async_openai`'s audio types.
#[cfg(feature = "openai")]
pub use async_openai::types::audio;
/// `async_openai`'s chat types.
#[cfg(feature = "openai")]
pub use async_openai::types::chat;
/// `async_openai`'s embedding types.
#[cfg(feature = "openai")]
pub use async_openai::types::embeddings;

pub use attested_client::AttestedHttpClient;
pub use enclave_client::{EnclaveHttpClient, EnclaveHttpClientBuilder};
pub use error::{Error, ErrorKind};
pub use fetchers::{
    AttestationFetcher, AttestationRelay, FetchFuture, RouterAttestation, RouterAttestationFetcher,
    RouterAttestationRelay,
};
pub use gateway_client::{
    GatewayHttpClient, GatewayHttpClientBuilder, ModelPin, ReplicaVerification, fetch_catalog,
};
pub use internal::gateway::catalog::{Catalog, CatalogEntry};
#[cfg(feature = "openai")]
pub use openai::relaxed::{
    RelaxedChat, RelaxedChatRequestBuilder, RelaxedResponse, RelaxedStream, RelaxedStreamChunk,
    RelaxedToolCall,
};
#[cfg(feature = "openai")]
pub use openai::{Client, OpenAIClient, OpenAIOptions};
pub use options::Transport;
pub use request::RequestBuilder;
pub use router_client::{RouterHttpClient, RouterHttpClientBuilder};
pub use trust::Trust;

// Compiles the examples of the repository's README as documentation tests,
// so that they cannot drift from the API.
#[cfg(all(doctest, feature = "openai"))]
#[doc = include_str!("../../../README.md")]
struct ReadmeExamples;

// And the examples of the migration guide. Its examples of the earlier API
// are marked `ignore`.
#[cfg(all(doctest, feature = "openai"))]
#[doc = include_str!("../../../MIGRATION.md")]
struct MigrationExamples;

/// The version of this SDK.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");
