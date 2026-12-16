# Tinfoil Rust SDK

[![Build Status](https://github.com/tinfoilsh/tinfoil-rs/actions/workflows/test.yml/badge.svg)](https://github.com/tinfoilsh/tinfoil-rs/actions)
[![Documentation](https://img.shields.io/badge/docs-tinfoil.sh-blue)](https://docs.tinfoil.sh/sdk/rust-sdk)

A Rust client for verifiably private AI inference with Tinfoil. Before a client sends anything, it fetches the enclave's attestation document, verifies it, and binds its traffic to the keys that the verified document endorses, so that requests reach that enclave and nothing else.

The repository holds two crates:

| crate | what it is |
|---|---|
| `tinfoil` (`crates/client`) | The attested HTTP clients, and OpenAI clients that wrap [async-openai](https://github.com/64bit/async-openai) with the same API. It re-exports the verifier as `tinfoil::verifier`. |
| `tinfoil-verifier` (`crates/verifier`) | Offline verification of attestation documents. It opens no connections, reads no files and needs no async runtime, and it can be used alone. |

Coming from 0.2? See [MIGRATION.md](MIGRATION.md).

## Installation

Releases are git tags of this repository. Depend on a tag, with the latest release tag from the repository's [releases page](https://github.com/tinfoilsh/tinfoil-rs/releases) in place of `<release tag>`:

```toml
[dependencies]
tinfoil = { git = "https://github.com/tinfoilsh/tinfoil-rs", tag = "<release tag>" }
tokio = { version = "1", features = ["macros", "rt-multi-thread"] }
```

For the verifier alone:

```toml
[dependencies]
tinfoil-verifier = { git = "https://github.com/tinfoilsh/tinfoil-rs", tag = "<release tag>" }
```

The clients need a Tokio runtime. There is no blocking API.

## Quick start

```rust,no_run
use tinfoil::Client;
use tinfoil::async_openai::config::OpenAIConfig;
use tinfoil::chat::{ChatCompletionRequestUserMessageArgs, CreateChatCompletionRequestArgs};

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let api_key = std::env::var("TINFOIL_API_KEY")?;

    // Discovers Tinfoil's router and verifies it before returning.
    let client = Client::connect(OpenAIConfig::new().with_api_key(api_key)).await?;

    let request = CreateChatCompletionRequestArgs::default()
        .model("gpt-oss-120b") // see https://docs.tinfoil.sh/models/chat
        .messages([ChatCompletionRequestUserMessageArgs::default()
            .content("Say this is a test")
            .build()?
            .into()])
        .build()?;

    let response = client.chat().create(request).await?;
    for choice in response.choices {
        println!("{}", choice.message.content.unwrap_or_default());
    }
    Ok(())
}
```

`Client` (another name for `OpenAIClient`) dereferences to `async_openai::Client`, so the whole async-openai API is available on it, streaming included. Request and response types are re-exported as `tinfoil::chat`, `tinfoil::audio` and `tinfoil::embeddings`, and the crates themselves as `tinfoil::async_openai` and `tinfoil::reqwest`, so that the types in the API are the ones that the SDK was built with.

The API key travels only in the `OpenAIConfig` that you pass. The SDK reads no API key from the environment. (`OpenAIConfig::new()` itself reads `OPENAI_API_KEY`; `with_api_key` replaces what it read.)

## Clients

| route | HTTP client |
|---|---|
| Tinfoil's router, discovered (recommended) | `RouterHttpClient` |
| an enclave that you name | `EnclaveHttpClient` |
| Tinfoil's gateway, which selects a replica of each request's model (experimental) | `GatewayHttpClient` |

The OpenAI client is a layer over either of the first two: `OpenAIClient::new(http, options, config)` takes a verified HTTP client and does no further network I/O, and `Client::connect(config)` builds one over a router in one line.

Every HTTP client:

- is created by `connect(..)`, with the defaults, or by `builder(..)` followed by setters and `connect()`. Options are checked before any network I/O, and the enclave is verified before `connect` returns. A gateway client is created by `builder()` and `build()` instead, without network I/O, and verifies a model's replica on the model's first request;
- verifies the enclave again by itself when the verification expires or the enclave's key changes;
- refuses a request to any origin other than the one that it is bound to;
- is a cheap-to-clone handle, `Send` and `Sync`, with methods on `&self`. There is nothing to close, and no background task runs.

### HTTP clients

The HTTP clients send requests with `reqwest`'s types: `get`, `post`, `put`, `patch`, `delete`, `head` and `request` return a request builder, and `execute` takes a `reqwest::Request`. URLs are absolute.

```rust,no_run
use tinfoil::{EnclaveHttpClient, Trust};

async fn list_models(api_key: &str) -> Result<String, Box<dyn std::error::Error>> {
    // A host (not a URL), and who vouches for the code that it runs.
    let client = EnclaveHttpClient::connect(
        "inference.tinfoil.sh",
        Trust::EitherPin {
            repo: "tinfoilsh/confidential-model-router".into(),
            project: "tinfoilsh/confidential-model-router".into(),
        },
    )
    .await?;

    // What the verification established, step by step.
    let report = client.last_verification_attempt()?;
    for step in report.steps() {
        println!("{}: {}", step.layer, step.status);
    }
    let verified = report.verified_facts().ok_or("not verified")?;
    println!("code digest: {}", verified.code_digest());
    println!("TLS key:     {:?}", verified.tls_public_key_fp());

    let response = client
        .get(client.base_url().join("v1/models")?)
        .bearer_auth(api_key)
        .send()
        .await?;
    Ok(response.text().await?)
}
```

The `Trust` argument names who vouches for the enclave's config. It is one of:

| variant | accepts |
|---|---|
| `Trust::RepoPin { repo }`, or `Trust::repo(..)` | v2 collateral for a GitHub repository, `owner/name[@tag][@sha256:digest]` |
| `Trust::ProjectPin { project, registry_ids }`, or `Trust::project(..)` | v3 collateral for a config registry project, `org/project[@revision][@sha256:digest]`, endorsed by the public registry (`registry_ids: None`) or by exactly the registries listed |
| `Trust::SignedBy { keys, project }` | v3 configs whose endorsements your keys sign, optionally restricted to a project |
| `Trust::AuthorizedBy(..)` | v3 configs that your own function authorizes |
| `Trust::EmbeddedConfig { name, bytes }` | v3 collateral for exactly the config bytes that you supply |
| `Trust::EitherPin { repo, project }` | either of the first two, for the migration from v2 to v3 collateral |

The same name can belong to different owners as a repository and as a project, so neither is satisfied by the other's collateral. An empty repository or project, and an empty list of registry IDs, are configuration errors.

`RouterHttpClient::connect()` takes no host: it asks Tinfoil's router endpoint for a router together with that router's attestation document, keeps the first router that passes verification, asking again without the routers that failed, and otherwise uses `inference.tinfoil.sh`.

`GatewayHttpClient::builder().build()` takes no host either. It is experimental: the gateway route is new, and its API may change. The client sends each request to Tinfoil's gateway, `https://inference-gateway.tinfoil.sh/`, with the body sealed to a replica of the model that the request names, as in `Transport::Ehbp`. On a model's first request it asks the gateway to select a replica, verifies the attestation document that comes with the answer against the model's project in the `tinfoil-inference` namespace of Tinfoil's config registry, and seals nothing to a replica that has not passed; `model_pin(model, ModelPin::project(..))` pins a model to a revision or a digest of its project. The gateway is not attested: it sees the method, the URL and the headers of each request, among them the API key, the model's name, the SDK's name and version, and cache hints that are keyed on the cache secret, and never a body. The client remembers the replica of each model and each value of the cache hints without their size, 1024 of them at most, so that a conversation stays on one replica as it grows. A `GET` without a body to a path ending in `/models` asks for the model list: the gateway answers it itself, and nothing of it is attested. When the gateway refuses to select a replica, as with `404` for a model that it does not serve or `503` for one without a healthy replica, its answer is the response of the request, not an error, and nothing of it is attested either; `ensure_verified` and `reverify` then fail, with a configuration error for a `404` and a network error otherwise. `ensure_verified(model)` and `reverify(model)` take the model, and `replicas()` lists each replica that the client has tried to verify, with its current verification and its last attempt. The client keeps 256 replicas at most, and gives up the least recently used for one more. With `catalog(..)`, such as one that `tinfoil::fetch_catalog(url)` read, the client takes a replica that it does not remember from the hosts that the catalog lists, spreading such requests over them, instead of asking the gateway.

On every client, `ensure_verified()` returns the report of a verification that is valid now (verifying first if needed), `reverify()` verifies again unconditionally, `current_verification()` returns the report of the verification that requests are bound to now without I/O, or `None` once it has expired or a failure has discarded it, and `last_verification_attempt()` returns the outcome of the most recent attempt without I/O: its report, or the error that the client reported for it, so that a failed re-verification replaces an earlier success. The two differ after a re-verification that fails with a network error: the last attempt is that error, while the current verification is still the earlier report, under which requests still go through. The `on_verification_attempt` option is called with the host and the outcome of every attempt, a retry and each router that discovery tries included, outside the client's locks. When `reverify()` fails with an attestation error, the client discards the previous verification even if it is still fresh, and closes its idle connections: the next request verifies again, and is not sent if that verification fails too. A network or a configuration error leaves the previous verification in place until it expires. On the OpenAI client, `http_client()` returns the HTTP client underneath as an `AttestedHttpClient`, which has these methods and the request methods; match on it for the concrete client.

Which to use when: a readiness or health check calls `ensure_verified()`, which returns at once while the cached verification is valid and verifies when it is not. Clients do not verify again in the background, so `current_verification()` is `None` between a verification's expiry and the next request, and a check that read it would fail then. A status display shows `current_verification()` for the verification in use and `last_verification_attempt()` for the outcome of the latest attempt. Live status and logging use `on_verification_attempt`, which sees every attempt, the retries that `last_verification_attempt()` has already moved past included.

Redirects are not followed on attested requests: a `3xx` response is returned to the caller, except in the EHBP mode, where one that answers a sealed request fails the request.

## Transports

| transport | what is protected | when to use it |
|---|---|---|
| `Transport::Tls` (default) | The whole request and response. Every connection is pinned to the attested TLS key: the standard certificate checks run, then the server's public key is compared with the attested fingerprint, on every handshake. | A direct connection to the enclave. |
| `Transport::Ehbp { proxy_url }` | Request and response bodies, which are sealed to the attested HPKE key ([EHBP](https://docs.tinfoil.sh/resources/ehbp)). The method, the URL and the headers are **not** sealed, and neither is a request without a body or the response to it. | Routing through your own backend or another proxy. |

A proxy exists only inside `Transport::Ehbp`: `proxy_url: None` connects directly to the enclave, and `Some(url)` sends requests to a proxy that forwards them. Requests to it carry the header `X-Tinfoil-Enclave-Url`, so that the proxy knows where to forward them. The proxy sees the headers of every request, an API key among them. See the [proxy server guide](https://docs.tinfoil.sh/guides/proxy-server).

```rust,no_run
use std::time::Duration;

use tinfoil::async_openai::config::OpenAIConfig;
use tinfoil::{OpenAIClient, OpenAIOptions, RouterHttpClient, Transport};

async fn through_a_proxy(api_key: &str) -> Result<OpenAIClient, tinfoil::Error> {
    let http = RouterHttpClient::builder()
        .transport(Transport::Ehbp {
            proxy_url: Some("https://api.example.com/tinfoil/".into()),
        })
        .timeout(Duration::from_secs(120))
        .connect()
        .await?;
    // The key is sent in a header, which the proxy can read and replace.
    let config = OpenAIConfig::new().with_api_key(api_key);
    // Requests go to https://api.example.com/tinfoil/v1/.
    OpenAIClient::new(http, OpenAIOptions::default(), config)
}
```

The proxy URL must be absolute and use HTTPS, without credentials, a query string or a fragment. `http://` is accepted only for the name `localhost` and for a loopback IP address: `127.0.0.0/8` or `[::1]`. An IPv4 address must be written as four decimal numbers. An enclave client refuses a proxy URL on the enclave's own origin; leave `proxy_url` unset to connect directly. The transport is the option and nothing else: a client never falls back from one transport to the other.

### TLS version and key exchange

The pinned connections of the `Tls` transport, to the enclave and to an HTTPS forward proxy, including those that follow a re-verification, use TLS 1.3 and a hybrid post-quantum key exchange. They offer TLS 1.3 only, and the key exchange groups `X25519MLKEM768` and then `SecP256r1MLKEM768`, and no classical group. A server that accepts neither TLS 1.3 nor one of these groups fails the handshake, which is a network error, and no request is sent to it. The client accepts no TLS options for these connections, and the settings belong to each client's own TLS configuration: the SDK installs no process-wide default crypto provider, and one that the process installs does not change them.

Every other TLS connection that the client opens itself, such as the attestation fetches, router discovery, a relay over HTTPS and the EHBP requests, whether direct or through a proxy, uses the defaults of the `aws-lc-rs` provider: TLS 1.3 or 1.2, and `X25519MLKEM768` first with a fallback to `X25519`, `secp256r1` and `secp384r1`. These connections carry material that is verified by signature, or bodies that EHBP seals, so they keep working through TLS-inspecting proxies and hosts without a hybrid group. An enclave's attestation endorses an `hpke` key, and may also endorse a post-quantum `hpke-pq` key. EHBP seals bodies to the `hpke-pq` key when the enclave endorses one, with MLKEM768-X25519 (X-Wing), a hybrid post-quantum KEM. Otherwise it seals to the `hpke` key with the KEM that its format names: MLKEM768-X25519 for a key in the `https://tinfoil.sh/key/mlkem768-x25519-hpke/v1` format, and X25519, which is not post-quantum, for a key in the `https://tinfoil.sh/key/x25519-hpke/v1` format. A hybrid key that fails the ML-KEM key check is an attestation error, and the client never falls back from the `hpke-pq` key to the `hpke` key. The client never chooses the KEM or the key from the enclave's EHBP key discovery. `VerifiedFacts::hpke_public_key()` returns the attested `hpke` key in either format, `hpke_public_key_format()` returns its format, and `hpke_pq_public_key()` returns the `hpke-pq` key. An `hpke-pq` item in any format other than MLKEM768-X25519 is an attestation error in either transport mode, and a document without an `hpke` key is one in EHBP mode, even when it endorses an `hpke-pq` key. A `fetch_attestation` or `fetch_router_attestation` closure opens its own connections, with its own TLS settings; what it returns is verified like any other document.

## Reaching only your own origin

A client fetches two things besides its requests: each enclave's attestation document, directly from the enclave, and, on the router route, each candidate router together with its document, from `https://atc.tinfoil.sh/router-attestation`. The builders' `fetch_attestation(..)` and `fetch_router_attestation(..)` let you choose how they are obtained, so that a client in a browser-like environment, or one that should not reveal its IP address to enclaves, reaches only your origin. Together with an EHBP proxy URL, every request goes there:

```rust,no_run
use tinfoil::{AttestationRelay, RouterAttestationRelay, RouterHttpClient, Transport};

async fn through_my_origin() -> Result<RouterHttpClient, tinfoil::Error> {
    RouterHttpClient::builder()
        // Requests, with sealed bodies.
        .transport(Transport::Ehbp {
            proxy_url: Some("https://app.example/tinfoil/proxy/".into()),
        })
        // GET https://app.example/tinfoil/.well-known/tinfoil-attestation?nonce=..&enclave=..
        .fetch_attestation(AttestationRelay::new("https://app.example/tinfoil")?)
        // GET https://app.example/tinfoil/router-attestation?nonce=..&exclude=..
        .fetch_router_attestation(RouterAttestationRelay::new("https://app.example/tinfoil")?)
        .connect()
        .await
}
```

The attestation relay forwards each request to `https://<enclave>/.well-known/tinfoil-attestation?nonce=<nonce>` and returns the body unchanged; it should forward only to the enclave hosts that you expect, so that it is not an open proxy. The router attestation relay forwards each request to `https://atc.tinfoil.sh/router-attestation` with the same query, and returns the status, the body and the `Tinfoil-Router-Host` header unchanged; a relay on another origin than the page that uses it exposes that header with `Access-Control-Expose-Headers`. A relay URL follows the rules of a proxy URL, and an invalid one is an error of `new`. Neither option changes what is trusted: every document is verified as a directly fetched one is, and discovery still runs and verifies every router. During discovery, the candidates' documents come from the router fetch; the fallback's and every later verification's come from `fetch_attestation`, or directly from the router.

Any `Fn(String, [u8; 32])` closure whose future returns `Result<Vec<u8>, tinfoil::verifier::BoxError>` is an attestation fetcher too, and any `Fn([u8; 32], Vec<String>)` closure whose future returns `Result<(String, Vec<u8>), tinfoil::verifier::BoxError>` is a router attestation fetcher: it receives the nonce and the hosts that discovery has rejected so far, and returns a router that is not among them, with its document for the nonce. An attestation fetcher's error is a network error unless it is a `tinfoil::Error`, which keeps its kind. A router host has one spelling, so that an excluded router cannot come back under an alias: a DNS name or IPv4 address of ASCII letters, digits and `-` in labels separated by single dots (no empty label or trailing dot, and four decimal octets without leading zeros when the last label is a number or starts with `0x`), or a canonical IPv6 address in brackets without a zone that is not IPv4-mapped, optionally with `:` and a port from 1 to 65535 without a leading zero, other than the default, 443, which is left out. A router attestation fetcher's error, a host that is not such a spelling or that was excluded, and a document over 32 MiB are not reported: discovery falls back to `inference.tinfoil.sh`.

## Limits of the protection

- **EHBP mode does not authenticate the end of a response.** Each part of a sealed response body is authenticated, and so is the order of the parts, so the content cannot be forged, altered or reordered. Nothing marks the last part, though: whoever controls the connection (a proxy, for example) can end a sealed response early between two parts, or return a sealed `4xx` or `5xx` response with no parts at all, and the read ends without an error. A sealed `2xx` response is returned only once its first part has authenticated: a first part that does not authenticate, or a `2xx` response with no parts, fails the request itself. A response that is cut inside a part is an error. If you need to know that a response is complete, check its own terminator: that the JSON document is whole, or that the final event of a stream arrived. The SSE parser (`chat_relaxed().create_stream`, `sse::parse_event_stream`) reports a stream that is cut inside an event, and a stream that ends after a complete event without `[DONE]` ends without an error.
- **In EHBP mode a request without a body is sent as it is**, and its response is returned as it arrives: neither is encrypted or authenticated. An error response (a status outside `2xx`) to a sealed request that is not sealed itself is passed through as received, because a proxy may refuse a request before it reaches the enclave; its status, headers and body are not authenticated either. There are exceptions, none of which returns a response. A `2xx` response to a sealed request that is not sealed is refused. The enclave's key rejection (a `422` with the protocol's key-configuration problem) is not returned either: it is an attestation error, and after a new verification the client sends the request once more if its body can be sent again. A request whose streamed body turns out to be empty goes out unsealed but is held to the rules of a sealed one: a `2xx` response and any response that claims to be sealed are attestation errors. So is the key-configuration problem in answer to such a request, but it is not a key rejection, since nothing was sealed to a key: the current verification stays in place, the client does not verify again, and the request is not sent again.
- **Requests without a cache secret share one prompt-cache namespace** with every other request that carries none. An enclave client never adds a secret. A router client sets none in a request that is not a `POST` with a body to a path ending in `/chat/completions`, `/completions` or `/responses`, or in a body that is not a single JSON object, which is sent as it is.
- **The OpenAI clients bound the responses that are read into memory for you.** async-openai reads a response whole, and in EHBP mode an error response, or the response to a request without a body, can come from a proxy. A body beyond its limit is not cut short: the read fails with a network error (`Error::from_openai` finds it, except in a typed stream, whose errors hold a message only).

  | response | read into memory up to |
  |---|---|
  | an error response (any status outside `2xx`) of a typed or relaxed call | 1 MiB |
  | a successful response of a typed call, streamed or not, and of `chat_relaxed().create` | 64 MiB |
  | a stream of `chat_relaxed().create_stream` or `sse::parse_event_stream` | 16 MiB per line and per event; no limit on the whole stream |
  | a response of the HTTP clients | no limit: the caller reads the body |

  Within the 64 MiB of a typed stream, async-openai holds each event until it ends and reads ahead of the caller, without a limit of its own; `chat_relaxed().create_stream` bounds each event. To download something larger than 64 MiB (a file's content, for example), send the request through `http_client()` and read the body as a stream.
- **The router source is not trusted to make a router pass.** `RouterHttpClient` obtains each candidate router, with its document, from Tinfoil's router endpoint over ordinary HTTPS, or through your `fetch_router_attestation`, and verifies the document against the nonce that it sent, like any other enclave's, before it uses the router. A wrong answer can cause failed attempts within the 30 seconds that discovery may take, after which `inference.tinfoil.sh` is verified; it cannot make the client use an enclave that does not pass verification. An attestation document does not name the host that serves it, though, so the router source is trusted not to pair a host with another router's document: in EHBP mode such a host would receive the request headers, an API key among them, although not the sealed bodies. In TLS mode it could only pass the connection through to the router that the document attests.

## What verification covers

A verification passes only if all of the following hold. They are checked offline. The roots of trust are compiled into the verifier and cannot be replaced: the Sigstore trusted root, and the AMD and Intel roots for the hardware evidence. The rest of the policy has defaults that a `Verifier` of your own can replace: Tinfoil's public keys for config endorsements and for freshness approvals, the public registry as the only accepted config registry, the freshness window, and how a config is authorized (see [Custom verification policy](#custom-verification-policy)).

- **The hardware evidence is authentic.** The AMD SEV-SNP report or Intel TDX quote is signed by a key that chains to the vendor's root, and it satisfies the platform policy.
- **The evidence answers this request.** The document is bound to a fresh random nonce that the client sent.
- **The enclave runs what the trust argument names.** The enclave's measurement matches reference values for the config that the trust accepts. For a repository or a project (`RepoPin`, `ProjectPin`, `EitherPin`, and the router), those values are authenticated through signed endorsements and the Sigstore trusted root. Otherwise the config is accepted on your own authority: endorsements signed by your keys (`SignedBy`), a config that your function authorizes (`AuthorizedBy`), or the config bytes that you embed (`EmbeddedConfig`); the runtime and the platform are still authenticated as the policy says.
- **The evidence is fresh.** The signed freshness proofs are no older than the freshness window (seven days by default), and the verification expires when they stop vouching for the document.
- **The keys belong to the enclave.** The TLS key fingerprint and the HPKE key that the client binds its traffic to are part of what the hardware signed.

The result is a `tinfoil::verifier::VerificationReport`: one step for each layer (`envelope`, `provenance`, `quote` and `policy`), each `passed`, `failed`, `skipped` or `not_run`, and the `VerifiedFacts` of a verification that passed: the code digest and tag, the measurements, the endorsed keys, and when the verification expires. A rejected document is an attestation error whose source is the verifier's `Error::Verification`; its `VerificationError` names the layer that rejected the document and carries the report, with the step that failed and the partial facts that the steps before it established, such as the expected and the measured registers of a measurement that does not match. Partial facts authorize nothing: only verified facts hold the keys that a channel is bound to.

`report.to_json()` writes the report in the JSON form that every Tinfoil SDK writes, so that a user interface, a proxy or another process reads the reports of every SDK in the same way: snake_case members, a `schema_version` of `1`, the `steps`, exactly one of `verified_facts` and `partial_facts`, and `metadata`. A report from one of the clients names the host that the client contacted in `metadata.host` (for a router client, the router that it chose), so that a proxy that passes a report on need not add the host itself; the host is what the client connected to, not an attested fact. A report from the verifier itself has no `metadata.host`; `with_host` sets it. With the `serde` feature, `serde_json::to_string(&report)` writes the same form. The JSON is for display and transport, and never authorizes anything: anyone can write it, and nothing in the SDK reads it back into a report or into verified facts. Bind a channel only to the keys of the `VerifiedFacts` that a verification returned in your own process.

```rust
use std::error::Error as _;

use tinfoil::verifier::{Error as VerifierError, StepStatus};

fn explain(error: &tinfoil::Error) {
    let Some(VerifierError::Verification(rejected)) =
        error.source().and_then(|source| source.downcast_ref::<VerifierError>())
    else {
        return;
    };
    for step in rejected.report().steps() {
        if step.status == StepStatus::Failed {
            println!("{} failed: {}", step.layer, step.message);
        }
    }
}
```

## Custom verification policy

A `Policy` holds the checks that apply on top of the trust: pinned measurement registers, the freshness window, and how the runtime and platform artifacts are trusted. It is plain data, which the client builds its verifier from. Add a `verification_check` to veto the verified facts of a verification that the policy accepted.

```rust,no_run
use std::time::Duration;

use tinfoil::RouterHttpClient;
use tinfoil::verifier::{Expected, Policy};

async fn connect_pinned(launch_digest: &str) -> Result<RouterHttpClient, Box<dyn std::error::Error>> {
    let policy = Policy {
        // Only an SEV-SNP enclave with this launch measurement passes.
        pinned_registers: Some(Expected::parse_sev_snp(launch_digest)?),
        // Accept freshness evidence up to three days old.
        freshness_max_age: Duration::from_secs(3 * 24 * 60 * 60),
        ..Policy::default()
    };

    let client = RouterHttpClient::builder()
        .policy(policy)
        // Called for every verification that the client is about to rely
        // on. An error rejects the enclave.
        .verification_check(|verified| {
            println!("verified {} at {}", verified.config_repo(), verified.code_digest());
            if verified.hpke_public_key().is_none() {
                return Err("this deployment requires an HPKE key".into());
            }
            Ok(())
        })
        .connect()
        .await?;
    Ok(client)
}
```

The `artifacts` of a policy are an `ArtifactTrust`: artifacts that endorsements authenticate (the default, with Tinfoil's freshness keys or your own) or artifacts that you supply. Nothing in the trust argument or the policy replaces the Sigstore, AMD or Intel roots. A policy mistake, such as an empty key list, is a configuration error before any network I/O. To verify a document that you fetched yourself, build a `tinfoil::verifier::Verifier` from a `ConfigTrust` and a `Policy` and call `Verifier::verify_v3`.

## Error handling

Errors of the SDK are `tinfoil::Error` values. `kind()` says what to do about one:

| `ErrorKind` | meaning | what to do |
|---|---|---|
| `Configuration` | Invalid options, or a request that the client cannot protect (another origin, a reserved header). | Fix the caller; retrying will not help. |
| `Network` | The client could not reach what it needed, the enclave accepted neither TLS 1.3 nor a hybrid post-quantum key exchange group on a pinned connection, or a deadline passed (`is_timeout()`). | Retry later with the same client. |
| `Attestation` | The enclave could not be trusted, or its answer could not be authenticated. | The client verifies again on the next request. A failure that persists deserves an investigation. |
| `Random` | Not a category of the SDK: the operating system's random number generator failed while a router or gateway client without the `user_cache_secret` option generated the secret of the process, or the nonce that a candidate router or a gateway's replica has to answer. `source()` is the `getrandom::Error`. | The environment is broken; a later `connect`, `build` or request tries again. |

An attestation error from a verification (`connect`, `ensure_verified`, `reverify`, or the verification before a request: rejected evidence, a refusal by `verification_check`, no key for the transport mode) means that nothing was sent. In TLS mode the only other attestation error is a server certificate that fails the standard checks or lacks the attested key, which fails the handshake before the request is written; so in TLS mode no attestation error leaves a request delivered. In EHBP mode an attestation error can also arise after the sealed request has left: the answer says that the enclave does not hold the key, a success response carries no valid proof that the enclave sent it, or a part of the response body does not authenticate while it is read. Nobody else could read the request, but the enclave may have received it and acted on it. Send requests that must not take effect twice with an idempotency key, or check what became of them before sending them again.

The message starts with the kind, as in `attestation error: ...`, and `source()` returns the underlying error.

Calls of the async-openai API return async-openai's `OpenAIError`, and a response body is read with `reqwest`'s methods, which return `reqwest::Error`. `Error::from_openai` and `Error::from_reqwest` return the SDK's error inside either, if there is one:

```rust,no_run
use tinfoil::async_openai::error::OpenAIError;
use tinfoil::{Error, ErrorKind};

fn report(error: &OpenAIError) {
    match Error::from_openai(error) {
        Some(cause) if cause.kind() == ErrorKind::Attestation => {
            eprintln!("the enclave could not be verified: {cause}");
        }
        Some(cause) if cause.is_timeout() => eprintln!("timed out: {cause}"),
        // The message starts with the kind: "network error: ...".
        Some(cause) => eprintln!("{cause}"),
        // The API answered with an error, or async-openai failed.
        None => eprintln!("API error: {error}"),
    }
}

async fn read(response: tinfoil::reqwest::Response) -> Option<String> {
    match response.text().await {
        Ok(text) => Some(text),
        Err(error) => {
            // In EHBP mode, a body that stops authenticating is an
            // attestation error; a broken connection is a network error.
            match Error::from_reqwest(&error) {
                Some(cause) => eprintln!("{cause}"),
                None => eprintln!("{error}"),
            }
            None
        }
    }
}
```

`Error::from_openai` finds the SDK's error in every call that fails before its response arrives, in calls whose response is read whole, and at any point in `chat_relaxed()` calls and streams. It does not find it in a stream of a typed call (`chat().create_stream(..)` and the like) that fails after it started: such a stream still ends with an error and delivers nothing after it, but async-openai keeps only a message (`OpenAIError::StreamError`), so an attestation failure, a broken connection and a deadline cannot be told apart there. Use `chat_relaxed().create_stream(..)` where that matters.

See also the [error handling guide](https://docs.tinfoil.sh/sdk/error-handling).

## Timeouts and retries

**Deadlines.** By default a client sets no overall deadline. The builders' `timeout(duration)` bounds each operation of the client: `connect`, each `ensure_verified` and `reverify`, and each request from the call until the response body has been read, including the wait for a verification that the request needs. A request's own `timeout` replaces it for that request. On the OpenAI clients it bounds each request that a call sends and each wait between two attempts, not the call as a whole: a call has up to three attempts and two waits, so it can take several times the timeout. Dropping a future cancels its operation.

These bounds are fixed:

| operation | bound |
|---|---|
| fetching an attestation document | 30 seconds, 32 MiB |
| router discovery (every router fetch and every candidate's verification) | 30 seconds in all, and 30 seconds for each fetch. A response body over 32 MiB is refused as it is read; a document over 32 MiB that a `fetch_router_attestation` closure returns is refused once it returns. Then `inference.tinfoil.sh` is verified |
| an event of a relaxed chat stream | 16 MiB per line and per event |
| a response body on the OpenAI clients | 1 MiB for an error response, 64 MiB for a successful one (see [Limits of the protection](#limits-of-the-protection)) |

**Retries.**

- A verification that fails with a network or attestation error is tried once more after one second. A configuration error and a rejection by `verification_check` are not tried again. During discovery, each candidate router gets a single verification; one that fails is excluded from the next fetch.
- A request that the enclave rejects because its keys changed is sent once more after a new verification, if its body can be sent again. A streamed body cannot; the OpenAI clients rebuild an upload once.
- The OpenAI clients send a call again at most twice (three attempts) when the response has status `429` or `5xx`. The wait is half a second before the first retry and one second before the second, each shortened at random by up to a quarter. A response can name the wait itself, in `Retry-After-Ms` (milliseconds) or `Retry-After` (seconds, or a date in the form `Sun, 06 Nov 1994 08:49:37 GMT`; a date in another form is ignored, and the backoff applies); it is obeyed up to two minutes, or up to the `timeout` option if that is shorter. A response that asks for a longer wait is not tried again, and the call returns its error at once. A `429` whose error is `insufficient_quota` is not tried again; any other `429` is, also one whose body is not the API's error object, is larger than 1 MiB or cannot be read. An error of the SDK itself (a refused verification, a refused request, a failed connection, a deadline) is reported once. Nothing is tried again once a stream has started.
- A gateway client asks the gateway for another replica when the selected one fails verification, for three answers at most, and seals a request again, at most three times, when the gateway answers that it routed the request to another replica, if its body can be sent again.
- The HTTP clients do not retry on a status code.

## More on the OpenAI client

The OpenAI client sets async-openai's API base itself, after your `OpenAIConfig`, so an API base in the configuration or in `OPENAI_BASE_URL` has no effect. The API base is the HTTP client's `base_url()` (the proxy URL, or `https://<enclave>/`) followed by `OpenAIOptions::api_path`, `/v1/` by default. An API path must be an RFC 3986 absolute path of path characters (letters, digits, `-._~!$&'()*+,;=:@`, `/` and `%XX` escapes), without a query, a fragment, an encoded slash or backslash, or a `.` or `..` segment.


- `chat_relaxed()` sends and returns raw JSON, for request fields and response events that async-openai's types do not model (web search, vendor events). Its stream ends at `[DONE]`, and fails if the response ends inside an event.
- `transcribe(request)` and `embed_batch(model, inputs)` are shortcuts; `embed_batch` returns one vector for each input, in input order.
- `tinfoil::multimodal` builds image and audio content parts from files and bytes.
- `tinfoil::sse::parse_event_stream` is the bounded server-sent-event parser, for streaming endpoints that you call through an HTTP client.

**Prompt caching.** Multi-user services must scope prompt caches to each end user: set `user_cache_secret(..)` on the `RouterHttpClient` builder, or a `user_cache_secret` member in a request's JSON body, which wins. When the option is unset, the router clients use a random secret that is generated in memory once per process and that every router client in the process shares, so prompt-cache hits are not shared across processes. An enclave client has no such option and never adds or changes the member: set it in each request body when the enclave is a router. A gateway client takes the same option and the same member. Neither client sends the secret itself: in the JSON body of a request to a path ending in `/chat/completions`, `/completions` or `/responses`, the client sets `user_cache_secret` and `cache_salt` to values that it derives from the secret alone, in place of any that the body carries, and it sends every other body as it is. No credential enters a derivation, so one secret must not be given to callers whose caches are to be kept apart. The SDK never reads the secret from the environment or from a file: an application that wants a secret that stays the same across processes or machines stores it itself and passes it as the option. See [Prompt caching](https://docs.tinfoil.sh/sdk/prompt-caching).

## Cargo features

| feature | default | what it adds |
|---|---|---|
| `openai` | yes | The OpenAI clients over async-openai, with its chat completion, embedding, audio and responses APIs; `chat_relaxed`; the `sse` and `multimodal` modules. Without it the crate is the HTTP clients and the verifier. |
| `openai-<family>` | no | One further API family of async-openai on the OpenAI clients; each implies `openai`. The families: `administration`, `batches`, `byot`, `chatkit`, `completions`, `containers`, `content-provenance-checks`, `evals`, `files`, `fine-tuning`, `models`, `moderations`, `safety`, `skills`, `uploads`, `vector-stores`. |
| `serde` | no | `serde::Serialize` for `tinfoil::verifier::VerificationReport`, the facts types that it holds and the measurement types, in the JSON form that `to_json()` writes. It turns on the verifier's feature of the same name. |

Every call of an enabled family goes through the attested client. async-openai's realtime API is not offered, because it opens WebSocket connections of its own that the attested client cannot protect. Nor is its images API, whose `ImagesResponse::save` downloads image URLs outside the attested client; no Tinfoil model serves it.

`tinfoil-verifier` has one feature, `serde`, which implements `serde::Serialize` for `VerificationReport`, the facts types that it holds and the measurement types, in the JSON form that `to_json()` writes. It implements no `Deserialize`. Through `tinfoil`, turn on `tinfoil`'s own `serde` feature rather than depending on `tinfoil-verifier` directly: `tinfoil` pins an exact version of the verifier, and a direct dependency on another version builds a second copy, whose types are not the ones that the clients return.

## Platform support

- Linux, macOS and Windows (MSVC), each tested in CI.
- The minimum supported Rust version is **1.88**.
- TLS is [rustls](https://github.com/rustls/rustls) with the `aws-lc-rs` provider, which offers the X25519MLKEM768 post-quantum hybrid key exchange first. The SDK needs no OpenSSL. Building it needs a C compiler; CMake and NASM are used when present and not required.
- Root certificates are compiled in. The operating system's trust store is not read.
- HTTP/2 is negotiated when the server offers it.
- WebAssembly targets are not supported.

## Examples

The examples are in [`crates/client/examples`](crates/client/examples):

```sh
TINFOIL_API_KEY=... cargo run -p tinfoil --example openai_drop_in
TINFOIL_API_KEY=... cargo run -p tinfoil --example enclave_http
TINFOIL_API_KEY=... cargo run -p tinfoil --example router_custom_verifier
```

## Development

```sh
cargo test --workspace
cargo test -p tinfoil --no-default-features
cargo test -p tinfoil --all-features
cargo clippy --workspace --all-targets --all-features -- -D warnings
cargo fmt --all --check
```

The code examples of this README are compiled as documentation tests of the `tinfoil` crate.

`conformance/` is a test tool that runs the verifier over shared test vectors; it is not part of a release. `scripts/sync_trust.py` regenerates the trust material that is embedded in the verifier: the Sigstore, AMD and Intel roots, and Tinfoil's default signing key.

## Reporting Vulnerabilities

Please report security vulnerabilities by either:

- Emailing [security@tinfoil.sh](mailto:security@tinfoil.sh)
- Opening an issue on GitHub on this repository

We aim to respond to (legitimate) security reports within 24 hours.
