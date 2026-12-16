# Changes in 0.3.1

The cargo feature `openai-images` is removed, and `client.images()` with
it. It turned on async-openai's images API, whose `ImagesResponse::save`
downloads image URLs with a plain HTTP client, outside the attested client,
and no Tinfoil model serves image generation. A manifest that names
`openai-images` has to drop it.

Since 0.3.1, an enclave may also endorse a post-quantum `hpke-pq` key, in the
`https://tinfoil.sh/key/mlkem768-x25519-hpke/v1` format only, next to its
required `hpke` key. The EHBP transport mode seals to the `hpke-pq` key when
the document endorses one, and to the `hpke` key otherwise.
`hpke_pq_public_key()` returns it, and a rejected report's measured facts
carry its fingerprint as `hpke_pq_public_key_fp`. `hpke_public_key()` and
`hpke_public_key_format()` are unchanged. An `hpke-pq` item in any other
format is an `Attestation` error in both transport modes, and an `hpke-pq` key
that fails the ML-KEM-768 encapsulation key check is an `Attestation` error
before anything is sent, without a fallback to the `hpke` key. The EHBP mode
still refuses a document without an `hpke` item, even when it endorses an
`hpke-pq` key.

Since 0.3.1, which uses `tinfoil-ehbp` 0.8.0, the EHBP transport mode returns a
sealed `1xx` or `2xx` response only once the first chunk of its body has
authenticated. A first chunk that fails to authenticate, a success response
that ends before any chunk, or a read failure before the first chunk now
fails the request call, rather than the first body read, with the same error
kind as before: an `Attestation` error for a protocol failure and a `Network`
error for a connection failure. A failure in a later chunk still surfaces
while the body is read. For the OpenAI clients, a sealed `429` or `5xx` whose
first chunk doesn't authenticate, or whose connection fails before its first
chunk, is now reported once as that error, rather than being retried by its
status; one with an empty body, or one that authenticates, is retried as
before.

# Migrating from 0.2 to 0.3

Version 0.3 is a rewrite of the SDK around a new attestation format and a new
client design. The 0.2 names are removed, without aliases. This guide maps each
of them to its replacement and lists the behaviour that changed under names that
stayed.

The README describes the new API in full; the code below shows only the
differences.

## What changed, in short

- **Two crates.** `tinfoil` holds the clients; `tinfoil-verifier` holds the
  verifier, which does no I/O. `tinfoil::verifier` is now a re-export of
  `tinfoil-verifier`, with a new API.
- **Constructors are `connect`, and they verify.** A client that exists has
  been verified. There is no unverified client to call `verify()` on.
- **Configuration is a builder.** `Type::builder(..)`, setters, `connect()`.
  An option is unset until its setter is called; an empty string is an error,
  not "unset".
- **Clients re-verify by themselves**, in both transport modes, when the
  verification expires or the enclave's key changes. All methods take `&self`,
  and clients are cheap to clone.
- **The API key is yours to pass.** The SDK no longer reads `TINFOIL_API_KEY`.
- **Errors have a kind** instead of seventeen variants.
- **The verification document is replaced by a report.** A
  `VerificationReport` lists the outcome of each layer's step and carries the
  verified facts; a failure names the layer that rejected the document and
  carries a report of its own, with the facts that were established before
  it.

## Dependency

```toml
# 0.2
tinfoil = { git = "https://github.com/tinfoilsh/tinfoil-rs", tag = "v0.2.3" }

# 0.3
tinfoil = { git = "https://github.com/tinfoilsh/tinfoil-rs", tag = "<release tag>" }
```

For `<release tag>`, use the latest release tag from the repository's
[releases page](https://github.com/tinfoilsh/tinfoil-rs/releases).

The minimum supported Rust version is still 1.88. The package is still named
`tinfoil`; it now lives in `crates/client`, which Cargo finds by name.

async-openai moves from 0.41 to 0.42. Use the re-exports (`tinfoil::async_openai`,
`tinfoil::chat`, `tinfoil::audio`, `tinfoil::embeddings`) rather than a
dependency of your own, so that the versions cannot differ.

The OpenAI client is behind the cargo feature `openai`, which is on by
default. With `default-features = false` the crate is the HTTP clients and the
verifier only.

## The drop-in client

### `Client::new_default()`, `Client::new_default_with_api_key(key)`

The environment is no longer read. Pass the key in an `OpenAIConfig`:

```rust,ignore
// 0.2
let client = tinfoil::Client::new_default().await?;
```

```rust,no_run
// 0.3
use tinfoil::async_openai::config::OpenAIConfig;

async fn connect() -> Result<tinfoil::Client, Box<dyn std::error::Error>> {
    let api_key = std::env::var("TINFOIL_API_KEY")?;
    let client = tinfoil::Client::connect(OpenAIConfig::new().with_api_key(api_key)).await?;
    Ok(client)
}
```

`Client::connect` discovers and verifies Tinfoil's router, as `new_default`
did. It takes no other options. To set a transport, a policy, a timeout or a
cache secret on the same route, build a `RouterHttpClient` with its builder
and pass it to `OpenAIClient::new` (`Client` is another name for
`OpenAIClient`).

The `OpenAIConfig` also carries the organization, the project and extra
headers. Its API base is always replaced with the attested route; set
`OpenAIOptions::api_path` to change the path of the API.

### `Client::new(enclave, repo, api_key)`

```rust,ignore
// 0.2
let client = tinfoil::Client::new(
    "inference.tinfoil.sh",
    "tinfoilsh/confidential-model-router",
    api_key,
)
.await?;
```

```rust,no_run
// 0.3
use tinfoil::async_openai::config::OpenAIConfig;
use tinfoil::{EnclaveHttpClient, OpenAIClient, OpenAIOptions, Trust};

async fn connect(api_key: &str) -> Result<OpenAIClient, tinfoil::Error> {
    let http = EnclaveHttpClient::connect(
        "inference.tinfoil.sh",
        Trust::repo("tinfoilsh/confidential-model-router"),
    )
    .await?;
    let config = OpenAIConfig::new().with_api_key(api_key);
    OpenAIClient::new(http, OpenAIOptions::default(), config)
}
```

The repository becomes a `Trust`: `Trust::repo("owner/name")` for a GitHub
repository, `Trust::project("org/project")` for a config registry project, or
`Trust::EitherPin { repo, project }` to accept either. Neither is satisfied by
the other's collateral. The other variants trust configs that your keys sign,
that your function authorizes, or that you supply. An empty repository or
project is an error.

### `Client::new_with_proxy(enclave, repo, api_key, proxy_url)`

Proxy mode is the sealed-body transport with a proxy URL, on any client:

```rust,ignore
// 0.2
let client = tinfoil::Client::new_with_proxy(enclave, repo, api_key, proxy_url).await?;
```

```rust,no_run
// 0.3
use tinfoil::async_openai::config::OpenAIConfig;
use tinfoil::{EnclaveHttpClient, OpenAIClient, OpenAIOptions, Transport, Trust};

async fn connect(
    enclave: &str,
    repo: &str,
    api_key: &str,
    proxy_url: &str,
) -> Result<OpenAIClient, tinfoil::Error> {
    let http = EnclaveHttpClient::builder(enclave, Trust::repo(repo))
        .transport(Transport::Ehbp {
            proxy_url: Some(proxy_url.to_owned()),
        })
        .connect()
        .await?;
    let config = OpenAIConfig::new().with_api_key(api_key);
    OpenAIClient::new(http, OpenAIOptions::default(), config)
}
```

The proxy URL is where the proxy is mounted, not the API path: the OpenAI
client joins `OpenAIOptions::api_path`, `/v1/` by default, under it. A proxy
that serves the API at `https://proxy.example.com/tinfoil/v1/` has the proxy
URL `https://proxy.example.com/tinfoil/`. The proxy URL
must be HTTPS, without credentials, a query string or a fragment. Plain
`http://` is accepted only for a loopback host: the name `localhost` (not
`localhost.` and not a subdomain), an IPv4 address in `127.0.0.0/8`, or the
IPv6 address `[::1]` in any spelling (`[0:0:0:0:0:0:0:1]` is the same
address). An IPv4 address must be written as four decimal numbers, so
`127.1` and `0x7f.0.0.1` are refused, and an IPv4 address mapped into IPv6
(`[::ffff:127.0.0.1]`) does not count as loopback. With the router,
`RouterHttpClient::builder()` takes the same setter, and the router that
discovery chooses is named to the proxy in the `X-Tinfoil-Enclave-Url`
header.

### `Client::verify(&mut self)`

Not needed after construction. To check or renew a verification:

```rust,ignore
// 0.2
let ground_truth = client.verify().await?;
```

```rust,no_run
// 0.3
async fn verify(client: &tinfoil::Client) -> Result<(), tinfoil::Error> {
    let valid = client.http_client().ensure_verified().await?; // valid now
    let renewed = client.http_client().reverify().await?; // verify again regardless
    if let (Some(valid), Some(renewed)) = (valid.verified_facts(), renewed.verified_facts()) {
        println!("{} then {}", valid.code_digest(), renewed.code_digest());
    }
    Ok(())
}
```

### Other methods of `Client`

| 0.2 | 0.3 |
|---|---|
| `client.chat()`, `client.embeddings()`, … (through `Deref`) | unchanged |
| `client.chat_relaxed()` | unchanged in shape; see [behaviour changes](#behaviour-changes-in-names-that-stayed) |
| `client.transcribe(request)` | unchanged |
| `client.embed_batch(model, inputs)` | unchanged in shape; now checks the response |
| `client.with_user_cache_secret(secret)` | `.user_cache_secret(secret)` on the `RouterHttpClient` builder, before `connect()`. An empty string is an error; leave the option unset for the default |
| `client.secure_client()` | `client.http_client()`, which returns the attested HTTP client as an `AttestedHttpClient` (a `Router` or an `Enclave` client) |
| `client.http_client()` → `Result<&OriginBoundClient>` | `client.http_client()`, infallible, and it works in EHBP mode too |
| `client.enclave()`, `client.repo()` | `client.http_client().enclave()`; `repo()` has no direct replacement: a router client's trust is fixed, and an `EnclaveHttpClient` (in `AttestedHttpClient::Enclave`) has `trust()` |

## `SecureClient`

`SecureClient` is removed. It was created unverified and became usable after
`verify()`. Its replacements verify before they return:

| 0.2 | 0.3 |
|---|---|
| `SecureClient::new(host, repo, api_key)` + `verify()` | `EnclaveHttpClient::connect(host, Trust::repo(repo))` |
| `SecureClient::new_with_proxy(host, repo, api_key, proxy_url)` + `verify()` | `EnclaveHttpClient::builder(host, Trust::repo(repo)).transport(Transport::Ehbp { proxy_url: Some(proxy_url.to_owned()) }).connect()` |
| `SecureClient::new_default_client(api_key)` | `RouterHttpClient::connect()` |
| `SecureClient::with_measurement(host, api_key, measurement)` | a `Policy` with `pinned_registers`; see below |
| `is_verified()` | removed: `connect` verifies before it returns a client, and a request verifies first when the client holds no valid verification. `current_verification()` returns the verification that requests are bound to now, or `None` once it has expired or been discarded; `last_verification_attempt()` returns the most recent attempt, which may be a failure |
| `verify(&mut self)` | `ensure_verified()` / `reverify()` on `&self` |
| `ground_truth()`, `ground_truth_json()` | the `verified_facts()` of `current_verification()`, and its `to_json()` |
| `verification_document()`, `verification_document_json()` | `last_verification_attempt()`, and the report's `to_json()`; see [Verification results](#verification-results) |
| `http_client()` | the request methods are on the client itself: `client.get(url)`, `client.post(url)`, `client.execute(request)` |
| `host()` | `enclave()` |
| `base_url()` → `String`, `request_base_url()` | `base_url()` → `&Url`: where requests are sent (the proxy, when one is set). Its path ends in `/` |
| `api_key()` | removed. The HTTP clients hold no API key: set the `Authorization` header on each request (`.bearer_auth(key)`) |

```rust,ignore
// 0.2
let mut secure = tinfoil::SecureClient::new(host, repo, api_key);
secure.verify().await?;
let response = secure
    .http_client()?
    .get(format!("{}/v1/models", secure.base_url()))
    .bearer_auth(secure.api_key())
    .send()
    .await?;
```

```rust,no_run
// 0.3
async fn models(
    host: &str,
    repo: &str,
    api_key: &str,
) -> Result<String, Box<dyn std::error::Error>> {
    let client = tinfoil::EnclaveHttpClient::connect(host, tinfoil::Trust::repo(repo)).await?;
    let response = client
        .get(client.base_url().join("v1/models")?)
        .bearer_auth(api_key)
        .send()
        .await?;
    Ok(response.text().await?)
}
```

The request builder has `header`, `headers`, `bearer_auth`, `body`, `json`,
`query`, `timeout`, `build` and `send`. Requests take absolute URLs, a request
to another origin is refused, and redirects are not followed: a `3xx` response
is returned.

In 0.2, `http_client()` failed in proxy mode. In 0.3 the same request methods
work in both modes; in `Transport::Ehbp` they seal the body.

### A pinned measurement

`with_measurement` skipped the provenance checks and compared one measurement.
In 0.3 a pin is an additional check on top of the full verification, so the
client is also given the trust that the enclave is verified under (a
repository below):

```rust,ignore
// 0.2
let secure = tinfoil::SecureClient::with_measurement(host, api_key, measurement);
```

```rust,no_run
// 0.3
use tinfoil::verifier::{Expected, Policy};
use tinfoil::{EnclaveHttpClient, Trust};

/// `measurement` is the SEV-SNP launch digest in hexadecimal.
async fn connect(
    host: &str,
    repo: &str,
    measurement: &str,
) -> Result<EnclaveHttpClient, Box<dyn std::error::Error>> {
    let policy = Policy {
        pinned_registers: Some(Expected::parse_sev_snp(measurement)?),
        ..Policy::default()
    };
    let client = EnclaveHttpClient::builder(host, Trust::repo(repo))
        .policy(policy)
        .connect()
        .await?;
    Ok(client)
}
```

To verify against a config that you supply yourself rather than a pin,
see `Trust::EmbeddedConfig` and `Trust::AuthorizedBy`.

## Verification results

| 0.2 | 0.3 |
|---|---|
| `GroundTruth` | `tinfoil::verifier::VerifiedFacts`, the `verified_facts()` of the `VerificationReport` that `current_verification()`, `last_verification_attempt()`, `ensure_verified()` or `reverify()` returns |
| its TLS fingerprint and HPKE key fields | `tls_public_key_fp()`, `hpke_public_key()` |
| its digest and measurement fields | `code_digest()`, `code_tag()`, `code_measurement()`, `enclave_measurement()` |
| `ground_truth_json()` | `to_json()` (a new shape: the JSON form that every Tinfoil SDK writes), or `serde::Serialize` with the verifier's `serde` feature |
| `Measurement` with string registers | `Measurement::SevSnp { launch }` / `Measurement::Tdx { mrtd, rtmr0, .. }` with `Register` values; `Expected` for pins |
| `PredicateType` | removed; the platform is the variant of `Measurement` |
| `SoftwareIdentity` | `report.metadata().verifier` |
| `VerificationDocument`, `VerificationSteps`, `VerificationStepState`, `VerificationStepStatus` | `VerificationReport`, with one `Step` for each layer (`envelope`, `provenance`, `quote`, `policy`) and a `StepStatus` of `Passed`, `Failed`, `Skipped` or `NotRun`. On failure, the error's source is a `tinfoil::verifier::Error` whose `VerificationError` has the `layer()` and the `report()`, with `PartialFacts`: the facts established up to the rejection, such as the expected measurement that a failed policy step resolved |
| `DocumentEnclaveMeasurement` | `MeasuredFacts::cpu` of a failed report, or `VerifiedFacts::enclave_measurement()` |
| `VERIFICATION_DOCUMENT_SCHEMA_VERSION` | removed |

The JSON of `to_json()` and of `serde::Serialize` changed during the 0.3
release candidates, to the form that every Tinfoil SDK writes. Compared with
0.3.0-rc.3, the report has a `schema_version` of `1`; the measured CPU
registers of a rejection are `partial_facts.measured.cpu_measurement`, not
`cpu.measurement`; a code measurement that fixes no register, an empty
`code_tag` and an unrepresentable time are left out rather than written as
`{"platform": ..}`, `""` or `null`; `metadata.verifier` is left out when
its name or version is empty; and a report that a client hands out names the
host that the client contacted in `metadata.host`, which
`VerificationMetadata::host` holds too. No API reads the JSON back: it
authorizes nothing.

`VerifiedFacts` also has `freshness_expires_at()`, which is when the client
will verify again, and `config()`, `runtime()` and `platform()`, which describe
what vouched for the enclave. `current_verification()` returns the
verification that requests are bound to now, `last_verification_attempt()`
returns the most recent attempt, a failure included, and the
`on_verification_attempt` option is called with every attempt.

Since 0.3.0-rc.3, `last_verification()` is named `last_verification_attempt()`
and the builders' `on_verification` option is named `on_verification_attempt`,
each with the same signature and behaviour; `current_verification()` is new.

Since 0.3.0, an enclave's attested HPKE key may be in the
`https://tinfoil.sh/key/mlkem768-x25519-hpke/v1` format as well as the
`https://tinfoil.sh/key/x25519-hpke/v1` one. `hpke_public_key()` keeps its
signature and returns a key in either format, so that it can now return a
1216-byte key, in 2432 hex characters, rather than a 32-byte one;
`hpke_public_key_format()` says which format it is in.

## Errors

`tinfoil::Error` is now a struct with a kind, not an enum:

| 0.2 | 0.3 |
|---|---|
| `Error::Configuration`, `is_configuration()` | `error.kind() == ErrorKind::Configuration` |
| `Error::AttestationFetch`, `Network`, `Http`, `GitHub`, `Io`; `is_fetch()` | `ErrorKind::Network` |
| `Error::AttestationVerification`, `CertificateMismatch`, `SigstoreVerification`, `MeasurementMismatch`, `Tls`, `Ehbp`, `UnsupportedFormat`, `Json`, `Base64`; `is_attestation()` | `ErrorKind::Attestation`. For a rejected document, the source is the verifier's error, with the layer that rejected the document and the report |
| `Error::EhbpKeyMismatch`, `is_ehbp_key_mismatch()` | handled inside the client, which verifies again and sends the request once more. If that fails too, the error has `earlier_attempt()` |
| `Error::Api(OpenAIError)`, `is_api()` | API errors are not wrapped: OpenAI calls return `OpenAIError` itself |
| `is_retryable()` | `ErrorKind::Network` means "retry later"; `is_timeout()` tells a deadline apart |
| `tinfoil::error::Result` | write `Result<T, tinfoil::Error>` |

Typed OpenAI calls returned `OpenAIError` in 0.2 as well. What is new is that
a failure of the attested client under such a call can be recovered:

```rust,no_run
// 0.3
use tinfoil::chat::CreateChatCompletionRequest;

async fn ask(client: &tinfoil::Client, request: CreateChatCompletionRequest) {
    match client.chat().create(request).await {
        Ok(_response) => { /* … */ }
        Err(error) => match tinfoil::Error::from_openai(&error) {
            Some(cause) if cause.kind() == tinfoil::ErrorKind::Attestation => { /* not trusted */ }
            Some(_cause) => { /* configuration or network */ }
            None => { /* the API's own error */ }
        },
    }
}
```

`Error::from_reqwest` does the same for the `reqwest::Error` of a failed read
of a response body. Messages now start with the kind (`network error: …`).

## The old `tinfoil::verifier` module tree

`tinfoil::verifier` used to hold the SDK's verification code and its fetchers:
`fetch`, `verify_full`, `verify_complete` and the modules `attestation`,
`github`, `sigstore`, `tls`, `util` and `embedded`. All of it is replaced by
the `tinfoil-verifier` crate:

| 0.2 | 0.3 |
|---|---|
| fetch a document and verify it (`verifier::fetch`, `verify_full`, `verify_complete`) | connect a client, or fetch the document yourself and call `Verifier::verify_v3(&document, &nonce, &pin)` |
| `verifier::github`, `verifier::sigstore`, the VCEK disk cache, the KDS and GitHub proxies | removed. The document carries its own collateral, and the verifier makes no request and writes no file |
| `verifier::tls` (`OriginBoundClient`, certificate pinning helpers) | removed from the public API; the clients pin connections themselves |
| `tinfoil::constants` (`ROUTER_URL`, `DEFAULT_ROUTER`, `DEFAULT_REPO`, `GITHUB_PROXY`, `KDS_PROXY`) | removed. `RouterHttpClient::pin()` returns the router pin |
| `tinfoil::discovery::fetch_routers` | removed; `RouterHttpClient::connect()` discovers |

## Removed without replacement

- **The `conformance` binary** (`src/bin/conformance.rs`, a command-line
  wrapper around the old Sigstore bundle verifier for the upstream Sigstore
  conformance suite). The new verifier implements the subset of Sigstore that
  Tinfoil's attestation uses and has no general-purpose bundle verification
  command.
- **Reading `TINFOIL_API_KEY`.** Nothing in the SDK reads an API key from the
  environment.
- **Reading `TINFOIL_USER_CACHE_SECRET` and `~/.tinfoil/user_cache_secret`.**
  Nothing in the SDK reads the cache secret from the environment or from a
  file; pass it with `user_cache_secret(..)`.
- **`Client::api_key()` / `SecureClient::api_key()`.** The caller owns the
  key.

## Behaviour changes in names that stayed

### Verification

- **Clients verify again by themselves** when the verification expires, or
  when the enclave stops holding the attested key, in TLS mode as well as in
  EHBP mode. In 0.2 only the EHBP path refreshed, and a TLS client kept its pin
  until it was rebuilt.
- **Freshness is enforced.** A verification is valid for a bounded time (by
  default, evidence may be up to seven days old).
- **A failed verification is tried once more** after one second, unless the
  failure is a configuration error.
- **Router discovery** asks `https://atc.tinfoil.sh/router-attestation` for
  a router together with its attestation document, verifies that document,
  and asks again without each router whose verification fails, within 30
  seconds in all. A fetch that fails, or a response that names no valid
  router, ends discovery at once. Discovery then falls back to
  `inference.tinfoil.sh`. The request no longer filters by platform.
- **TLS roots are compiled in**; the operating system's store is not read.

Since 0.3.0-rc.5, the builders' `fetch_router_list(..)`, `RouterListFetcher`
and `RouterListRelay` are removed, with the router list that they fetched.
Use `fetch_router_attestation(..)` with a `RouterAttestationRelay` at the same
relay URL; the relay forwards
`GET {url}/router-attestation?nonce={hex}[&exclude={hosts}]` to
`https://atc.tinfoil.sh/router-attestation` with the same query, and returns
the status, the body and the `Tinfoil-Router-Host` header unchanged. A
custom fetcher implements `RouterAttestationFetcher` in place of
`RouterListFetcher`; an async closure of `(nonce, exclude)` does. It returns a
`RouterAttestation`, the host of a router that `exclude` does not name and its
document for `nonce`, instead of a list of hosts.

A router host, from the header or from a fetcher, must have one spelling: a
DNS name or dotted-decimal IPv4 address, or an IPv6 address in brackets in
its canonical form, with no zone and not IPv4-mapped, followed by a port only
when the port is not 443. `router.example:443` is refused, and so is any
other spelling; such a host is a failed fetch, which ends discovery with the
fallback. The README's section on reaching only your own origin gives the
full rule.

### Requests

- **Only the bound origin.** A request to another origin is a configuration
  error and nothing is sent. Redirects are not followed.
- **Reserved headers.** A request that sets `Host`, or in EHBP mode
  `Content-Length`, `Transfer-Encoding` or an `Ehbp-*` header, is refused.
- **In EHBP mode a request without a body is not sealed**, and neither is the
  response to it. Requests with a body, and their responses, are.
- **Timeouts.** There is one `timeout` option, which bounds `connect`, each
  verification and each request until its body has been read. Unset, there is
  no overall deadline.

Since 0.3.0, the pinned connections of the `Tls` transport, to the enclave
and to an HTTPS forward proxy, offer TLS 1.3 only and the hybrid post-quantum
key exchange groups `X25519MLKEM768` and `SecP256r1MLKEM768`, with no
classical fallback. Against an enclave, or a proxy on the pinned path, that
accepts neither TLS 1.3 nor one of these groups, the handshake now fails
with a `Network` error, and nothing is sent. Every other connection that
the client opens itself, such as the attestation fetches, router discovery,
relays and the EHBP requests, still accepts TLS 1.2 and a classical group; a
`fetch_attestation` or `fetch_router_attestation` closure opens its own
connections, with its own TLS settings. The README's section on the TLS
version and key exchange gives the details.

### Prompt cache secret

- The client-level secret is an option of the router builder
  (`user_cache_secret(..)`), not a method on a built client.
- A router request's secret is, in order: a non-empty `user_cache_secret`
  string in its JSON body; the client's `user_cache_secret(..)` option; and a
  random secret that is generated in memory once per process and that every
  router client in the process shares. **Enclave clients have no such option
  and never add or change the member**: set it in each request body when the
  enclave is a router.
- **`TINFOIL_USER_CACHE_SECRET` and `~/.tinfoil/user_cache_secret` are no
  longer read**, and the file is no longer created. Without the option, the
  router clients of each process use that process's own random secret, so
  prompt-cache hits are no longer shared across processes; if the operating
  system supplies no random bytes, `connect` fails with an error of
  `ErrorKind::Random`, and the next `connect` tries again. To keep a
  secret that stays the same across
  processes or machines, store it in your application and pass it with
  `user_cache_secret(..)`; an existing `~/.tinfoil/user_cache_secret` can be
  read by the application and passed in the same way.
- The secret itself is not sent: the JSON body of `POST` requests to
  `…/chat/completions`, `…/completions` and `…/responses` carries a
  `user_cache_secret` and a `cache_salt` that the client derives from it,
  also for requests that you send through the router HTTP client. A
  non-empty `user_cache_secret` in the body still wins: the values are
  derived from it.

### `chat_relaxed` and the SSE parser

- **A stream that ends inside an event is an error.** 0.2 delivered the
  incomplete tail as if it were a whole event, so a truncated value could
  arrive as a shorter one.
- **`[DONE]` ends the stream.** Nothing after it is read.
- **The data lines of one event are joined** with a newline before the event
  is parsed as JSON.
- **Limits:** a line or an event of more than 16 MiB is an error.
- **Relaxed calls are tried again** on `429` and `5xx`, at most twice, as
  typed calls are; a `429` whose error is `insufficient_quota` is not.
  `create` reads a response of at most 64 MiB and an error body of at most
  1 MiB.
  Nothing is tried again once a stream has started.
- **Error types:** `create` and `create_stream` return `OpenAIError` (0.2:
  `tinfoil::Error`); a `4xx` response whose body is not an API error object is
  `OpenAIError::JSONDeserialize`. `RelaxedToolCall::arguments` returns
  `serde_json::Error`. The items of `sse::EventStream` are
  `Result<Value, OpenAIError>`.
- The relaxed types are exported from the crate root (`tinfoil::RelaxedChat`,
  …); the module path `tinfoil::relaxed` is gone.

### `embed_batch`

- A response that does not hold exactly one embedding for each input, with the
  indexes `0..n`, is an `OpenAIError::InvalidArgument`. 0.2 returned whatever
  vectors came back, which could silently misalign them with the inputs.

### OpenAI retries

- A `429` or `5xx` response is tried again at most twice, except a `429` whose
  error is `insufficient_quota`, which is reported at once. A failure of the
  attested client (verification, connection, deadline) is reported once.
- The wait is 0.5 s before the first retry and 1 s before the second, each
  shortened at random by up to a quarter. `Retry-After-Ms` and `Retry-After`
  (seconds, or a date in the form `Sun, 06 Nov 1994 08:49:37 GMT`) are obeyed up to 2 minutes, or up to the `timeout`
  option if that is shorter; a response that asks for more is not tried again
  and is reported at once.
- `timeout` bounds each attempt and each wait between attempts, not the call
  as a whole.

### OpenAI response sizes

- The OpenAI clients read at most 1 MiB of an error response and at most
  64 MiB of a successful one, for typed calls (streamed or not) and for
  `chat_relaxed().create`. A longer body fails the read with a network error;
  it is not cut short. To download more than 64 MiB, send the request through
  `http_client()` and read the body as a stream.

## New in 0.3

- `RouterHttpClient` and `EnclaveHttpClient` as first-class HTTP clients, with
  `Transport::Tls` and `Transport::Ehbp` on both.
- Intel TDX enclaves, in addition to AMD SEV-SNP.
- `verification_check`, a veto over the verified facts of every verification
  that a client relies on.
- `on_verification_attempt`, an observer of every attempt to verify, with its
  report or error, `last_verification_attempt()`, and
  `current_verification()`, the verification that requests are bound to now.
- `tinfoil-verifier` as a crate of its own, usable without an async runtime.
- Cargo features `openai-<family>` for the other API families of
  async-openai.
- HTTP/2.
