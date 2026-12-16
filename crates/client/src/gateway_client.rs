//! The client for Tinfoil's inference gateway.

use std::collections::{BTreeMap, HashMap};
use std::fmt;
use std::sync::Arc;
use std::time::Duration;

use reqwest::Url;

use crate::error::Error;
use crate::fetchers::{self, AttestationRelay};
use crate::internal::enclave::{self, Enclave};
use crate::internal::gateway::catalog::{self, Catalog, Pins};
use crate::internal::gateway::replica::EnclaveFor;
use crate::internal::gateway::selection::select_at;
use crate::internal::gateway::{CatalogSource, Config, GatewayClient, Source, plain_carrier};
use crate::internal::transport::base_url;
use crate::internal::transport::ehbp::EhbpMode;
use crate::internal::{cachesecret, system_clock};
use crate::options::{CommonOptions, Secret};
use crate::request::http_request_methods;
use crate::verifier::{
    BoxError, ConfigTrust, Pin, Policy, VerificationReport, VerifiedFacts, Verifier,
};

/// Tinfoil's gateway, which a client uses unless its `url` option names
/// another.
const DEFAULT_GATEWAY_URL: &str = "https://inference-gateway.tinfoil.sh/";

/// An HTTP client for Tinfoil inference through a gateway, which seals
/// each request to a verified replica of the model that the request names.
///
/// **Experimental**: the gateway route is new, and this API may change or
/// be removed in a later release.
///
/// A gateway authenticates the API key, selects a replica of the model and
/// copies bytes. It is not attested and holds no key: bodies are sealed to
/// one replica with EHBP, as in [`Transport::Ehbp`](crate::Transport::Ehbp),
/// so the gateway sees the method, the URL and the headers of a request,
/// an API key among them, and never a body. Since it cannot read the
/// model or the prompt, the client names the model in the
/// `X-Tinfoil-Model` header, taken from the JSON body or from the `model`
/// field of a multipart upload, and sends cache hints that the gateway
/// keeps conversations on one replica by, in `X-Tinfoil-Cache-Hints`:
/// keyed hashes of the tools, of the system prompt and of the first user
/// message, under a key derived from the cache secret alone, and the size
/// of the body. The gateway cannot compute a hint or link one to a prompt
/// without the secret. Every request also names the SDK and its version
/// to the gateway, in `Tinfoil-SDK` and `Tinfoil-SDK-Version`.
///
/// [`build`](GatewayHttpClientBuilder::build) does no network I/O. On a
/// model's first request the client asks the gateway to select a replica,
/// verifies the attestation document that comes with the answer against
/// the model's `tinfoil-inference` project, under the client's policy, and
/// only then seals the request to it. It remembers the replica of each
/// model and each value of the cache hints, their size apart and whatever
/// the credential, for 1024 of them at most, so that the later turns of a
/// conversation go to the same replica without asking the gateway. It
/// verifies a replica again when its verification expires or its key
/// changes, and follows the gateway when it answers that it routed a
/// request to another replica: the client verifies that replica too,
/// seals the same body to it and remembers it in place of the first, at
/// most three times for one request. A body that is a stream cannot be
/// sent again, so such an answer is returned as the response. With a
/// [`catalog`](GatewayHttpClientBuilder::catalog), the client takes a
/// replica that it does not remember from the hosts that the catalog
/// lists instead, and spreads such requests over them.
///
/// When the gateway refuses to select a replica, with a `4xx` or a `5xx`
/// such as `404` for a model that it does not serve or `503` for one
/// without a healthy replica, its answer is the response of the request,
/// with its status, its headers and its body: the client verifies and
/// seals nothing, and returns no error. The answer is the gateway's own
/// and is not attested, like its rejection of a sealed request. A refusal
/// that follows a replica that failed verification for the request does
/// not replace that failure: the request fails with it.
///
/// The client keeps the verification and the connections of at most 256
/// replicas, whichever models they serve, and among them
/// the replicas that failed verification. For one more it gives up the
/// replica that it used least recently, and verifies that one again if a
/// later request is routed to it.
///
/// A replica is known by the label that the gateway gives it. The client
/// never resolves a label or connects to it: every request, and every
/// fetch of a replica's attestation document, goes to the gateway's URL,
/// and a request to any other origin is refused.
///
/// A `GET` without a body whose path ends in `/models` asks the gateway for
/// its model list. It names no model and has nothing to seal, so it is
/// sent to the gateway as it is and the response is returned unchanged;
/// nothing of it is attested, and the client does not rely on it. A `GET`
/// to such a path that carries a body is sealed to a replica like any
/// other request, and any other request that names no model is refused
/// with a configuration error.
///
/// On the paths ending in `/chat/completions`, `/completions` and
/// `/responses`, the client sets the `user_cache_secret` and the
/// `cache_salt` of a JSON body to values that it derives from the cache
/// secret, in place of any that the body carries, as a router client
/// does: the secret itself never leaves the client, and no credential
/// enters a derivation. A JSON body that repeats its `model`,
/// `user_cache_secret` or `cache_salt` member is refused with a
/// configuration error, since a server could read another of the repeats
/// than the client did.
///
/// The client is a cheap-to-clone handle, `Send` and `Sync`, with nothing
/// to close.
#[derive(Clone)]
pub struct GatewayHttpClient {
    pub(crate) inner: Arc<GatewayClient>,
}

impl GatewayHttpClient {
    /// Starts a gateway client to be configured before it is built.
    pub fn builder() -> GatewayHttpClientBuilder {
        GatewayHttpClientBuilder {
            options: CommonOptions::default(),
            url: None,
            model_pins: BTreeMap::new(),
            catalog: None,
        }
    }

    /// The gateway's URL, which requests are sent to: the `url` option, or
    /// Tinfoil's gateway. The path ends in `/`, so
    /// `base_url().join("v1/models")` stays under it.
    pub fn base_url(&self) -> &Url {
        self.inner.base_url()
    }

    /// Returns the report of a verification that is valid now of a
    /// replica that serves `model`, verifying only if needed. Without a
    /// replica for the model, the gateway selects one, as for a request
    /// without a credential or cache hints; with a catalog, the hosts of
    /// the model's entry are tried in the entry's order.
    ///
    /// The errors are a configuration error for a model that the gateway
    /// does not serve (it answers `404`) or that names no
    /// `tinfoil-inference` project, a network error for any other error
    /// status of the gateway, and the failure of the verification
    /// otherwise. A request gets such an answer of the gateway as its
    /// response instead. The `timeout` option bounds the call. The report
    /// is a copy for the caller to keep.
    ///
    /// # Cancel safety
    ///
    /// Dropping the future ends only this caller's wait: a verification
    /// that other callers wait for goes on.
    pub async fn ensure_verified(&self, model: &str) -> Result<VerificationReport, Error> {
        self.inner.ensure_verified(model).await
    }

    /// Verifies again the replica that
    /// [`ensure_verified`](Self::ensure_verified) would return for `model`,
    /// even if its verification is still valid, and returns the new
    /// report.
    ///
    /// A failure with an attestation error discards the replica's
    /// verification, and the client moves on to another replica of the
    /// model, as `ensure_verified` then does. A failure with a network or
    /// a configuration error leaves a verification that is still valid in
    /// place, and is returned, since requests for the model still go to
    /// that replica. With no replica that passes or keeps a verification,
    /// the last failure is returned. The cancel safety is that of
    /// `ensure_verified`.
    pub async fn reverify(&self, model: &str) -> Result<VerificationReport, Error> {
        self.inner.reverify(model).await
    }

    /// One entry for each replica that the client has tried to verify,
    /// failed replicas included, in the order of their labels, without
    /// I/O. The client keeps at most 256 replicas: the entry of the one
    /// that it used least recently goes when it gives that one up for one
    /// more. The reports are copies for the caller to keep.
    pub fn replicas(&self) -> Vec<ReplicaVerification> {
        self.inner
            .replicas()
            .into_iter()
            .map(|replica| ReplicaVerification {
                host: replica.key.label,
                models: replica.models,
                reference: replica.key.reference,
                pinned_model: replica.key.model,
                current: replica
                    .current
                    .map(|report| VerificationReport::clone(&report)),
                last_attempt: replica
                    .last_attempt
                    .map(|report| VerificationReport::clone(&report)),
            })
            .collect()
    }
}

http_request_methods!(GatewayHttpClient);

impl GatewayHttpClient {
    /// The client that requests go through.
    pub(crate) fn attested(&self) -> &Arc<GatewayClient> {
        &self.inner
    }
}

impl fmt::Debug for GatewayHttpClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GatewayHttpClient")
            .field("base_url", &self.base_url().as_str())
            .finish_non_exhaustive()
    }
}

/// A replica of a gateway's model that a [`GatewayHttpClient`] has tried
/// to verify.
#[derive(Clone, Debug)]
#[non_exhaustive]
pub struct ReplicaVerification {
    /// The label that the gateway names the replica by, or its host in a
    /// catalog. It is what the client was told, not an attested fact.
    pub host: String,
    /// The models of the requests that were sealed to the replica,
    /// sorted. They are the names that requests carried, not attested
    /// identities.
    pub models: Vec<String>,
    /// The project reference that the replica is verified against.
    pub reference: String,
    /// The model whose requests the replica was verified for. Two models
    /// that share a replica and a project are verified independently,
    /// each under its own policy.
    pub pinned_model: String,
    /// The report of the verification that requests to the replica are
    /// bound to now, or `None` once it has expired or a failure has
    /// discarded it, as
    /// [`EnclaveHttpClient::current_verification`](crate::EnclaveHttpClient::current_verification)
    /// describes.
    pub current: Option<VerificationReport>,
    /// The outcome of the most recent attempt to verify the replica: its
    /// report, or the error that the client reported for it, as
    /// [`EnclaveHttpClient::last_verification_attempt`](crate::EnclaveHttpClient::last_verification_attempt)
    /// describes. A failed attempt replaces an earlier success here, while
    /// `current` keeps that success for as long as the failure leaves it
    /// valid.
    pub last_attempt: Result<VerificationReport, Error>,
}

/// Pins a model of a [`GatewayHttpClient`] to a config registry project,
/// which its replicas are verified against.
///
/// ```
/// use tinfoil::ModelPin;
/// use tinfoil::verifier::Policy;
///
/// let latest = ModelPin::project("tinfoil-inference/some-model");
/// let exact = ModelPin::project("tinfoil-inference/some-model@v1.2.3").policy(Policy::default());
/// # let _ = (latest, exact);
/// ```
#[derive(Clone, Debug)]
pub struct ModelPin {
    project: String,
    policy: Option<Policy>,
}

impl ModelPin {
    /// A pin on the config registry project `project`,
    /// `tinfoil-inference/<name>[@revision][@sha256:digest]`.
    ///
    /// The model's replicas are verified against the complete reference in
    /// Tinfoil's public registry, as
    /// [`Trust::ProjectPin`](crate::Trust::ProjectPin) without registry
    /// IDs is: collateral for a GitHub repository of the same name does
    /// not satisfy it. A request for the model fails with an attestation
    /// error, before anything is verified or sealed, when the gateway or
    /// the catalog names another project for the model.
    pub fn project(project: impl Into<String>) -> Self {
        Self {
            project: project.into(),
            policy: None,
        }
    }

    /// The verification policy of the pinned model, in place of the
    /// client's. It replaces the client's policy entirely: what it leaves
    /// unset takes the default, not the client's value.
    pub fn policy(mut self, policy: Policy) -> Self {
        self.policy = Some(policy);
        self
    }
}

/// Configures a [`GatewayHttpClient`] and builds it.
///
/// An option is unset until its setter is called. The setters check
/// nothing: [`build`](Self::build) checks every option, without network
/// I/O. The `Debug` output shows neither the user cache secret nor the
/// unchecked URL.
#[derive(Clone)]
#[must_use = "a builder does nothing until `build` is called"]
pub struct GatewayHttpClientBuilder {
    options: CommonOptions,
    url: Option<String>,
    model_pins: BTreeMap<String, ModelPin>,
    catalog: Option<CatalogSource>,
}

impl fmt::Debug for GatewayHttpClientBuilder {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GatewayHttpClientBuilder")
            .field("options", &self.options)
            .field("url", &self.url.as_ref().map(|_| "[set]"))
            .field("model_pins", &self.model_pins)
            .field("catalog", &self.catalog.is_some())
            .finish()
    }
}

impl GatewayHttpClientBuilder {
    /// The gateway's URL: its origin, or the URL that it is mounted under.
    /// Unset, it is Tinfoil's gateway,
    /// `https://inference-gateway.tinfoil.sh/`.
    ///
    /// Its path, if any, is where the gateway is mounted, not the API
    /// path: the fetches of attestation documents join under it, whether
    /// or not it ends in `/`. The rules for the URL are those of the proxy
    /// URL of [`Transport::Ehbp`](crate::Transport::Ehbp).
    pub fn url(mut self, url: impl Into<String>) -> Self {
        self.url = Some(url.into());
        self
    }

    /// Pins `model`, by its exact name, to the project of `pin`.
    ///
    /// A model without a pin is served only from the project of the
    /// `tinfoil-inference` namespace of Tinfoil's public config registry
    /// that the gateway, or the catalog, names for it, and its replicas
    /// are verified against that project. No option names another
    /// namespace or registry for it. A pin adds the revision or the digest
    /// that the model must run, and may give the model a policy of its
    /// own. A pin may name a model that the gateway does not serve.
    pub fn model_pin(mut self, model: impl Into<String>, pin: ModelPin) -> Self {
        self.model_pins.insert(model.into(), pin);
        self
    }

    /// The verification policy for the models without a pin and for the
    /// pins that set none. Unset, it is [`Policy::default()`], which keeps
    /// every default.
    pub fn policy(mut self, policy: Policy) -> Self {
        self.options.policy = policy;
        self
    }

    /// A veto over each verification of a replica that passed the policy,
    /// as
    /// [`EnclaveHttpClientBuilder::verification_check`](crate::EnclaveHttpClientBuilder::verification_check)
    /// describes. A replica that it rejects is not used: the client
    /// obtains another replica of the model.
    pub fn verification_check<F>(mut self, check: F) -> Self
    where
        F: Fn(&VerifiedFacts) -> Result<(), BoxError> + Send + Sync + 'static,
    {
        self.options.verification_check = Some(Arc::new(check));
        self
    }

    /// An observer of each attempt to verify a replica, called once for
    /// every attempt after its outcome is decided, with the replica's
    /// label. Otherwise as
    /// [`EnclaveHttpClientBuilder::on_verification_attempt`](crate::EnclaveHttpClientBuilder::on_verification_attempt).
    pub fn on_verification_attempt<F>(mut self, observer: F) -> Self
    where
        F: Fn(&str, Result<&VerificationReport, &Error>) + Send + Sync + 'static,
    {
        self.options.on_verification_attempt = Some(Arc::new(observer));
        self
    }

    /// The default prompt-cache scope for the client's requests. A
    /// non-empty `user_cache_secret` string in a request's JSON body wins
    /// over it, so that a server can scope the cache to each end user. The
    /// secret is never sent: the client derives from it the
    /// `user_cache_secret` and the `cache_salt` that a request's body
    /// carries, and the key of the request's cache hints.
    ///
    /// Use an opaque random value, not a user ID or an API key: the
    /// gateway sees cache hints that are keyed on it, and could test
    /// guesses of a guessable secret, and then of the prompt.
    ///
    /// Unset, the client uses the random secret that is generated in
    /// memory once per process and that the router clients share. The
    /// client never reads the secret from the environment or from a file.
    pub fn user_cache_secret(mut self, secret: impl Into<String>) -> Self {
        self.options.user_cache_secret = Some(Secret::new(secret));
        self
    }

    /// A deadline for each operation of the client: each `ensure_verified`
    /// and `reverify`, and each request, from the call until the response
    /// body has been read, the selection and the verification of a replica
    /// included. A request's own timeout replaces it for that request.
    /// Unset, there is no deadline other than the client's fixed bound of
    /// 30 seconds for each fetch of attestation material.
    pub fn timeout(mut self, timeout: Duration) -> Self {
        self.options.timeout = Some(timeout);
        self
    }

    /// A catalog of the gateway's models, which the client selects each
    /// request's replica from in place of asking the gateway to select.
    ///
    /// `source` is called once for each request and each verification, so
    /// that the application can replace its snapshot; it must not block.
    /// The replicas of a model are the hosts of its entry: a request
    /// whose replica the client does not remember goes to any of them
    /// that verifies. Their attestation documents are fetched through the
    /// gateway. Nothing of the catalog is trusted: a model is served only
    /// from an entry that names a `tinfoil-inference` project, and its
    /// replicas are verified like any other. [`fetch_catalog`] reads a
    /// gateway's catalog.
    pub fn catalog<F>(mut self, source: F) -> Self
    where
        F: Fn() -> Arc<Catalog> + Send + Sync + 'static,
    {
        self.catalog = Some(Arc::new(source));
        self
    }

    /// Checks the options and returns the client. It does no network I/O:
    /// a model's replica is selected and verified on the model's first
    /// request, so an unreachable gateway fails there.
    ///
    /// In this order, each a configuration error:
    ///
    /// 1. The `url` is invalid, by the rules of the proxy URL of
    ///    [`Transport::Ehbp`](crate::Transport::Ehbp).
    /// 2. `user_cache_secret` is empty, or `timeout` is zero.
    /// 3. The verifier cannot be built from the policy. The verifier's
    ///    usage error is the source.
    /// 4. A model pin names an empty model or a project outside
    ///    `tinfoil-inference`, its project is not a reference, or its
    ///    policy cannot make a verifier.
    ///
    /// The user cache secret is resolved last. Without the option, the
    /// client uses the secret that is generated once per process; when the
    /// operating system's random number generator fails to supply it, the
    /// error is of [`ErrorKind::Random`](crate::ErrorKind::Random).
    pub fn build(self) -> Result<GatewayHttpClient, Error> {
        let gateway_url = base_url::validate_as(
            self.url.as_deref().unwrap_or(DEFAULT_GATEWAY_URL),
            "gateway URL",
        )?;
        self.options.check()?;
        let options = self.options;
        let (pins, verifiers) = Verifiers::new(options.policy, self.model_pins)?;
        // The gateway relays attestation documents under its own URL.
        let relay = AttestationRelay::new(gateway_url.as_str())?;
        let fetch = fetchers::attestation_fetch(Some(Arc::new(relay)));
        let check = options.verification_check;
        let enclave_for: EnclaveFor<VerificationReport> = Arc::new(move |replica, notify| {
            let checked = enclave::Config {
                host: replica.label.clone(),
                pin: replica.pin(),
                verifier: Some(Arc::clone(verifiers.of(&replica.model))),
                verification_check: check.clone(),
                on_verification_attempt: Some(notify),
            }
            .check()?;
            Ok(Enclave::from_checked(
                checked,
                system_clock(),
                Arc::clone(&fetch),
            ))
        });
        let source = match self.catalog {
            Some(source) => Source::Catalog(source),
            None => Source::Gateway(select_at(gateway_url.clone())),
        };
        let plain = plain_carrier(&gateway_url)?;
        let mode = Arc::new(EhbpMode::new()?);
        let secret = cachesecret::resolve(options.user_cache_secret)?;
        let config = Config {
            gateway_url,
            source,
            pins,
            enclave_for,
            observer: options.on_verification_attempt,
            mode,
            secret,
            plain,
        };
        Ok(GatewayHttpClient {
            inner: Arc::new(GatewayClient::new(config, options.timeout)?),
        })
    }
}

/// The verifier of a gateway's models under `policy`: against Tinfoil's
/// public config registry, which no option replaces.
fn model_verifier(policy: Policy) -> Result<Verifier, Error> {
    Verifier::new(ConfigTrust::PublicRegistry, policy).map_err(enclave::from_verifier)
}

/// The verifier that each model's replicas are verified with.
struct Verifiers {
    /// The client's policy, for the models without a pin and for the pins
    /// that set no policy.
    client: Arc<Verifier>,
    /// The policies of the pins that set one, by model.
    pinned: HashMap<String, Arc<Verifier>>,
}

impl Verifiers {
    /// Checks `model_pins` and builds the verifiers of `policy` and of each
    /// pin's policy. The failures are those of steps 3 and 4 of
    /// [`GatewayHttpClientBuilder::build`].
    fn new(policy: Policy, model_pins: BTreeMap<String, ModelPin>) -> Result<(Pins, Self), Error> {
        let client = Arc::new(model_verifier(policy)?);
        let projects = model_pins
            .iter()
            .map(|(model, pin)| (model.clone(), pin.project.clone()));
        let pins = Pins::new(projects)?;
        let mut pinned = HashMap::new();
        for (model, pin) in model_pins {
            let verifier = match pin.policy {
                Some(policy) => Arc::new(model_verifier(policy)?),
                None => Arc::clone(&client),
            };
            verifier
                .check_pin_verifiability(&Pin::project(pin.project))
                .map_err(enclave::from_verifier)?;
            pinned.insert(model, verifier);
        }
        Ok((pins, Self { client, pinned }))
    }

    /// The verifier of the replicas of `model`.
    fn of(&self, model: &str) -> &Arc<Verifier> {
        self.pinned.get(model).unwrap_or(&self.client)
    }
}

/// Reads the catalog of the gateway at `gateway_url`, to pass to a
/// [`GatewayHttpClient`] as its
/// [`catalog`](GatewayHttpClientBuilder::catalog).
///
/// **Experimental**, as [`GatewayHttpClient`] is.
///
/// The catalog is fetched from `catalog` joined under the URL's path, in
/// at most 10 seconds, and only the models whose entry names a
/// `tinfoil-inference` project, without a revision or a digest, and at
/// least one replica are kept. Nothing of it is trusted.
///
/// # Errors
///
/// A configuration error for a URL that breaks the rules of the `url`
/// option, and a network error when the catalog cannot be fetched or read.
pub async fn fetch_catalog(gateway_url: impl AsRef<str>) -> Result<Catalog, Error> {
    let gateway_url = base_url::validate_as(gateway_url.as_ref(), "gateway URL")?;
    catalog::fetch_catalog(&gateway_url).await
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::error::ErrorKind;

    const HOUR: Duration = Duration::from_secs(3600);

    #[test]
    fn a_pin_with_a_policy_replaces_the_clients_and_one_without_inherits_it() {
        let client = Policy {
            freshness_max_age: HOUR,
            ..Policy::default()
        };
        let replacing = ModelPin::project("tinfoil-inference/replaces").policy(Policy::default());
        let model_pins = BTreeMap::from([
            (
                "inherits".to_owned(),
                ModelPin::project("tinfoil-inference/inherits"),
            ),
            ("replaces".to_owned(), replacing),
        ]);
        let (pins, verifiers) = Verifiers::new(client, model_pins).unwrap();
        assert_eq!(verifiers.of("inherits").freshness_max_age(), HOUR);
        assert_eq!(verifiers.of("unpinned").freshness_max_age(), HOUR);
        assert_eq!(
            verifiers.of("replaces").freshness_max_age(),
            Verifier::default().freshness_max_age(),
            "what the pin's policy leaves unset takes the default, not the client's value"
        );
        let entry = catalog::CatalogEntry {
            project: Some("tinfoil-inference/replaces".to_owned()),
            hosts: vec!["a.example".to_owned()],
        };
        assert_eq!(
            pins.resolve("replaces", Some(&entry)).unwrap(),
            "tinfoil-inference/replaces"
        );
    }

    #[test]
    fn a_policy_that_makes_no_verifier_is_refused_for_the_client_and_for_a_pin() {
        let invalid = || Policy {
            freshness_max_age: Duration::MAX,
            ..Policy::default()
        };
        let error = GatewayHttpClient::builder()
            .policy(invalid())
            .build()
            .unwrap_err();
        assert_eq!(error.kind(), ErrorKind::Configuration);
        let pin = ModelPin::project("tinfoil-inference/m").policy(invalid());
        let error = GatewayHttpClient::builder()
            .model_pin("m", pin)
            .build()
            .unwrap_err();
        assert_eq!(error.kind(), ErrorKind::Configuration);
    }
}
