//! Routes requests through a gateway, sealing each to a verified replica
//! of the model that it names.
//!
//! A gateway authenticates the API key, selects a replica and copies
//! bytes. It is not attested and holds no key: a body is sealed to one
//! replica, so the gateway reads neither the model nor the prompt, and the
//! client names both in headers ([`shape`]). The gateway names a replica
//! by a label, which the client never resolves or connects to.
//!
//! | module | what it does |
//! |---|---|
//! | [`shape`] | the routing headers and the cache members of a request |
//! | [`hints`] | the cache hints of a request |
//! | [`catalog`] | a model's entry, the model pins and what they resolve to |
//! | [`selection`] | the gateway's selection of a replica |
//! | [`replica`] | one replica: its verification and its chain |
//! | [`kept`] | what a client keeps up to a bound: its replicas and its memory |

use std::sync::{Arc, Mutex};
use std::time::Duration;

use reqwest::header::{AUTHORIZATION, HeaderValue};
use reqwest::{Method, Request, Response, ResponseBuilderExt, StatusCode, Url};

use crate::error::{Error, ErrorKind};
use crate::internal::attested::{send_through, within};
use crate::internal::enclave::Evidence;
use crate::internal::fetch::{self, never_proxied, route};
use crate::internal::transport::ehbp::check_request;
use crate::internal::transport::origin::allowed_origins;
use crate::internal::transport::{Failure, Mode, RoundTrip};
use crate::internal::{BoxFuture, sdkinfo};
use crate::options::{Notify, Secret};
use crate::request::{Execute, ResponseFuture};
use crate::verifier::{NONCE_SIZE, VerificationReport};

pub(crate) mod catalog;
mod hints;
mod kept;
pub(crate) mod replica;
pub(crate) mod selection;
mod shape;

use catalog::{Catalog, Pins, ReplicaKey};
use hints::SIZE_MEMBER;
use kept::{Kept, MAX_REMEMBERED, MAX_REPLICAS};
use replica::{EnclaveFor, Replica};
use selection::{MAX_SELECTIONS, SEAL_HEADER, Select, Selection, Unselected};
use shape::{CACHE_HINTS_HEADER, MODEL_HEADER, shape};

#[cfg(test)]
#[path = "tests.rs"]
mod tests;

/// How many times one request is sealed again to the replica that the
/// gateway names in place of the one that it was sealed to.
pub(crate) const MAX_SEAL_REDIRECTS: usize = 3;

/// The ending of the path of a request for the model list.
const MODELS_PATH: &str = "/models";

/// A caller's catalog, read once for each request.
pub(crate) type CatalogSource = Arc<dyn Fn() -> Arc<Catalog> + Send + Sync + 'static>;

/// Where the replica of a request that the client remembers none for
/// comes from.
pub(crate) enum Source {
    /// The caller's catalog: a host of the model's entry that verifies,
    /// and the gateway is never asked to select.
    Catalog(CatalogSource),
    /// The gateway, which selects it.
    Gateway(Select),
}

/// What a [`Gateway`] is made from.
pub(crate) struct Config<V: Evidence> {
    /// The gateway's URL, which requests go to. Its path ends in `/`.
    pub(crate) gateway_url: Url,
    pub(crate) source: Source,
    pub(crate) pins: Pins,
    pub(crate) enclave_for: EnclaveFor<V>,
    /// The caller's observer of each attempt to verify a replica.
    pub(crate) observer: Option<Notify<V>>,
    pub(crate) mode: Arc<dyn Mode<V>>,
    /// The client's cache secret.
    pub(crate) secret: Option<Secret>,
    /// Sends a request for the model list to the gateway as it is.
    pub(crate) plain: Arc<dyn RoundTrip>,
}

/// Seals each request to a verified replica of the model that it names.
///
/// - **The SDK's name.** Every request to the gateway carries the SDK's
///   name and version ([`sdkinfo::name_in`]).
/// - **The model list.** A `GET` without a body whose path ends in
///   `/models` names no model and has nothing to seal: it goes to the
///   gateway as it is, without a routing header, and the gateway's
///   response is returned unchanged. No replica is selected or verified
///   for it. A `GET` to such a path that carries a body is sealed to a
///   replica like any other request, so that no body is sent unsealed.
/// - **Replicas.** The client remembers one replica for each
///   [`MemoryKey`], for [`MAX_REMEMBERED`] of them at most, and seals a
///   request to the replica of its key while that replica's verification
///   is valid or passes again; an entry whose replica no longer verifies
///   is forgotten. Without one, the gateway selects a replica
///   ([`Select`]), and the client verifies the document that comes with
///   the answer under the policy that the answer's project resolves to
///   ([`Pins::resolve`]) before it seals anything to the replica or
///   remembers it. A replica that fails is excluded from the next
///   selection, for [`MAX_SELECTIONS`] answers at most. With a catalog,
///   the hosts of the model's entry are tried instead: the remembered
///   one, then the others in a random order.
/// - **Refusals.** A `4xx` or a `5xx` with which the gateway answers the
///   selection for a request is its answer to that request
///   ([`Unselected::Refused`]): it is returned as the request's response,
///   which nothing authenticates, and nothing is verified or sealed. A
///   verification that no request started fails instead
///   ([`Unselected::into_error`]). A refusal that follows a replica that
///   failed verification does not replace that failure, which is the
///   result.
/// - **Seal redirects.** A `412` that names another replica in
///   [`SEAL_HEADER`] than the one that the body was sealed to is followed:
///   the named replica is verified under the request's policy, the same
///   body is sealed to it and sent to the same URL, and the replica is
///   remembered for the request's key in place of the one that the key
///   had. A request follows [`MAX_SEAL_REDIRECTS`] of them. Any other
///   response passes through, and so does a redirect of a request whose
///   body is a stream, which cannot be sent again.
/// - **Bound.** The client keeps the replicas that requests were routed
///   to, whatever became of their verification, and [`MAX_REPLICAS`] of
///   them at most ([`Kept`]). The one that was used least recently is
///   given up for one more: with every entry that names it, and with its
///   verification and its connections, so that a later request for it
///   verifies it again. A replica that failed verification is kept like
///   any other, with its last attempt, and is never remembered.
///
/// The gateway is a handle: a clone shares the same state.
pub(crate) struct Gateway<V: Evidence> {
    inner: Arc<Inner<V>>,
}

impl<V: Evidence> Clone for Gateway<V> {
    fn clone(&self) -> Self {
        Self {
            inner: Arc::clone(&self.inner),
        }
    }
}

struct Inner<V: Evidence> {
    config: Config<V>,
    /// Every replica that a request or a verification was routed to,
    /// verified or not, up to [`MAX_REPLICAS`].
    replicas: Mutex<Kept<ReplicaKey, Arc<Replica<V>>>>,
    /// The replica that the requests of each key are sealed to, up to
    /// [`MAX_REMEMBERED`].
    memory: Mutex<Kept<MemoryKey, ReplicaKey>>,
}

/// What the client remembers a replica under: a request's model, and its
/// cache hints cut before their last member, the size of the body, which
/// grows with a conversation. A request without hints, and a verification
/// that no request started, have the model alone. The credential is no
/// part of it.
type MemoryKey = (String, String);

/// What a request, or a verification that no request started, needs a
/// replica for.
struct Wanted {
    model: String,
    /// The request's `Authorization` header.
    authorization: Option<HeaderValue>,
    /// The request's cache hints.
    hints: Option<HeaderValue>,
}

impl Wanted {
    fn key(&self) -> MemoryKey {
        let hints = text(self.hints.as_ref());
        let tokens = match hints.rsplit_once(SIZE_MEMBER) {
            Some((tokens, _)) => tokens.to_owned(),
            None => hints,
        };
        (self.model.clone(), tokens)
    }
}

/// A replica that the client has tried to verify.
pub(crate) struct ReplicaState<V> {
    pub(crate) key: ReplicaKey,
    /// The models of the requests that were sealed to the replica.
    pub(crate) models: Vec<String>,
    /// The verification that requests to the replica are bound to now.
    pub(crate) current: Option<Arc<V>>,
    pub(crate) last_attempt: Result<Arc<V>, Error>,
}

/// A lock that is never held across an await and whose every write leaves
/// it consistent, so that one that a panicking holder poisoned is still
/// usable.
pub(crate) fn locked<T>(mutex: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    match mutex.lock() {
        Ok(guard) => guard,
        Err(poisoned) => poisoned.into_inner(),
    }
}

/// The text of a header value. Bytes that are not UTF-8 are replaced.
fn text(value: Option<&HeaderValue>) -> String {
    value
        .map(|value| String::from_utf8_lossy(value.as_bytes()).into_owned())
        .unwrap_or_default()
}

/// Whether `request` asks for the model list: a `GET` without a body to a
/// path that ends in [`MODELS_PATH`].
fn lists_models(request: &Request) -> bool {
    request.method() == Method::GET
        && request.body().is_none()
        && request.url().path().ends_with(MODELS_PATH)
}

/// The label that `response` redirects a request that was sealed to
/// `sealed` to: the response is a `412` whose [`SEAL_HEADER`] names
/// another replica.
fn redirected_to(response: &Response, sealed: &str) -> Option<String> {
    if response.status() != StatusCode::PRECONDITION_FAILED {
        return None;
    }
    let routed = text(response.headers().get(SEAL_HEADER));
    (!routed.is_empty() && routed != sealed).then_some(routed)
}

impl<V: Evidence> Gateway<V> {
    pub(crate) fn new(config: Config<V>) -> Self {
        Self {
            inner: Arc::new(Inner {
                config,
                replicas: Mutex::new(Kept::new(MAX_REPLICAS)),
                memory: Mutex::new(Kept::new(MAX_REMEMBERED)),
            }),
        }
    }

    /// The report of a valid verification of a replica that serves
    /// `model`, verifying only if needed; with `again`, of a verification
    /// that is made anew.
    ///
    /// The model's replica is the one that the client remembers for the
    /// model alone, and without one the gateway's selection; from a
    /// catalog, the hosts of the model's entry are tried in the entry's
    /// order. Without `again`, the first that has or obtains a valid
    /// verification is the result. With `again`, each is verified again,
    /// and the first that passes, or that fails but keeps a valid
    /// verification, which requests for the model still use, is the
    /// result. A replica whose verification the failure discarded, or
    /// that had none, is passed over. With no replica left, the last
    /// failure is the result.
    pub(crate) async fn verify_model(&self, model: &str, again: bool) -> Result<Arc<V>, Error> {
        require_model(model)?;
        let mut failure = None;
        match &self.inner.config.source {
            Source::Catalog(source) => {
                for key in self.inner.listed(source, model)? {
                    let replica = self.inner.replica(key);
                    let verified = if again {
                        replica.reverify().await
                    } else {
                        replica.ensure_verified().await
                    };
                    match verified {
                        Ok(evidence) => return Ok(evidence),
                        Err(error) if again && replica.current_verification().is_some() => {
                            return Err(error);
                        }
                        Err(error) => failure = Some(error),
                    }
                }
            }
            Source::Gateway(_) => {
                // No request, so no credential and no cache hints.
                let wanted = Wanted {
                    model: model.to_owned(),
                    authorization: None,
                    hints: None,
                };
                let key = wanted.key();
                for _ in 0..MAX_SELECTIONS {
                    let replica = self
                        .inner
                        .candidate(&wanted, &key)
                        .await
                        .map_err(|unselected| unselected.into_error(model))?;
                    if !again {
                        return replica.ensure_verified().await;
                    }
                    match replica.reverify().await {
                        Ok(evidence) => return Ok(evidence),
                        Err(error) if replica.current_verification().is_some() => {
                            return Err(error);
                        }
                        Err(error) => {
                            locked(&self.inner.memory).forget(&key);
                            failure = Some(error);
                        }
                    }
                }
            }
        }
        Err(failure.unwrap_or_else(|| no_replica(model)))
    }

    /// An entry for each replica that the client keeps and has tried to
    /// verify, a failed one included, in the order of their labels,
    /// without I/O.
    pub(crate) fn replicas(&self) -> Vec<ReplicaState<V>> {
        let replicas = locked(&self.inner.replicas).all();
        let mut states: Vec<ReplicaState<V>> = replicas
            .iter()
            .filter_map(|replica| {
                // The current verification first: an attempt that completes
                // in between then shows as the last attempt, which can only
                // be newer.
                let current = replica.current_verification();
                Some(ReplicaState {
                    key: replica.key().clone(),
                    models: replica.models(),
                    current,
                    last_attempt: replica.last_verification_attempt()?,
                })
            })
            .collect();
        states.sort_by(|a, b| a.key.cmp(&b.key));
        states
    }
}

/// A configuration error for a request, or a verification, that names no
/// model: a gateway has no replica to select for it.
fn require_model(model: &str) -> Result<(), Error> {
    if model.is_empty() {
        return Err(Error::configuration(
            "the request names no model: send a JSON body or an upload with a model, or set \
             the X-Tinfoil-Model header",
        ));
    }
    Ok(())
}

/// The response of a request to `url` that the gateway refused to select a
/// replica for: the status, the headers and the body of the gateway's
/// `answer`, which nothing authenticates.
fn refusal(answer: fetch::Answer, url: Url) -> Result<Response, Failure> {
    let mut builder = http::Response::builder().status(answer.status);
    if let Some(headers) = builder.headers_mut() {
        *headers = answer.headers;
    }
    builder
        .url(url)
        .body(reqwest::Body::from(answer.body))
        .map(Response::from)
        .map_err(|error| Error::wrap(ErrorKind::Network, error).into())
}

/// The error for a model whose entry lists no replica, which
/// [`Pins::resolve`] refuses before.
fn no_replica(model: &str) -> Error {
    Error::configuration(format!("the model {model:?} has no replica"))
}

impl<V: Evidence> Inner<V> {
    /// The replica of `key`, for a request to use, which counts as a use of
    /// it. It is made on first use and kept from then on; the replica that
    /// is given up for a new one, when the client keeps as many as it may,
    /// goes with every entry that names it.
    fn replica(&self, key: ReplicaKey) -> Arc<Replica<V>> {
        let mut replicas = locked(&self.replicas);
        if let Some(replica) = replicas.get(&key) {
            return replica;
        }
        let replica = Arc::new(Replica::new(
            key.clone(),
            Arc::clone(&self.config.enclave_for),
            self.config.observer.clone(),
            Arc::clone(&self.config.mode),
            self.config.gateway_url.clone(),
        ));
        let given_up = replicas.put(key, Arc::clone(&replica));
        drop(replicas);
        if !given_up.is_empty() {
            let kept =
                |remembered: &ReplicaKey| given_up.iter().all(|(gone, _)| gone != remembered);
            locked(&self.memory).retain(kept);
        }
        // Dropped outside the locks, with their connections unless a
        // request still uses them.
        drop(given_up);
        replica
    }

    /// Remembers `replica` for the requests of `key`, in place of the
    /// replica that the key had.
    fn remember(&self, key: &MemoryKey, replica: &ReplicaKey) {
        locked(&self.memory).put(key.clone(), replica.clone());
    }

    /// The replicas of `model` in the caller's catalog, in the order of
    /// the model's entry. The catalog is read once, and the model's
    /// project is resolved before any replica is used.
    fn listed(&self, source: &CatalogSource, model: &str) -> Result<Vec<ReplicaKey>, Error> {
        let catalog = source();
        let entry = catalog.get(model);
        let reference = self.config.pins.resolve(model, entry)?;
        let hosts = entry.map(|entry| entry.hosts.clone()).unwrap_or_default();
        Ok(hosts
            .into_iter()
            .map(|label| ReplicaKey {
                label,
                reference: reference.clone(),
                model: model.to_owned(),
            })
            .collect())
    }

    /// A verified replica for the request of `wanted`, whose memory key is
    /// `key`: the replica that the client remembers for the key, while it
    /// verifies, and otherwise the replica that the gateway selects. From
    /// a catalog it is the first that verifies of the hosts of the model's
    /// entry: the one that the client remembers for the key, then the
    /// others in a random order, so that requests spread over them. The
    /// client remembers the replica for the key from then on.
    async fn candidate(
        &self,
        wanted: &Wanted,
        key: &MemoryKey,
    ) -> Result<Arc<Replica<V>>, Unselected> {
        let remembered = locked(&self.memory).get(key);
        let select = match &self.config.source {
            Source::Catalog(source) => {
                let mut listed = self.listed(source, &wanted.model)?;
                // Without random bytes the order is the entry's, which is
                // an order all the same.
                listed.sort_by_cached_key(|_| getrandom::u64().unwrap_or_default());
                let first = remembered.and_then(|first| listed.iter().position(|l| *l == first));
                if let Some(first) = first {
                    listed.swap(0, first);
                }
                let mut failure = None;
                for replica in listed {
                    let replica = self.replica(replica);
                    match replica.ensure_verified().await {
                        Ok(_) => {
                            self.remember(key, replica.key());
                            return Ok(replica);
                        }
                        Err(error) => failure = Some(error),
                    }
                }
                return Err(failure.unwrap_or_else(|| no_replica(&wanted.model)).into());
            }
            Source::Gateway(select) => select,
        };
        if let Some(remembered) = remembered {
            let replica = self.replica(remembered);
            if replica.ensure_verified().await.is_ok() {
                return Ok(replica);
            }
            locked(&self.memory).forget(key);
        }
        let replica = self.selected(select, wanted).await?;
        self.remember(key, replica.key());
        Ok(replica)
    }

    /// Asks the gateway to select a replica for the request of `wanted`
    /// and returns it
    /// once its document, which comes with the answer, verifies under the
    /// policy that the answer's project resolves to. A replica that the
    /// client holds a valid verification of, from the requests of another
    /// key, is not verified again. A replica that fails is excluded
    /// from the next selection; after [`MAX_SELECTIONS`] answers the last
    /// failure is the result. An answer that names a
    /// label again under another project is another replica, which is
    /// tried under that project. A refusal of the gateway ends the
    /// selection: with the failure of a replica that failed before, and
    /// otherwise as the refusal.
    async fn selected(
        &self,
        select: &Select,
        wanted: &Wanted,
    ) -> Result<Arc<Replica<V>>, Unselected> {
        let mut exclude = Vec::new();
        let mut failure = None;
        for _ in 0..MAX_SELECTIONS {
            let mut nonce = [0u8; NONCE_SIZE];
            getrandom::fill(&mut nonce).map_err(Error::random)?;
            let selected = select(Selection {
                model: wanted.model.clone(),
                authorization: wanted.authorization.clone(),
                hints: wanted.hints.clone(),
                nonce,
                exclude: exclude.clone(),
            })
            .await;
            let selected = match selected {
                Ok(selected) => selected,
                // A refusal does not replace the failure of a replica that
                // the gateway selected before.
                Err(Unselected::Refused(_)) if failure.is_some() => break,
                Err(unselected) => return Err(unselected),
            };
            let reference = self
                .config
                .pins
                .resolve(&wanted.model, Some(&selected.entry))?;
            let replica = self.replica(ReplicaKey {
                label: selected.label.clone(),
                reference,
                model: wanted.model.clone(),
            });
            if replica.current_verification().is_none()
                && let Err(error) = replica.verify_document(&selected.document, &nonce)
            {
                if error.kind() == ErrorKind::Configuration {
                    return Err(error.into());
                }
                failure = Some(error.during(format!(
                    "verifying the replica {:?} that the gateway selected",
                    selected.label
                )));
                exclude.push(selected.label);
                continue;
            }
            return Ok(replica);
        }
        Err(failure.unwrap_or_else(|| no_replica(&wanted.model)).into())
    }

    /// Shapes `request`, seals it to the replica of its key, and follows
    /// the gateway's seal redirects.
    async fn send(&self, mut request: Request) -> Result<Response, Failure> {
        // Each replica's transport makes the same check; making it here
        // refuses a request before a catalog is read or a replica
        // verified.
        check_request(&request)?;
        sdkinfo::name_in(request.headers_mut());
        if lists_models(&request) {
            return self.config.plain.round_trip(request).await;
        }
        let request = shape(request, self.config.secret.as_ref()).await?;
        let headers = request.headers();
        // The model selects the policy, so it is read exactly or not at
        // all.
        let model = match headers.get(MODEL_HEADER) {
            Some(model) => std::str::from_utf8(model.as_bytes())
                .map_err(|_| Error::configuration("the model of the request is not UTF-8"))?
                .to_owned(),
            None => String::new(),
        };
        require_model(&model)?;
        let wanted = Wanted {
            model,
            authorization: headers.get(AUTHORIZATION).cloned(),
            hints: headers.get(CACHE_HINTS_HEADER).cloned(),
        };
        let key = wanted.key();
        let mut replica = match self.candidate(&wanted, &key).await {
            Ok(replica) => replica,
            Err(Unselected::Refused(answer)) => return refusal(*answer, request.url().clone()),
            Err(Unselected::Failed(error)) => return Err(error.into()),
        };
        // A body in memory, or none, can be sent again.
        let replayable = request.body().is_none_or(|body| body.as_bytes().is_some());
        let mut request = Some(request);
        let mut redirects = 0usize;
        loop {
            let attempt = if replayable {
                request.as_ref().and_then(Request::try_clone)
            } else {
                request.take()
            };
            let Some(mut attempt) = attempt else {
                return Err(Error::configuration("the request cannot be sent again").into());
            };
            let label = replica.key().label.clone();
            let seal = HeaderValue::from_bytes(label.as_bytes()).map_err(|_| {
                Error::configuration("the replica's label cannot be sent in a header")
            })?;
            attempt.headers_mut().insert(SEAL_HEADER, seal);
            let response = replica.round_trip(&wanted.model, attempt).await?;
            let Some(routed) = redirected_to(&response, &label).filter(|_| replayable) else {
                return Ok(response);
            };
            drop(response);
            if redirects >= MAX_SEAL_REDIRECTS {
                return Err(Error::network(format!(
                    "the gateway kept routing away from the replica that the request was \
                     sealed to (last: {routed:?})"
                ))
                .into());
            }
            redirects = redirects.saturating_add(1);
            let next = self.replica(ReplicaKey {
                label: routed.clone(),
                ..replica.key().clone()
            });
            next.ensure_verified().await.map_err(|error| {
                error.during(format!(
                    "following the gateway's route to the replica {routed:?}"
                ))
            })?;
            self.remember(&key, next.key());
            replica = next;
        }
    }
}

impl<V: Evidence> RoundTrip for Gateway<V> {
    fn round_trip(&self, request: Request) -> BoxFuture<Result<Response, Failure>> {
        let inner = Arc::clone(&self.inner);
        Box::pin(async move { inner.send(request).await })
    }
}

/// Sends a request to the gateway as it is, over an ordinary HTTPS
/// connection, and returns the response whatever its status. A redirect
/// is a response: it is not followed.
struct Plain {
    client: reqwest::Client,
}

impl RoundTrip for Plain {
    fn round_trip(&self, request: Request) -> BoxFuture<Result<Response, Failure>> {
        let client = self.client.clone();
        Box::pin(async move {
            client.execute(request).await.map_err(|error| {
                let timeout = error.is_timeout();
                // The URL may hold a credential in its query.
                let error = Error::wrap(ErrorKind::Network, error.without_url());
                Failure::from(if timeout { error.timed_out() } else { error })
            })
        })
    }
}

/// The carrier of the requests that go to the gateway at `gateway_url`
/// as they are: the standard certificate checks against the compiled-in
/// roots, no redirect, and no proxy from the environment for a loopback
/// gateway, which may be reached over plain `http`.
pub(crate) fn plain_carrier(gateway_url: &Url) -> Result<Arc<dyn RoundTrip>, Error> {
    let direct = never_proxied(gateway_url);
    let builder = fetch::tls_builder()?
        .https_only(!direct)
        .redirect(reqwest::redirect::Policy::none());
    let client = route(builder, direct, None)
        .build()
        .map_err(|error| Error::wrap(ErrorKind::Configuration, error))?;
    Ok(Arc::new(Plain { client }))
}

/// The state behind a `GatewayHttpClient`.
///
/// The clients hold verifications of the type [`VerificationReport`]. The
/// type parameter exists so that the tests can run the whole client on
/// evidence that they can build.
pub(crate) struct GatewayClient<V: Evidence = VerificationReport> {
    gateway: Gateway<V>,
    /// The request chain: the origin restriction, then the gateway.
    chain: Arc<dyn RoundTrip>,
    /// Collects the parts of a request; it never sends.
    parts: reqwest::Client,
    base_url: Url,
    /// The `timeout` option.
    timeout: Option<Duration>,
}

impl<V: Evidence> GatewayClient<V> {
    /// Assembles a client from `config`, without I/O. Requests to any
    /// origin other than the gateway's are refused before anything else
    /// happens to them.
    pub(crate) fn new(config: Config<V>, timeout: Option<Duration>) -> Result<Self, Error> {
        let base_url = config.gateway_url.clone();
        let allowed = allowed_origins(None, Some(&base_url))?;
        let parts = fetch::tls_builder()?
            .build()
            .map_err(|error| Error::wrap(ErrorKind::Configuration, error))?;
        let gateway = Gateway::new(config);
        let chain = allowed.guard(Arc::new(gateway.clone()));
        Ok(Self {
            gateway,
            chain,
            parts,
            base_url,
            timeout,
        })
    }

    pub(crate) fn base_url(&self) -> &Url {
        &self.base_url
    }

    /// As [`Gateway::verify_model`] without `again`, within the `timeout`
    /// option, with a copy of the evidence for the caller to keep.
    pub(crate) async fn ensure_verified(&self, model: &str) -> Result<V, Error> {
        within(self.timeout, self.gateway.verify_model(model, false))
            .await
            .map(|evidence| V::clone(&evidence))
    }

    /// As [`Gateway::verify_model`] with `again`, within the `timeout`
    /// option, with a copy of the evidence for the caller to keep.
    pub(crate) async fn reverify(&self, model: &str) -> Result<V, Error> {
        within(self.timeout, self.gateway.verify_model(model, true))
            .await
            .map(|evidence| V::clone(&evidence))
    }

    /// As [`Gateway::replicas`].
    pub(crate) fn replicas(&self) -> Vec<ReplicaState<V>> {
        self.gateway.replicas()
    }
}

impl<V: Evidence> Execute for GatewayClient<V> {
    fn execute(&self, request: Request) -> ResponseFuture {
        send_through(Arc::clone(&self.chain), request, self.timeout)
    }

    fn start(&self, method: Method, url: Url) -> reqwest::RequestBuilder {
        self.parts.request(method, url)
    }
}
