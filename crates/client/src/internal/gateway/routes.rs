//! What a client knows of a gateway that selects replicas: for each caller,
//! the replicas that the gateway named and that verified, the order in
//! which a request tries them, and the request that asks the gateway to
//! select one.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use reqwest::header::{AUTHORIZATION, HeaderMap, HeaderName, HeaderValue};
use reqwest::{StatusCode, Url};
use sha2::{Digest, Sha256};

use crate::error::Error;
use crate::internal::gateway::catalog::{CatalogEntry, ReplicaKey};
use crate::internal::gateway::locked;
use crate::internal::gateway::shape::{CACHE_PREFIX_HEADER, MODEL_HEADER};
use crate::internal::router::selection_url;
use crate::internal::transport::base_url::authority_url;
use crate::internal::{BoxFuture, fetch};
use crate::verifier::NONCE_SIZE;

/// The header that names a replica by its label: in a request, the replica
/// whose key sealed the body; in a gateway's answer, the replica that it
/// selected.
pub(crate) const SEAL_HEADER: HeaderName = HeaderName::from_static("x-tinfoil-seal");

/// The header of a replica attestation response that names the project
/// that the replica's model is verified against.
const PROJECT_HEADER: HeaderName = HeaderName::from_static("x-tinfoil-project");

/// The path of the replica attestation endpoint under a gateway's URL,
/// whose path ends in `/`.
const REPLICA_ATTESTATION_PATH: &str = "replica-attestation";

/// How many callers' replicas a client keeps, and how many replicas of
/// each.
pub(crate) const MAX_CALLERS: usize = 1024;
pub(crate) const MAX_CALLER_REPLICAS: usize = 64;

/// How many replicas one request asks the gateway for while each one
/// fails verification.
pub(crate) const MAX_SELECTIONS: usize = 3;

/// The size of a rendezvous score: the leading bytes of a SHA-256.
const SCORE_BYTES: usize = 8;

/// Who a gateway selects replicas for: the requests for one model under
/// one `Authorization` header, since a gateway may serve two credentials
/// from different replicas. The header is kept as its SHA-256, so that the
/// table holds no credential.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub(crate) struct Caller {
    model: String,
    authorization: Option<[u8; 32]>,
}

impl Caller {
    /// The caller of a request for `model` with the `Authorization` header
    /// `authorization`.
    pub(crate) fn new(model: &str, authorization: Option<&HeaderValue>) -> Self {
        Self {
            model: model.to_owned(),
            authorization: authorization.map(|value| Sha256::digest(value.as_bytes()).into()),
        }
    }
}

/// The replicas that the gateway named for each caller and that verified.
#[derive(Default)]
pub(crate) struct Routes {
    known: Mutex<HashMap<Caller, Vec<ReplicaKey>>>,
}

impl Routes {
    /// The replicas known for `caller`, oldest first.
    pub(crate) fn of(&self, caller: &Caller) -> Vec<ReplicaKey> {
        locked(&self.known).get(caller).cloned().unwrap_or_default()
    }

    /// Adds `replica` to the replicas known for `caller`. A full table
    /// gives up one other caller's replicas, and a caller's full list its
    /// oldest.
    pub(crate) fn learn(&self, caller: &Caller, replica: &ReplicaKey) {
        let mut known = locked(&self.known);
        if !known.contains_key(caller) && known.len() >= MAX_CALLERS {
            let other = known.keys().next().cloned();
            if let Some(other) = other {
                known.remove(&other);
            }
        }
        let replicas = known.entry(caller.clone()).or_default();
        if replicas.contains(replica) {
            return;
        }
        if replicas.len() >= MAX_CALLER_REPLICAS {
            replicas.remove(0);
        }
        replicas.push(replica.clone());
    }

    /// Drops `replica` from the replicas known for `caller`.
    pub(crate) fn forget(&self, caller: &Caller, replica: &ReplicaKey) {
        let mut known = locked(&self.known);
        let Some(replicas) = known.get_mut(caller) else {
            return;
        };
        replicas.retain(|known| known != replica);
        if replicas.is_empty() {
            known.remove(caller);
        }
    }

    /// Drops `replica` from the replicas known for every caller, as for a
    /// replica that the client gave up.
    pub(crate) fn forget_everywhere(&self, replica: &ReplicaKey) {
        locked(&self.known).retain(|_, replicas| {
            replicas.retain(|known| known != replica);
            !replicas.is_empty()
        });
    }

    /// How many callers the table holds.
    #[cfg(test)]
    pub(crate) fn callers(&self) -> usize {
        locked(&self.known).len()
    }
}

/// The rendezvous score of `label` for `prefix`: the first 8 bytes of
/// `SHA-256(prefix || 0x00 || label)` as a big-endian integer.
fn score(prefix: &[u8], label: &str) -> u64 {
    let mut hash = Sha256::new();
    hash.update(prefix);
    hash.update([0u8]);
    hash.update(label.as_bytes());
    let digest = hash.finalize();
    let mut leading = [0u8; SCORE_BYTES];
    for (byte, digested) in leading.iter_mut().zip(digest.iter()) {
        *byte = *digested;
    }
    u64::from_be_bytes(leading)
}

/// `replicas` in the order in which a request with the cache prefix
/// `prefix` tries them: by descending rendezvous score, with the replica
/// labeled `first` in front when it is among them. Without a prefix the
/// order is random: that of the scores under a random prefix.
pub(crate) fn rank<T>(
    mut replicas: Vec<T>,
    label: impl Fn(&T) -> &str,
    prefix: &str,
    first: Option<&str>,
) -> Vec<T> {
    let random;
    let prefix = if prefix.is_empty() {
        // Without random bytes the order is a fixed one, which is an order
        // all the same.
        random = getrandom::u64().unwrap_or_default().to_be_bytes();
        random.as_slice()
    } else {
        prefix.as_bytes()
    };
    replicas.sort_by_cached_key(|replica| std::cmp::Reverse(score(prefix, label(replica))));
    if let Some(first) = first
        && let Some(position) = replicas.iter().position(|replica| label(replica) == first)
    {
        let replica = replicas.remove(position);
        replicas.insert(0, replica);
    }
    replicas
}

/// What a client asks a gateway to select a replica for.
pub(crate) struct Selection {
    pub(crate) model: String,
    /// The request's `Authorization` header: the gateway selects among the
    /// replicas that serve the credential's owner.
    pub(crate) authorization: Option<HeaderValue>,
    /// The request's cache prefix.
    pub(crate) prefix: Option<HeaderValue>,
    /// The challenge that the replica's document must answer.
    pub(crate) nonce: [u8; NONCE_SIZE],
    /// The labels of the replicas that failed verification for this
    /// request.
    pub(crate) exclude: Vec<String>,
}

/// A gateway's answer to a [`Selection`]. All of it is untrusted.
pub(crate) struct Selected {
    /// The replica's label.
    pub(crate) label: String,
    /// What the gateway says to verify the replica against.
    pub(crate) entry: CatalogEntry,
    /// The replica's attestation document for the nonce.
    pub(crate) document: Vec<u8>,
}

/// Why a [`Selection`] gave no replica.
#[derive(Debug)]
pub(crate) enum Unselected {
    /// The gateway refused to select one: it answered with a `4xx` or a
    /// `5xx`, such as `404` for a model that it does not serve and `503`
    /// for one without a healthy replica. The answer is the gateway's
    /// answer to the request that the selection was made for, and is
    /// untrusted.
    Refused(Box<fetch::Answer>),
    /// The selection failed.
    Failed(Error),
}

impl From<Error> for Unselected {
    fn from(error: Error) -> Self {
        Self::Failed(error)
    }
}

impl Unselected {
    /// The error of a verification of `model` that no request started,
    /// which has no response to return a refusal as: a configuration
    /// error for a `404`, and a network error for any other refusal.
    pub(crate) fn into_error(self, model: &str) -> Error {
        match self {
            Self::Failed(error) => error,
            Self::Refused(answer) if answer.status == StatusCode::NOT_FOUND => {
                Error::configuration(format!("the model {model:?} is not served by the gateway"))
            }
            Self::Refused(answer) => Error::network(format!(
                "the gateway refused to select a replica of the model {model:?}: HTTP {}",
                answer.status
            )),
        }
    }
}

/// Asks a gateway to select a replica.
pub(crate) type Select =
    Arc<dyn Fn(Selection) -> BoxFuture<Result<Selected, Unselected>> + Send + Sync + 'static>;

/// [`select`] at the gateway at `gateway_url`.
pub(crate) fn select_at(gateway_url: Url) -> Select {
    Arc::new(move |selection| {
        let gateway_url = gateway_url.clone();
        Box::pin(async move { select(&gateway_url, selection).await })
    })
}

/// Where the gateway at `gateway_url` is asked to select a replica:
/// [`REPLICA_ATTESTATION_PATH`] joined under the URL's path, with `nonce`
/// in lowercase hex and, when `exclude` is not empty, the excluded labels,
/// each encoded as a query value and joined by commas.
fn selection_request_url(gateway_url: &Url, nonce: &[u8; NONCE_SIZE], exclude: &[String]) -> Url {
    selection_url(gateway_url, REPLICA_ATTESTATION_PATH, nonce, exclude)
}

/// Asks the gateway at `gateway_url` to select a replica, as it routes a
/// request with the selection's model, credential and prefix, and returns
/// its answer: the replica's attestation document as the body, its label
/// in [`SEAL_HEADER`], and the model's project in [`PROJECT_HEADER`].
///
/// The request carries the SDK's identity headers and the bounds of an
/// attestation fetch, and follows no redirect, since it carries the
/// caller's credential. A `4xx` or a `5xx` is the gateway's refusal
/// ([`Unselected::Refused`]), with its headers and its body. Every other
/// failure is a network error: a failure to fetch, any other status above
/// 299, a body over the limit, and a label that is missing, repeated or
/// not a host with an optional port.
async fn select(gateway_url: &Url, selection: Selection) -> Result<Selected, Unselected> {
    let url = selection_request_url(gateway_url, &selection.nonce, &selection.exclude);
    let model = HeaderValue::from_bytes(selection.model.as_bytes())
        .map_err(|_| Error::configuration("the model of the request cannot be sent in a header"))?;
    let mut request = HeaderMap::new();
    request.insert(MODEL_HEADER, model);
    if let Some(authorization) = selection.authorization {
        request.insert(AUTHORIZATION, authorization);
    }
    if let Some(prefix) = selection.prefix {
        request.insert(CACHE_PREFIX_HEADER, prefix);
    }
    let client = fetch::credentialed_client_for(&url)?;
    let answer = fetch::get_bounded_sending(
        &client,
        url,
        request,
        refuses,
        fetch::MAX_DOCUMENT_BYTES,
        fetch::FETCH_TIMEOUT,
        "replica attestation document",
    )
    .await?;
    if refuses(answer.status) {
        return Err(Unselected::Refused(Box::new(answer)));
    }
    let label = selected_label(&answer.headers)?;
    let project = answer
        .headers
        .get(PROJECT_HEADER)
        .and_then(|project| project.to_str().ok())
        .map(str::to_owned);
    Ok(Selected {
        entry: CatalogEntry {
            project,
            hosts: vec![label.clone()],
        },
        label,
        document: answer.body,
    })
}

/// Whether a gateway that answers a selection with `status` refuses to
/// select a replica.
fn refuses(status: StatusCode) -> bool {
    status.is_client_error() || status.is_server_error()
}

/// The label of the replica that a replica attestation response names. A
/// repeated header would name more than one replica for one document.
fn selected_label(answer: &HeaderMap) -> Result<String, Error> {
    let mut labels = answer.get_all(SEAL_HEADER).iter();
    let (Some(label), None) = (labels.next(), labels.next()) else {
        return Err(Error::network(format!(
            "the replica attestation response does not carry exactly one {SEAL_HEADER} header"
        )));
    };
    label
        .to_str()
        .ok()
        .filter(|label| authority_url(label).is_ok())
        .map(str::to_owned)
        .ok_or_else(|| {
            Error::network(format!(
                "the {SEAL_HEADER} header of the replica attestation response is not a host \
                 with an optional port"
            ))
        })
}

#[cfg(test)]
#[path = "routes_tests.rs"]
mod tests;
