//! What a gateway's models are verified against: the entry that a gateway
//! or a catalog names for a model, the model pins, and the reference that
//! the two resolve to.

use std::collections::HashMap;
use std::time::Duration;

use reqwest::Url;

use crate::error::{Error, ErrorKind};
use crate::internal::{enclave, fetch};
use crate::verifier::{Pin, parse_reference};

/// The namespace of Tinfoil's public config registry that holds the
/// configs of its model enclaves, which a client trusts without a pin. No
/// option names another.
pub(crate) const TRUSTED_PROJECT_NAMESPACE: &str = "tinfoil-inference/";

/// The path of the catalog under a gateway's URL, whose path ends in `/`.
const CATALOG_PATH: &str = "catalog";

/// The bound on one catalog fetch.
const CATALOG_FETCH_TIMEOUT: Duration = Duration::from_secs(10);

/// The largest catalog that is read.
const MAX_CATALOG_BYTES: usize = 2 << 20;

/// What a gateway's catalog says of one model. None of it is trusted.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CatalogEntry {
    /// The config registry project that the model's replicas run,
    /// `tinfoil-inference/<name>`, without a revision or a digest.
    pub project: Option<String>,
    /// The model's replicas: each a host with an optional port, or the
    /// label that the gateway names the replica by.
    pub hosts: Vec<String>,
}

/// A gateway's catalog: the entry of each model, by the model's name.
pub type Catalog = HashMap<String, CatalogEntry>;

impl CatalogEntry {
    /// Whether the entry can serve its model: it names a project of the
    /// trusted namespace, without a revision or a digest, and a replica.
    pub(crate) fn is_usable(&self) -> bool {
        !self.hosts.is_empty()
            && self.project.as_deref().is_some_and(|project| {
                project.starts_with(TRUSTED_PROJECT_NAMESPACE)
                    && parse_reference(project).is_ok_and(|parsed| parsed.repo == project)
            })
    }
}

/// Reads the catalog of the gateway at `gateway_url`, from `catalog`
/// joined under the URL's path, and keeps the usable entries
/// ([`CatalogEntry::is_usable`]). A redirect goes to `https://` URLs only.
/// A failure to fetch, a status above 299, a catalog over
/// [`MAX_CATALOG_BYTES`] and one that is not a JSON object of entries are
/// each a network error.
pub(crate) async fn fetch_catalog(gateway_url: &Url) -> Result<Catalog, Error> {
    let mut url = gateway_url.clone();
    let path = format!("{}{CATALOG_PATH}", url.path());
    url.set_path(&path);
    let client = fetch::relay_client_for(&url)?;
    let body = fetch::get_bounded(
        &client,
        url,
        MAX_CATALOG_BYTES,
        CATALOG_FETCH_TIMEOUT,
        "gateway catalog",
    )
    .await?;
    read_catalog(&body)
}

/// The usable entries of the catalog in `body`.
fn read_catalog(body: &[u8]) -> Result<Catalog, Error> {
    let undecodable =
        || Error::network("the gateway catalog is not a JSON object of model entries");
    let entries: HashMap<String, serde_json::Value> =
        serde_json::from_slice(body).map_err(|error| Error::wrap(ErrorKind::Network, error))?;
    let mut catalog = Catalog::new();
    for (model, entry) in entries {
        let serde_json::Value::Object(entry) = entry else {
            return Err(undecodable());
        };
        let project = match entry.get("project") {
            None | Some(serde_json::Value::Null) => None,
            Some(serde_json::Value::String(project)) => Some(project.clone()),
            Some(_) => return Err(undecodable()),
        };
        let hosts = match entry.get("hosts") {
            None | Some(serde_json::Value::Null) => Vec::new(),
            Some(serde_json::Value::Array(hosts)) => hosts
                .iter()
                .map(|host| host.as_str().map(str::to_owned))
                .collect::<Option<_>>()
                .ok_or_else(undecodable)?,
            Some(_) => return Err(undecodable()),
        };
        let entry = CatalogEntry { project, hosts };
        if entry.is_usable() {
            catalog.insert(model, entry);
        }
    }
    Ok(catalog)
}

/// The complete project references that models are pinned to, by the
/// model's name: `tinfoil-inference/<name>[@revision][@sha256:digest]`.
#[derive(Clone, Debug, Default)]
pub(crate) struct Pins(HashMap<String, String>);

impl Pins {
    /// Checks each pin and keeps it. A configuration error for a model
    /// name that is empty or whitespace, a project outside
    /// [`TRUSTED_PROJECT_NAMESPACE`] and a project that is no reference.
    /// The verifier's usage error is the source of the last.
    pub(crate) fn new(pins: impl IntoIterator<Item = (String, String)>) -> Result<Self, Error> {
        let mut checked = HashMap::new();
        for (model, project) in pins {
            if model.trim().is_empty() {
                return Err(Error::configuration("a model pin names an empty model"));
            }
            if !project.starts_with(TRUSTED_PROJECT_NAMESPACE) {
                return Err(Error::configuration(format!(
                    "the project of the model pin {model:?} must belong to {TRUSTED_PROJECT_NAMESPACE}"
                )));
            }
            parse_reference(&project).map_err(enclave::from_verifier)?;
            checked.insert(model, project);
        }
        Ok(Self(checked))
    }

    /// The project that the replicas of `model` are verified against, from
    /// the model's `entry`, before any replica is verified or used:
    ///
    /// 1. A model without a pin is verified against the entry's project.
    ///    Without a usable entry ([`CatalogEntry::is_usable`]) the model is
    ///    not served, which is a configuration error.
    /// 2. A pinned model without a usable entry is a configuration error
    ///    too.
    /// 3. An entry that names another project than the pin's is an
    ///    attestation error that names the model and both projects.
    /// 4. A pinned model is verified against the complete pinned
    ///    reference, its revision and digest included.
    pub(crate) fn resolve(
        &self,
        model: &str,
        entry: Option<&CatalogEntry>,
    ) -> Result<String, Error> {
        let offered = entry
            .filter(|entry| entry.is_usable())
            .and_then(|entry| entry.project.as_deref());
        let Some(pinned) = self.0.get(model) else {
            return offered.map(str::to_owned).ok_or_else(|| {
                Error::configuration(format!(
                    "the model {model:?} is not pinned, and the gateway names no \
                     {TRUSTED_PROJECT_NAMESPACE} project with replicas for it"
                ))
            });
        };
        let Some(offered) = offered else {
            return Err(Error::configuration(format!(
                "the gateway names no {TRUSTED_PROJECT_NAMESPACE} project with replicas for the \
                 model {model:?}"
            )));
        };
        let expected = pinned.split('@').next().unwrap_or(pinned);
        if offered != expected {
            return Err(Error::attestation(format!(
                "model {model:?}: expected project {expected:?}, gateway offered {offered:?}"
            )));
        }
        Ok(pinned.clone())
    }
}

/// A replica as the client verifies and keeps it: its label, the project
/// that it is verified against, and the model that the request named, so
/// that two models that share a replica and a project are verified
/// independently, each under its own policy.
#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub(crate) struct ReplicaKey {
    /// The replica's label: a host of a catalog, or the name that the
    /// gateway gives the replica. It is never resolved or connected to.
    pub(crate) label: String,
    /// The project reference that the replica is verified against.
    pub(crate) reference: String,
    pub(crate) model: String,
}

impl ReplicaKey {
    /// What the replica is verified against: the project alone, which
    /// collateral for a repository of the same name does not satisfy.
    pub(crate) fn pin(&self) -> Pin {
        Pin::project(self.reference.as_str())
    }
}

#[cfg(test)]
#[path = "catalog_tests.rs"]
mod tests;
