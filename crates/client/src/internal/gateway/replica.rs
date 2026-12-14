//! One replica of a gateway's model: its verification, and the chain that
//! requests sealed to it go through.

use std::collections::BTreeSet;
use std::sync::{Arc, Mutex};

use futures_util::FutureExt;
use futures_util::future::{Shared, WeakShared};
use reqwest::{Request, Response, Url};

use crate::error::Error;
use crate::internal::BoxFuture;
use crate::internal::enclave::{Enclave, Evidence};
use crate::internal::gateway::catalog::ReplicaKey;
use crate::internal::gateway::locked;
use crate::internal::transport::header::with_enclave_url;
use crate::internal::transport::replay::with_replay;
use crate::internal::transport::{Failure, Mode, RoundTrip, Transport};
use crate::options::Notify;
use crate::verifier::NONCE_SIZE;

/// Makes the enclave of a replica, which tells each attempt to verify it
/// to the observer that it is given. A configuration error for a replica
/// that cannot be an enclave, such as a label that is no host.
pub(crate) type EnclaveFor<V> =
    Arc<dyn Fn(&ReplicaKey, Notify<V>) -> Result<Enclave<V>, Error> + Send + Sync + 'static>;

/// The outcome of the last attempt to verify a replica, if there was one.
type LastAttempt<V> = Arc<Mutex<Option<Result<Arc<V>, Error>>>>;

/// The first verification of a replica, shared by every caller that waits
/// for it.
type Connecting = Shared<BoxFuture<Result<(), Error>>>;

/// A reference to a [`Connecting`] that does not keep it alive.
type WeakConnecting = WeakShared<BoxFuture<Result<(), Error>>>;

/// One replica, verified on first use and again when its verification
/// expires or its key is rejected.
///
/// A [`Transport`] exists only with a verification, so the replica has
/// none until its first verification passes: of a document that the client
/// fetches through the gateway's attestation relay
/// ([`ensure_verified`](Self::ensure_verified)), or of the document that
/// came with the gateway's selection
/// ([`verify_document`](Self::verify_document)). Callers that need the
/// first verification while one is running share it and its outcome, as
/// they share a later one inside the transport. From then on the transport
/// verifies the same replica again by itself, under the same policy.
///
/// Every attempt, whichever way it started, becomes the replica's last
/// attempt before the caller's observer is told of it.
pub(crate) struct Replica<V: Evidence> {
    key: ReplicaKey,
    enclave_for: EnclaveFor<V>,
    observer: Option<Notify<V>>,
    mode: Arc<dyn Mode<V>>,
    /// The gateway's URL, which requests go to.
    gateway_url: Url,
    last: LastAttempt<V>,
    slot: Mutex<Slot<V>>,
    /// The models of the requests that were sealed to the replica.
    models: Mutex<BTreeSet<String>>,
}

struct Slot<V: Evidence> {
    verified: Option<Verified<V>>,
    /// The first verification in progress, with its number. The reference
    /// is weak: the waiters own the future, so that it is dropped with the
    /// last of them.
    connecting: Option<(u64, WeakConnecting)>,
    next_connecting: u64,
}

/// A transport that holds a verification of the replica, and the chain in
/// front of it: one replay after a key rejection, then the header that
/// names the replica to a proxy.
struct Verified<V: Evidence> {
    transport: Transport<V>,
    chain: Arc<dyn RoundTrip>,
}

impl<V: Evidence> Clone for Verified<V> {
    fn clone(&self) -> Self {
        Self {
            transport: self.transport.clone(),
            chain: Arc::clone(&self.chain),
        }
    }
}

impl<V: Evidence> Replica<V> {
    pub(crate) fn new(
        key: ReplicaKey,
        enclave_for: EnclaveFor<V>,
        observer: Option<Notify<V>>,
        mode: Arc<dyn Mode<V>>,
        gateway_url: Url,
    ) -> Self {
        Self {
            key,
            enclave_for,
            observer,
            mode,
            gateway_url,
            last: Arc::new(Mutex::new(None)),
            slot: Mutex::new(Slot {
                verified: None,
                connecting: None,
                next_connecting: 0,
            }),
            models: Mutex::new(BTreeSet::new()),
        }
    }

    pub(crate) fn key(&self) -> &ReplicaKey {
        &self.key
    }

    /// The replica's enclave, whose observer records each attempt as the
    /// replica's last and then tells the caller's observer, outside the
    /// replica's locks.
    fn enclave(&self) -> Result<Enclave<V>, Error> {
        let (last, observer) = (Arc::clone(&self.last), self.observer.clone());
        let notify: Notify<V> = Arc::new(move |host: &str, outcome: Result<&V, &Error>| {
            let recorded = match outcome {
                Ok(evidence) => Ok(Arc::new(V::clone(evidence))),
                Err(error) => Err(error.clone()),
            };
            *locked(&last) = Some(recorded);
            if let Some(observer) = &observer {
                observer(host, outcome);
            }
        });
        (self.enclave_for)(&self.key, notify)
    }

    /// Makes `transport` the replica's transport.
    fn install(&self, transport: Transport<V>) -> Result<(), Error> {
        let chain: Arc<dyn RoundTrip> = Arc::new(transport.clone());
        let chain = with_enclave_url(chain, &self.key.label, Some(&self.gateway_url))?;
        let chain = with_replay(chain);
        let replaced = locked(&self.slot)
            .verified
            .replace(Verified { transport, chain });
        // The transport that it replaces is dropped outside the lock.
        drop(replaced);
        Ok(())
    }

    /// The first verification, numbered `id`: verifies the replica with
    /// the one retry of a verification and installs the transport that
    /// holds the result. Whatever the outcome, it removes itself from the
    /// slot before it completes, so that no later caller is handed a
    /// finished verification.
    async fn connect(self: Arc<Self>, id: u64) -> Result<(), Error> {
        let connected = match self.enclave() {
            Ok(enclave) => Transport::connect(enclave, Arc::clone(&self.mode), true).await,
            Err(error) => Err(error),
        };
        let installed = connected.and_then(|transport| self.install(transport));
        let mut slot = locked(&self.slot);
        if slot
            .connecting
            .as_ref()
            .is_some_and(|(current, _)| *current == id)
        {
            slot.connecting = None;
        }
        installed
    }

    /// The replica's transport, after its first verification if it has
    /// none yet, and whether this call waited for that verification.
    async fn verified(self: &Arc<Self>) -> Result<(Verified<V>, bool), Error> {
        let mut waited = false;
        loop {
            let connecting: Connecting = {
                let mut slot = locked(&self.slot);
                if let Some(verified) = &slot.verified {
                    return Ok((verified.clone(), waited));
                }
                let running = slot
                    .connecting
                    .as_ref()
                    .and_then(|(_, weak)| weak.upgrade());
                match running {
                    Some(connecting) => connecting,
                    None => {
                        let id = slot.next_connecting;
                        slot.next_connecting = id.wrapping_add(1);
                        let future: BoxFuture<Result<(), Error>> =
                            Box::pin(Arc::clone(self).connect(id));
                        let connecting = future.shared();
                        slot.connecting = connecting.downgrade().map(|weak| (id, weak));
                        connecting
                    }
                }
            };
            connecting.await?;
            waited = true;
        }
    }

    /// A verification of the replica that is valid now, verifying first
    /// only if there is none.
    pub(crate) async fn ensure_verified(self: &Arc<Self>) -> Result<Arc<V>, Error> {
        let (verified, _) = self.verified().await?;
        verified.transport.ensure_verified().await
    }

    /// Verifies the replica again even if its verification is still
    /// valid. A first verification that this call waited for is that
    /// verification.
    pub(crate) async fn reverify(self: &Arc<Self>) -> Result<Arc<V>, Error> {
        match self.verified().await? {
            (verified, true) => verified.transport.ensure_verified().await,
            (verified, false) => verified.transport.reverify().await,
        }
    }

    /// Verifies `document`, the replica's attestation document for `nonce`
    /// that came with the gateway's selection, in one attempt, and makes
    /// the transport that holds the result the replica's transport.
    pub(crate) fn verify_document(
        &self,
        document: &[u8],
        nonce: &[u8; NONCE_SIZE],
    ) -> Result<(), Error> {
        let transport = Transport::connect_with_document(
            self.enclave()?,
            Arc::clone(&self.mode),
            document,
            nonce,
        )?;
        self.install(transport)
    }

    /// The verification that requests to the replica are bound to now,
    /// without I/O.
    pub(crate) fn current_verification(&self) -> Option<Arc<V>> {
        let transport = locked(&self.slot)
            .verified
            .as_ref()
            .map(|verified| verified.transport.clone())?;
        transport.current_verification()
    }

    /// The outcome of the last attempt to verify the replica, without
    /// I/O; `None` before the first.
    pub(crate) fn last_verification_attempt(&self) -> Option<Result<Arc<V>, Error>> {
        locked(&self.last).clone()
    }

    /// The models of the requests that were sealed to the replica, in
    /// order.
    pub(crate) fn models(&self) -> Vec<String> {
        locked(&self.models).iter().cloned().collect()
    }

    /// Sends `request`, for `model`, under the keys of the replica's
    /// current verification, verifying again first when it has expired.
    pub(crate) fn round_trip(
        &self,
        model: &str,
        request: Request,
    ) -> BoxFuture<Result<Response, Failure>> {
        let chain = locked(&self.slot)
            .verified
            .as_ref()
            .map(|verified| Arc::clone(&verified.chain));
        let Some(chain) = chain else {
            let unverified = Error::attestation(format!(
                "the replica {:?} has no verification to seal a request under",
                self.key.label
            ));
            return Box::pin(std::future::ready(Err(Failure::from(unverified))));
        };
        let mut models = locked(&self.models);
        if !models.contains(model) {
            models.insert(model.to_owned());
        }
        drop(models);
        chain.round_trip(request)
    }
}
