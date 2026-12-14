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
//! | [`shape`] | the routing headers and the cache salt of a request |
//! | [`prefix`] | the input of a request's cache prefix |
//! | [`catalog`] | a model's entry, the model pins and what they resolve to |
//! | [`routes`] | the replicas of each caller, their order, and the gateway's selection |

use std::sync::Mutex;

pub(crate) mod catalog;
mod prefix;
pub(crate) mod routes;
mod shape;

/// A lock that is never held across an await and whose every write leaves
/// it consistent, so that one that a panicking holder poisoned is still
/// usable.
pub(crate) fn locked<T>(mutex: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    match mutex.lock() {
        Ok(guard) => guard,
        Err(poisoned) => poisoned.into_inner(),
    }
}
