//! The replicas that a client keeps verification state and connections
//! for, whichever callers they belong to.

use std::collections::HashMap;
use std::sync::{Arc, Weak};

use crate::internal::gateway::catalog::ReplicaKey;

/// How many replicas a client keeps.
pub(crate) const MAX_REPLICAS: usize = 256;

/// The replicas of a client, of the type `T`, by what they are verified
/// as.
///
/// - **Kept.** A replica is kept once it has verified
///   ([`keep`](Self::keep)), and at most `capacity` are: one more gives up
///   the one that was used least recently, whose verification and
///   connections go with it once no request uses it any longer.
/// - **Tried.** A replica that has not verified yet is shared by the
///   requests that wait for its first verification and kept by none of
///   them. When the last of them lets go of it, as after a verification
///   that failed, nothing of it is left, so that a gateway that names
///   replicas that fail takes no place from the ones that verified.
pub(crate) struct Kept<T> {
    capacity: usize,
    /// Each kept replica, with the count of uses at its last use.
    kept: HashMap<ReplicaKey, (Arc<T>, u64)>,
    tried: HashMap<ReplicaKey, Weak<T>>,
    /// Counts the uses, so that the least recent one can be told.
    uses: u64,
}

impl<T> Kept<T> {
    pub(crate) fn new(capacity: usize) -> Self {
        Self {
            capacity,
            kept: HashMap::new(),
            tried: HashMap::new(),
            uses: 0,
        }
    }

    /// The count of the use that happens now.
    fn used_now(&mut self) -> u64 {
        self.uses = self.uses.saturating_add(1);
        self.uses
    }

    /// The replica of `key`, for a request to use: the kept one, or the
    /// one that is being tried, or else the one that `make` returns, which
    /// is then the one being tried.
    pub(crate) fn get_or_try(&mut self, key: &ReplicaKey, make: impl FnOnce() -> T) -> Arc<T> {
        let now = self.used_now();
        if let Some((replica, used)) = self.kept.get_mut(key) {
            *used = now;
            return Arc::clone(replica);
        }
        if let Some(replica) = self.tried.get(key).and_then(Weak::upgrade) {
            return replica;
        }
        let replica = Arc::new(make());
        // What every request let go of is forgotten here.
        self.tried.retain(|_, tried| tried.strong_count() > 0);
        self.tried.insert(key.clone(), Arc::downgrade(&replica));
        replica
    }

    /// Keeps `replica`, which verified, as the replica of `key`, unless
    /// another one is kept as that already, and counts a use of it.
    /// Returns the replicas that are given up for it, for the caller to
    /// forget and to drop.
    pub(crate) fn keep(&mut self, key: &ReplicaKey, replica: &Arc<T>) -> Vec<(ReplicaKey, Arc<T>)> {
        let now = self.used_now();
        if let Some((_, used)) = self.kept.get_mut(key) {
            *used = now;
            return Vec::new();
        }
        self.tried.remove(key);
        self.kept.insert(key.clone(), (Arc::clone(replica), now));
        let mut given_up = Vec::new();
        while self.kept.len() > self.capacity {
            let least_recent = self
                .kept
                .iter()
                .min_by_key(|(_, (_, used))| *used)
                .map(|(key, _)| key.clone());
            let Some(least_recent) = least_recent else {
                break;
            };
            if let Some((replica, _)) = self.kept.remove(&least_recent) {
                given_up.push((least_recent, replica));
            }
        }
        given_up
    }

    /// The kept replicas, in no order. It counts as no use of them.
    pub(crate) fn all(&self) -> Vec<Arc<T>> {
        self.kept
            .values()
            .map(|(replica, _)| Arc::clone(replica))
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(label: &str) -> ReplicaKey {
        ReplicaKey {
            label: label.to_owned(),
            reference: "tinfoil-inference/m".to_owned(),
            model: "m".to_owned(),
        }
    }

    /// Tries and keeps a replica named `label`.
    fn keep(kept: &mut Kept<String>, label: &str) -> Vec<String> {
        let replica = kept.get_or_try(&key(label), || label.to_owned());
        let given_up = kept.keep(&key(label), &replica);
        given_up.into_iter().map(|(key, _)| key.label).collect()
    }

    fn labels(kept: &Kept<String>) -> Vec<String> {
        let mut labels: Vec<String> = kept.all().iter().map(|r| String::clone(r)).collect();
        labels.sort();
        labels
    }

    #[test]
    fn one_replica_more_than_the_bound_gives_up_the_least_recently_used() {
        let mut kept = Kept::new(3);
        for label in ["a", "b", "c"] {
            assert!(keep(&mut kept, label).is_empty());
        }
        // A use of `a` makes `b` the least recent.
        kept.get_or_try(&key("a"), || unreachable!("it is kept"));
        assert_eq!(keep(&mut kept, "d"), ["b"]);
        assert_eq!(labels(&kept), ["a", "c", "d"]);
        // Keeping a kept replica again is a use of it too.
        assert!(keep(&mut kept, "c").is_empty());
        assert_eq!(keep(&mut kept, "e"), ["a"]);
        assert_eq!(keep(&mut kept, "f"), ["d"]);
        assert_eq!(labels(&kept), ["c", "e", "f"]);
        // A replica that was given up is tried anew.
        let mut made = false;
        kept.get_or_try(&key("a"), || {
            made = true;
            "a".to_owned()
        });
        assert!(made);
        assert_eq!(labels(&kept), ["c", "e", "f"]);
    }

    #[test]
    fn a_replica_that_is_tried_is_shared_and_kept_by_nobody() {
        let mut kept: Kept<String> = Kept::new(3);
        let first = kept.get_or_try(&key("a"), || "a".to_owned());
        let second = kept.get_or_try(&key("a"), || unreachable!("it is being tried"));
        assert!(Arc::ptr_eq(&first, &second));
        assert!(kept.all().is_empty());
        // Under another project or model it is another replica.
        let other = ReplicaKey {
            reference: "tinfoil-inference/other".to_owned(),
            ..key("a")
        };
        let third = kept.get_or_try(&other, || "a under another project".to_owned());
        assert!(!Arc::ptr_eq(&first, &third));

        // Once every request let go of it, nothing of it is left.
        drop((first, second, third));
        let again = kept.get_or_try(&key("b"), || "b".to_owned());
        assert_eq!(kept.tried.len(), 1);
        let mut made = false;
        kept.get_or_try(&key("a"), || {
            made = true;
            "a".to_owned()
        });
        assert!(made, "a replica that failed is made anew");
        drop(again);
        assert!(kept.all().is_empty());
    }

    #[test]
    fn many_replicas_that_never_verify_take_no_place() {
        let mut kept = Kept::new(2);
        assert!(keep(&mut kept, "verified").is_empty());
        for i in 0..1000 {
            let label = format!("failing-{i}");
            drop(kept.get_or_try(&key(&label), || label.clone()));
        }
        assert_eq!(labels(&kept), ["verified"]);
        assert!(kept.tried.len() <= 1);
    }

    #[test]
    fn a_second_replica_of_a_kept_one_does_not_replace_it() {
        let mut kept = Kept::new(2);
        let first = kept.get_or_try(&key("a"), || "first".to_owned());
        assert!(kept.keep(&key("a"), &first).is_empty());
        let second = Arc::new("second".to_owned());
        assert!(kept.keep(&key("a"), &second).is_empty());
        assert_eq!(labels(&kept), ["first"]);
    }
}
