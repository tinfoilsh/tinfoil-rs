//! The replicas that a client keeps verification state and connections
//! for, whichever callers they belong to.

use std::collections::HashMap;
use std::sync::Arc;

use crate::internal::gateway::catalog::ReplicaKey;

/// How many replicas a client keeps.
pub(crate) const MAX_REPLICAS: usize = 256;

/// The replicas of a client, of the type `T`, by what they are verified
/// as.
///
/// A replica is kept from the first request that is routed to it, whatever
/// becomes of its verification: one that failed stays, with its last
/// attempt, like one that passed. At most `capacity` replicas are kept:
/// one more gives up the one that was used least recently, whose
/// verification and connections go with it once no request uses it any
/// longer.
pub(crate) struct Kept<T> {
    capacity: usize,
    /// Each replica, with the count of uses at its last use.
    replicas: HashMap<ReplicaKey, (Arc<T>, u64)>,
    /// Counts the uses, so that the least recent one can be told.
    uses: u64,
}

impl<T> Kept<T> {
    pub(crate) fn new(capacity: usize) -> Self {
        Self {
            capacity,
            replicas: HashMap::new(),
            uses: 0,
        }
    }

    /// The replica of `key`, for a request to use, which counts as a use
    /// of it: the one that is kept, or else the one that `make` returns,
    /// which is kept from now on. With it come the replicas that are given
    /// up for a new one, for the caller to forget and to drop.
    pub(crate) fn get_or_keep(
        &mut self,
        key: &ReplicaKey,
        make: impl FnOnce() -> T,
    ) -> (Arc<T>, Vec<(ReplicaKey, Arc<T>)>) {
        self.uses = self.uses.saturating_add(1);
        if let Some((replica, used)) = self.replicas.get_mut(key) {
            *used = self.uses;
            return (Arc::clone(replica), Vec::new());
        }
        let replica = Arc::new(make());
        self.replicas
            .insert(key.clone(), (Arc::clone(&replica), self.uses));
        let mut given_up = Vec::new();
        while self.replicas.len() > self.capacity {
            let least_recent = self
                .replicas
                .iter()
                .min_by_key(|(_, (_, used))| *used)
                .map(|(key, _)| key.clone());
            let Some(least_recent) = least_recent else {
                break;
            };
            if let Some((replica, _)) = self.replicas.remove(&least_recent) {
                given_up.push((least_recent, replica));
            }
        }
        (replica, given_up)
    }

    /// The kept replicas, in no order. It counts as no use of them.
    pub(crate) fn all(&self) -> Vec<Arc<T>> {
        self.replicas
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

    /// Uses the replica named `label`, and returns the labels of the
    /// replicas that were given up for it.
    fn using(kept: &mut Kept<String>, label: &str) -> Vec<String> {
        let (_, given_up) = kept.get_or_keep(&key(label), || label.to_owned());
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
            assert!(using(&mut kept, label).is_empty());
        }
        // A use of `a` makes `b` the least recent.
        assert!(using(&mut kept, "a").is_empty());
        assert_eq!(using(&mut kept, "d"), ["b"]);
        assert_eq!(labels(&kept), ["a", "c", "d"]);
        assert!(using(&mut kept, "c").is_empty());
        assert_eq!(using(&mut kept, "e"), ["a"]);
        assert_eq!(using(&mut kept, "f"), ["d"]);
        assert_eq!(labels(&kept), ["c", "e", "f"]);

        // A replica that was given up is made anew, in the place of the
        // least recent one.
        let mut made = false;
        let (_, given_up) = kept.get_or_keep(&key("a"), || {
            made = true;
            "a".to_owned()
        });
        assert!(made);
        assert_eq!(given_up.len(), 1);
        assert_eq!(labels(&kept), ["a", "e", "f"]);
        // Listing the replicas is no use of them.
        assert_eq!(using(&mut kept, "g"), ["e"]);
    }

    #[test]
    fn a_replica_is_one_and_the_same_for_every_request() {
        let mut kept: Kept<String> = Kept::new(3);
        let (first, _) = kept.get_or_keep(&key("a"), || "a".to_owned());
        let (second, _) = kept.get_or_keep(&key("a"), || unreachable!("it is kept"));
        assert!(Arc::ptr_eq(&first, &second));
        // Under another project or model it is another replica.
        let other = ReplicaKey {
            reference: "tinfoil-inference/other".to_owned(),
            ..key("a")
        };
        let (third, _) = kept.get_or_keep(&other, || "a under another project".to_owned());
        assert!(!Arc::ptr_eq(&first, &third));
        assert_eq!(kept.all().len(), 2);
    }

    #[test]
    fn the_replicas_never_exceed_the_bound() {
        let mut kept = Kept::new(4);
        for i in 0..1000 {
            using(&mut kept, &format!("replica-{i}"));
            assert!(kept.all().len() <= 4);
        }
        assert_eq!(
            labels(&kept),
            ["replica-996", "replica-997", "replica-998", "replica-999"]
        );
    }
}
