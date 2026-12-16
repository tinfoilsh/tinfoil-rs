//! What a client keeps up to a bound: the replicas that it holds
//! verification state and connections for, and the replica that it
//! remembers for each request.

use std::collections::HashMap;
use std::hash::Hash;

/// How many replicas a client keeps.
pub(crate) const MAX_REPLICAS: usize = 256;

/// How many requests a client remembers the replica of.
pub(crate) const MAX_REMEMBERED: usize = 1024;

/// Values of the type `V` by their keys, at most `capacity` of them: one
/// more gives up the one that was used least recently.
pub(crate) struct Kept<K, V> {
    capacity: usize,
    /// Each value, with the count of uses at its last use.
    entries: HashMap<K, (V, u64)>,
    /// Counts the uses, so that the least recent one can be told.
    uses: u64,
}

impl<K: Clone + Eq + Hash, V: Clone> Kept<K, V> {
    pub(crate) fn new(capacity: usize) -> Self {
        Self {
            capacity,
            entries: HashMap::new(),
            uses: 0,
        }
    }

    /// The value that is kept for `key`, which counts as a use of it.
    pub(crate) fn get(&mut self, key: &K) -> Option<V> {
        self.uses = self.uses.saturating_add(1);
        let (value, used) = self.entries.get_mut(key)?;
        *used = self.uses;
        Some(value.clone())
    }

    /// Keeps `value` for `key`, in place of the value that the key had,
    /// which counts as a use of the key. With it come the entries that are
    /// given up for a new one, for the caller to forget and to drop.
    pub(crate) fn put(&mut self, key: K, value: V) -> Vec<(K, V)> {
        self.uses = self.uses.saturating_add(1);
        self.entries.insert(key, (value, self.uses));
        let mut given_up = Vec::new();
        while self.entries.len() > self.capacity {
            let least_recent = self
                .entries
                .iter()
                .min_by_key(|(_, (_, used))| *used)
                .map(|(key, _)| key.clone());
            let Some(least_recent) = least_recent else {
                break;
            };
            if let Some((value, _)) = self.entries.remove(&least_recent) {
                given_up.push((least_recent, value));
            }
        }
        given_up
    }

    /// Gives up the entry of `key`.
    pub(crate) fn forget(&mut self, key: &K) {
        self.entries.remove(key);
    }

    /// Gives up every entry whose value `kept` refuses.
    pub(crate) fn retain(&mut self, kept: impl Fn(&V) -> bool) {
        self.entries.retain(|_, (value, _)| kept(value));
    }

    /// The kept values, in no order. It counts as no use of them.
    pub(crate) fn all(&self) -> Vec<V> {
        self.entries
            .values()
            .map(|(value, _)| value.clone())
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Keeps `key`, and returns the keys that were given up for it.
    fn keeping(kept: &mut Kept<&'static str, u32>, key: &'static str) -> Vec<&'static str> {
        let given_up = kept.put(key, 0);
        given_up.into_iter().map(|(key, _)| key).collect()
    }

    fn keys(kept: &Kept<&'static str, u32>) -> Vec<&'static str> {
        let mut keys: Vec<_> = kept.entries.keys().copied().collect();
        keys.sort();
        keys
    }

    #[test]
    fn one_entry_more_than_the_bound_gives_up_the_least_recently_used() {
        let mut kept = Kept::new(3);
        for key in ["a", "b", "c"] {
            assert!(keeping(&mut kept, key).is_empty());
        }
        // A use of `a` makes `b` the least recent.
        assert_eq!(kept.get(&"a"), Some(0));
        assert_eq!(keeping(&mut kept, "d"), ["b"]);
        assert_eq!(keys(&kept), ["a", "c", "d"]);
        // Keeping another value for a key is a use of it too.
        assert!(kept.put("c", 7).is_empty());
        assert_eq!(keeping(&mut kept, "e"), ["a"]);
        assert_eq!(keeping(&mut kept, "f"), ["d"]);
        assert_eq!(keys(&kept), ["c", "e", "f"]);
        assert_eq!(kept.get(&"c"), Some(7));
        assert_eq!(kept.get(&"a"), None, "an entry that was given up is gone");
        // Listing the values is no use of them.
        assert_eq!(kept.all().len(), 3);
        assert_eq!(keeping(&mut kept, "g"), ["e"]);
    }

    #[test]
    fn the_entries_never_exceed_the_bound() {
        let mut kept = Kept::new(4);
        for i in 0..1000 {
            kept.put(i, i);
            assert!(kept.all().len() <= 4);
        }
        let mut left = kept.all();
        left.sort();
        assert_eq!(left, [996, 997, 998, 999]);
    }

    #[test]
    fn an_entry_is_given_up_by_its_key_or_by_its_value() {
        let mut kept = Kept::new(8);
        for (key, value) in [("a", 1), ("b", 2), ("c", 1), ("d", 3)] {
            kept.put(key, value);
        }
        kept.retain(|value| *value != 1);
        assert_eq!(keys(&kept), ["b", "d"]);
        kept.forget(&"b");
        kept.forget(&"absent");
        assert_eq!(keys(&kept), ["d"]);
    }
}
