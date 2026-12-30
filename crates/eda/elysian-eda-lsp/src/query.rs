//! Bounded incremental revision-tagged (Salsa-style) query memoization cache.

use alloc::collections::BTreeMap;
use alloc::string::String;

/// Maximum entries retained in the incremental query cache.
pub const MAX_CACHE_ENTRIES: usize = 1_024;

/// Cached query entry tagged with its input revision.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QueryEntry {
    /// Monotonic input revision at which this value was computed.
    pub revision: u64,
    /// Computed query result payload.
    pub value: String,
}

/// Returns `true` strictly when a cached entry matches or exceeds `current_rev`.
#[must_use]
pub const fn is_cache_entry_fresh(entry_rev: u64, current_rev: u64) -> bool {
    entry_rev >= current_rev
}

/// Bounded revision-tagged query memoization cache.
#[derive(Debug, Clone, Default)]
pub struct QueryCache {
    current_rev: u64,
    entries: BTreeMap<u64, QueryEntry>,
}

impl QueryCache {
    /// Creates an empty cache at revision `0`.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Returns the current monotonic document revision.
    #[must_use]
    pub const fn revision(&self) -> u64 {
        self.current_rev
    }

    /// Advances the revision monotonically (saturating at `u64::MAX`).
    pub fn bump_revision(&mut self) -> u64 {
        self.current_rev = self.current_rev.saturating_add(1);
        self.current_rev
    }

    /// Reads a cached value strictly if fresh for the current revision.
    #[must_use]
    pub fn get_fresh(&self, key: u64) -> Option<&str> {
        let entry = self.entries.get(&key)?;
        if is_cache_entry_fresh(entry.revision, self.current_rev) {
            Some(entry.value.as_str())
        } else {
            None
        }
    }

    /// Inserts or replaces a query entry at the current revision.
    ///
    /// Returns `false` if inserting a new key would exceed [`MAX_CACHE_ENTRIES`].
    pub fn insert(&mut self, key: u64, value: String) -> bool {
        if !self.entries.contains_key(&key) && self.entries.len() >= MAX_CACHE_ENTRIES {
            return false;
        }
        self.entries.insert(
            key,
            QueryEntry {
                revision: self.current_rev,
                value,
            },
        );
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn invalidates_stale_entries_on_revision_bump() {
        let mut cache = QueryCache::new();
        assert!(cache.insert(42, String::from("v0")));
        assert_eq!(cache.get_fresh(42), Some("v0"));
        cache.bump_revision();
        assert_eq!(cache.get_fresh(42), None);
        assert!(cache.insert(42, String::from("v1")));
        assert_eq!(cache.get_fresh(42), Some("v1"));
    }
}
