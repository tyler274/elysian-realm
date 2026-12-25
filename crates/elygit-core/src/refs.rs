// SPDX-FileCopyrightText: Copyright 2026 Tyler Port
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Strict Git reference name validation, atomic `.lock` + compare-and-swap
//! ref-update transaction engine, and lock-free [`RefTransactionFence`]
//! verified under Loom DPOR.

use crate::GitError;
use crate::object::ObjectId;
use alloc::collections::{BTreeMap, BTreeSet};
use alloc::string::String;
use alloc::vec::Vec;
#[cfg(not(all(test, loom)))]
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};
#[cfg(all(test, loom))]
use loom::sync::atomic::{AtomicBool, AtomicU64, Ordering};

/// Validates a Git reference name per `git-check-ref-format`.
pub fn validate_refname(name: &str) -> Result<(), GitError> {
    if name.is_empty() || name == "@" || name.starts_with('/') || name.ends_with('/') {
        return Err(GitError::InvalidRefName);
    }
    if name.contains("..") || name.contains("@{") || name.ends_with('.') {
        return Err(GitError::InvalidRefName);
    }
    for b in name.bytes() {
        if b <= 0x20 || b == 0x7f || matches!(b, b'~' | b'^' | b':' | b'?' | b'*' | b'[' | b'\\') {
            return Err(GitError::InvalidRefName);
        }
    }
    for comp in name.split('/') {
        if comp.is_empty() || comp.starts_with('.') || comp.ends_with(".lock") {
            return Err(GitError::InvalidRefName);
        }
    }
    Ok(())
}

/// Single reference update entry inside an atomic transaction.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RefUpdate {
    /// Target refname (must pass [`validate_refname`]).
    pub name: String,
    /// Expected current value (`None` requires absence; `Some(oid)` requires exact match).
    pub old_oid: Option<ObjectId>,
    /// Desired new value (`None` deletes the reference).
    pub new_oid: Option<ObjectId>,
}

/// Prepared atomic transaction holding `.lock` entries for every target ref.
#[derive(Debug, PartialEq, Eq)]
pub struct PreparedRefTx {
    updates: Vec<RefUpdate>,
}

impl PreparedRefTx {
    /// Returns the locked updates in this transaction.
    #[must_use]
    pub fn updates(&self) -> &[RefUpdate] {
        &self.updates
    }
}

/// In-memory atomic reference store enforcing `.lock` mutual exclusion,
/// duplicate-ref rejection, and all-or-nothing commit/abort semantics.
#[derive(Clone, Debug, Default)]
pub struct RefStore {
    refs: BTreeMap<String, ObjectId>,
    locks: BTreeSet<String>,
    generation: u64,
}

impl RefStore {
    /// Creates an empty reference store.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            refs: BTreeMap::new(),
            locks: BTreeSet::new(),
            generation: 0,
        }
    }

    /// Reads the current OID for `name`, if present.
    #[must_use]
    pub fn get(&self, name: &str) -> Option<ObjectId> {
        self.refs.get(name).copied()
    }

    /// True if `name` currently has an active `.lock`.
    #[must_use]
    pub fn is_locked(&self, name: &str) -> bool {
        self.locks.contains(name)
    }

    /// Number of currently held `.lock` entries.
    #[must_use]
    pub fn lock_count(&self) -> usize {
        self.locks.len()
    }

    /// Number of committed atomic transactions.
    #[must_use]
    pub const fn generation(&self) -> u64 {
        self.generation
    }

    /// Validates all updates, checks CAS preconditions, and acquires `.lock`s
    /// atomically (releasing every acquired lock on any error).
    pub fn prepare(&mut self, updates: Vec<RefUpdate>) -> Result<PreparedRefTx, GitError> {
        let mut seen = BTreeSet::new();
        for u in &updates {
            validate_refname(&u.name)?;
            if !seen.insert(u.name.as_str()) {
                return Err(GitError::DuplicateRefUpdate);
            }
            if self.locks.contains(&u.name) {
                return Err(GitError::RefLocked);
            }
            if self.refs.get(&u.name).copied() != u.old_oid {
                return Err(GitError::RefCasMismatch);
            }
        }
        // All checks passed; acquire every lock atomically.
        for u in &updates {
            self.locks.insert(u.name.clone());
        }
        Ok(PreparedRefTx { updates })
    }

    /// Commits a prepared transaction atomically and releases all locks.
    pub fn commit(&mut self, tx: PreparedRefTx) {
        for u in tx.updates {
            match u.new_oid {
                Some(oid) => {
                    self.refs.insert(u.name.clone(), oid);
                }
                None => {
                    self.refs.remove(&u.name);
                }
            }
            self.locks.remove(&u.name);
        }
        self.generation = self.generation.saturating_add(1);
    }

    /// Aborts a prepared transaction, releasing all locks with zero state change.
    pub fn abort(&mut self, tx: PreparedRefTx) {
        for u in tx.updates {
            self.locks.remove(&u.name);
        }
    }
}

/// Lock-free atomic transaction fence ensuring at most one writer enters the
/// ref-commit critical section at a time and publishing a monotonic commit epoch.
#[derive(Debug)]
pub struct RefTransactionFence {
    locked: AtomicBool,
    commit_epoch: AtomicU64,
}

impl Default for RefTransactionFence {
    fn default() -> Self {
        Self::new()
    }
}

impl RefTransactionFence {
    /// Creates an unlocked fence at epoch `0`.
    #[must_use]
    pub fn new() -> Self {
        Self {
            locked: AtomicBool::new(false),
            commit_epoch: AtomicU64::new(0),
        }
    }

    /// Attempts to acquire the commit fence. Fails with [`GitError::TransactionBusy`]
    /// if another writer holds it.
    pub fn try_acquire(&self) -> Result<(), GitError> {
        self.locked
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .map(|_| ())
            .map_err(|_| GitError::TransactionBusy)
    }

    /// Releases the fence, optionally advancing `commit_epoch` on commit.
    pub fn release(&self, committed: bool) {
        if committed {
            self.commit_epoch.fetch_add(1, Ordering::AcqRel);
        }
        self.locked.store(false, Ordering::Release);
    }

    /// Reads the current committed transaction epoch.
    #[must_use]
    pub fn commit_epoch(&self) -> u64 {
        self.commit_epoch.load(Ordering::Acquire)
    }

    /// Returns `true` if the fence is currently held.
    #[must_use]
    pub fn is_locked(&self) -> bool {
        self.locked.load(Ordering::Acquire)
    }
}

#[cfg(all(test, loom))]
mod loom_tests {
    use super::*;
    use loom::sync::Arc;
    use loom::thread;

    /// Two concurrent writers race on `RefTransactionFence::try_acquire`:
    /// at most one holds the critical section at a time, and both commits are
    /// reflected in `commit_epoch` once both release.
    #[test]
    fn loom_ref_transaction_fence_mutual_exclusion() {
        loom::model(|| {
            let fence = Arc::new(RefTransactionFence::new());
            let f1 = Arc::clone(&fence);
            let f2 = Arc::clone(&fence);

            let t1 = thread::spawn(move || {
                if f1.try_acquire().is_ok() {
                    assert!(f1.is_locked());
                    f1.release(true);
                    1u64
                } else {
                    0u64
                }
            });

            let c2 = if f2.try_acquire().is_ok() {
                assert!(f2.is_locked());
                f2.release(true);
                1u64
            } else {
                0u64
            };

            let c1 = t1.join().unwrap();
            assert!(c1 + c2 >= 1);
            assert_eq!(fence.commit_epoch(), c1 + c2);
            assert!(!fence.is_locked());
        });
    }
}

#[cfg(all(test, not(loom)))]
mod tests {
    use super::*;
    use crate::object::HashAlgo;

    #[test]
    fn refname_rules_reject_invalid_names() {
        assert_eq!(validate_refname("refs/heads/main"), Ok(()));
        assert_eq!(validate_refname("refs/tags/v1.0.0"), Ok(()));
        for bad in [
            "",
            "@",
            "/refs/heads/main",
            "refs/heads/main/",
            "refs//heads/main",
            "refs/heads/a..b",
            "refs/heads/a@{0}",
            "refs/heads/.hidden",
            "refs/heads/main.lock",
            "refs/heads/main.",
            "refs/heads/bad name",
            "refs/heads/bad~1",
            "refs/heads/bad:ref",
            "refs/heads/bad*glob",
            "refs/heads/bad\\slash",
        ] {
            assert_eq!(
                validate_refname(bad),
                Err(GitError::InvalidRefName),
                "expected rejection for {bad:?}"
            );
        }
    }

    #[test]
    fn atomic_ref_tx_commit_abort_and_lock_conflict() {
        let mut store = RefStore::new();
        let a = ObjectId::Sha1([1u8; 20]);
        let b = ObjectId::Sha1([2u8; 20]);

        let tx1 = store
            .prepare(alloc::vec![RefUpdate {
                name: String::from("refs/heads/main"),
                old_oid: None,
                new_oid: Some(a),
            }])
            .unwrap();
        assert!(store.is_locked("refs/heads/main"));

        // Concurrent tx targeting locked ref fails cleanly without leaking locks.
        assert_eq!(
            store.prepare(alloc::vec![
                RefUpdate {
                    name: String::from("refs/heads/other"),
                    old_oid: None,
                    new_oid: Some(b),
                },
                RefUpdate {
                    name: String::from("refs/heads/main"),
                    old_oid: None,
                    new_oid: Some(b),
                },
            ]),
            Err(GitError::RefLocked)
        );
        assert!(!store.is_locked("refs/heads/other"));

        // Commit applies update and releases lock.
        store.commit(tx1);
        assert_eq!(store.get("refs/heads/main"), Some(a));
        assert_eq!(store.lock_count(), 0);
        assert_eq!(store.generation(), 1);

        // Wrong old_oid fails CAS with zero locks left held.
        assert_eq!(
            store.prepare(alloc::vec![RefUpdate {
                name: String::from("refs/heads/main"),
                old_oid: Some(b),
                new_oid: Some(ObjectId::zero(HashAlgo::Sha1)),
            }]),
            Err(GitError::RefCasMismatch)
        );
        assert_eq!(store.lock_count(), 0);

        // Abort releases locks with zero mutation.
        let tx2 = store
            .prepare(alloc::vec![RefUpdate {
                name: String::from("refs/heads/main"),
                old_oid: Some(a),
                new_oid: None,
            }])
            .unwrap();
        store.abort(tx2);
        assert_eq!(store.get("refs/heads/main"), Some(a));
        assert_eq!(store.lock_count(), 0);
        assert_eq!(store.generation(), 1);

        // Duplicate ref in one tx is rejected.
        assert_eq!(
            store.prepare(alloc::vec![
                RefUpdate {
                    name: String::from("refs/heads/dup"),
                    old_oid: None,
                    new_oid: Some(a),
                },
                RefUpdate {
                    name: String::from("refs/heads/dup"),
                    old_oid: None,
                    new_oid: Some(b),
                },
            ]),
            Err(GitError::DuplicateRefUpdate)
        );
    }
}
