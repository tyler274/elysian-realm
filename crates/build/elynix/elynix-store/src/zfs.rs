//! ZFS-native copy-on-write (CoW) store-path cloning and deduplication trait.
//!
//! Provides a safe, pure-Rust in-memory reference model ([`MemoryZfsBackend`])
//! for testing without touching any real ZFS pool.

use std::collections::BTreeMap;

use crate::{StoreError, StoreResult};

/// Summary statistics reported by a [`ZfsStoreBackend`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ZfsBackendStats {
    /// Total logical bytes referenced across all materialized store entries.
    pub logical_bytes: u64,
    /// Estimated unique physical bytes after CoW clone sharing / deduplication.
    pub physical_bytes: u64,
    /// Number of distinct materialized store entries.
    pub entry_count: u64,
    /// Number of active CoW clone references.
    pub active_clones: u64,
}

/// Abstract ZFS-native CoW store-path backend.
pub trait ZfsStoreBackend {
    /// Creates a new base store-path dataset/object storing `content_hash` and `logical_size`.
    fn create_object(
        &mut self,
        path: &str,
        content_hash: [u8; 32],
        logical_size: u64,
    ) -> StoreResult<()>;

    /// Creates a zero-copy CoW clone at `dst_path` derived from existing `src_path`.
    fn clone_object(&mut self, src_path: &str, dst_path: &str) -> StoreResult<()>;

    /// Removes a store-path object, decrementing shared block/origin refcounts.
    fn destroy_object(&mut self, path: &str) -> StoreResult<()>;

    /// Returns `true` if `path` exists in the backend.
    fn exists(&self, path: &str) -> bool;

    /// Returns deduplication and clone-sharing statistics.
    fn stats(&self) -> ZfsBackendStats;
}

/// Pure zero-allocation clone refcount state helper shared with Kani proofs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RefcountCell(u32);

impl RefcountCell {
    /// Creates a new cell with initial reference count 1.
    #[inline]
    #[must_use]
    pub const fn new() -> Self {
        Self(1)
    }

    /// Returns the current reference count.
    #[inline]
    #[must_use]
    pub const fn get(self) -> u32 {
        self.0
    }

    /// Increments the refcount without overflowing.
    #[inline]
    #[must_use]
    pub fn retain(&mut self) -> bool {
        match self.0.checked_add(1) {
            Some(next) => {
                self.0 = next;
                true
            }
            None => false,
        }
    }

    /// Decrements the refcount without underflowing.
    ///
    /// Returns `Some(remaining)` if valid, or `None` if already zero.
    #[inline]
    #[must_use]
    pub fn release(&mut self) -> Option<u32> {
        let next = self.0.checked_sub(1)?;
        self.0 = next;
        Some(next)
    }
}

impl Default for RefcountCell {
    fn default() -> Self {
        Self::new()
    }
}

#[derive(Debug, Clone)]
struct ObjectEntry {
    content_hash: [u8; 32],
    logical_size: u64,
    is_clone: bool,
}

#[derive(Debug, Clone)]
struct BlockEntry {
    size: u64,
    refs: RefcountCell,
}

/// Pure in-memory reference model of a ZFS CoW / content-deduplicated store backend.
#[derive(Debug, Default, Clone)]
pub struct MemoryZfsBackend {
    objects: BTreeMap<String, ObjectEntry>,
    /// Deduplicated block table keyed by SHA-256 content hash.
    blocks: BTreeMap<[u8; 32], BlockEntry>,
    active_clones: u64,
}

impl MemoryZfsBackend {
    /// Creates an empty in-memory ZFS backend model.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }
}

impl ZfsStoreBackend for MemoryZfsBackend {
    fn create_object(
        &mut self,
        path: &str,
        content_hash: [u8; 32],
        logical_size: u64,
    ) -> StoreResult<()> {
        if self.objects.contains_key(path) {
            return Err(StoreError::AlreadyExists(path.to_string()));
        }
        if let Some(block) = self.blocks.get_mut(&content_hash) {
            if !block.refs.retain() {
                return Err(StoreError::Backend("block refcount overflow".to_string()));
            }
        } else {
            self.blocks.insert(
                content_hash,
                BlockEntry {
                    size: logical_size,
                    refs: RefcountCell::new(),
                },
            );
        }
        self.objects.insert(
            path.to_string(),
            ObjectEntry {
                content_hash,
                logical_size,
                is_clone: false,
            },
        );
        Ok(())
    }

    fn clone_object(&mut self, src_path: &str, dst_path: &str) -> StoreResult<()> {
        if self.objects.contains_key(dst_path) {
            return Err(StoreError::AlreadyExists(dst_path.to_string()));
        }
        let src = self
            .objects
            .get(src_path)
            .cloned()
            .ok_or_else(|| StoreError::PathNotFound(src_path.to_string()))?;
        let block = self
            .blocks
            .get_mut(&src.content_hash)
            .ok_or_else(|| StoreError::Backend("missing backing block for clone".to_string()))?;
        if !block.refs.retain() {
            return Err(StoreError::Backend("block refcount overflow".to_string()));
        }
        self.objects.insert(
            dst_path.to_string(),
            ObjectEntry {
                content_hash: src.content_hash,
                logical_size: src.logical_size,
                is_clone: true,
            },
        );
        self.active_clones = self.active_clones.saturating_add(1);
        Ok(())
    }

    fn destroy_object(&mut self, path: &str) -> StoreResult<()> {
        let obj = self
            .objects
            .remove(path)
            .ok_or_else(|| StoreError::PathNotFound(path.to_string()))?;
        if obj.is_clone {
            self.active_clones = self.active_clones.saturating_sub(1);
        }
        let remaining = self
            .blocks
            .get_mut(&obj.content_hash)
            .and_then(|b| b.refs.release())
            .ok_or_else(|| StoreError::Backend("block refcount underflow".to_string()))?;
        if remaining == 0 {
            self.blocks.remove(&obj.content_hash);
        }
        Ok(())
    }

    fn exists(&self, path: &str) -> bool {
        self.objects.contains_key(path)
    }

    fn stats(&self) -> ZfsBackendStats {
        let logical_bytes = self.objects.values().map(|o| o.logical_size).sum();
        let physical_bytes = self.blocks.values().map(|b| b.size).sum();
        ZfsBackendStats {
            logical_bytes,
            physical_bytes,
            entry_count: self.objects.len() as u64,
            active_clones: self.active_clones,
        }
    }
}
