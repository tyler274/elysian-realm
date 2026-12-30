//! PyTorch `CUDACachingAllocator` semantics model backed by
//! [`elysian_cuda_vk_core::state::AddressTable`]: arena reuse, block splitting,
//! adjacent free-block coalescing, and empty-cache reclamation.

use elysian_cuda_vk_core::state::{
    AddressTable, DEFAULT_DEVICE_VA_BASE, align_up_checked, ranges_overlap,
};

use crate::ConformanceError;

/// Alignment granularity applied to every caching-allocator block (512 bytes).
pub const ALLOC_ALIGN_BYTES: u64 = 512;
/// Allocations strictly below or equal to 1 MiB use the small-block pool.
pub const SMALL_POOL_THRESHOLD_BYTES: u64 = 1024 * 1024;
/// Default segment size for small-pool backing arenas (2 MiB).
pub const SMALL_SEGMENT_BYTES: u64 = 2 * 1024 * 1024;
/// Default segment granularity for large-pool backing arenas (16 MiB, power of two).
pub const LARGE_SEGMENT_GRANULARITY_BYTES: u64 = 16 * 1024 * 1024;
/// Maximum number of arena segments managed concurrently by one model instance.
pub const MAX_ARENA_SEGMENTS: usize = 64;

/// Pool classification matching PyTorch's small vs large caching pools.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PoolClass {
    /// Allocations up to [`SMALL_POOL_THRESHOLD_BYTES`].
    Small,
    /// Allocations strictly larger than [`SMALL_POOL_THRESHOLD_BYTES`].
    Large,
}

impl PoolClass {
    /// Classifies an aligned allocation size into its target caching pool.
    #[must_use]
    pub const fn classify(aligned_size: u64) -> Self {
        if aligned_size <= SMALL_POOL_THRESHOLD_BYTES {
            Self::Small
        } else {
            Self::Large
        }
    }
}

/// Snapshot of allocator reuse, fragmentation, and memory-accounting metrics.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct AllocatorStats {
    /// Currently allocated (live) bytes across all segments.
    pub live_bytes: u64,
    /// Total bytes reserved from the underlying [`AddressTable`].
    pub reserved_bytes: u64,
    /// High-water mark of `live_bytes`.
    pub peak_live_bytes: u64,
    /// Number of currently live arena segments.
    pub active_segments: usize,
    /// Total number of allocation requests served.
    pub alloc_count: u64,
    /// Total number of free operations completed.
    pub free_count: u64,
    /// Allocations satisfied by reusing a previously freed block.
    pub reuse_count: u64,
    /// Number of times an oversized free block was split.
    pub split_count: u64,
    /// Number of adjacent free-block merges performed on free.
    pub coalesce_count: u64,
    /// Number of fully-free segments released via `empty_cache`.
    pub reclaimed_segments: u64,
}

/// Rounds `size` up to [`ALLOC_ALIGN_BYTES`], returning `None` for zero or overflow.
#[must_use]
pub const fn round_up_block_size(size: u64) -> Option<u64> {
    if size == 0 {
        return None;
    }
    align_up_checked(size, ALLOC_ALIGN_BYTES)
}

/// Returns `true` iff two contiguous blocks `[a_off, a_off + a_len)` and
/// `[b_off, ...)` are directly adjacent without overflow or gap.
#[must_use]
pub const fn can_coalesce_pair(a_off: u64, a_len: u64, b_off: u64) -> bool {
    if a_len == 0 {
        return false;
    }
    match a_off.checked_add(a_len) {
        Some(end) => end == b_off,
        None => false,
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Block {
    offset: u64,
    size: u64,
    allocated: bool,
    stream_id: u64,
    used_before: bool,
}

#[derive(Clone, Debug)]
struct Segment {
    base_ptr: u64,
    size: u64,
    pool: PoolClass,
    stream_id: u64,
    /// Blocks sorted strictly by ascending `offset`, partitioning `[0, size)`.
    blocks: Vec<Block>,
}

impl Segment {
    fn is_all_free(&self) -> bool {
        self.blocks.iter().all(|b| !b.allocated)
    }

    fn invariants_hold(&self) -> bool {
        let mut cursor = 0u64;
        for b in &self.blocks {
            if b.size == 0 || b.offset != cursor {
                return false;
            }
            if ranges_overlap(0, cursor, b.offset, b.size) {
                return false;
            }
            let Some(next) = cursor.checked_add(b.size) else {
                return false;
            };
            cursor = next;
        }
        cursor == self.size
    }
}

/// Pure-safe caching allocator modeling PyTorch's stream-scoped arena reuse,
/// block splitting, coalescing, and `empty_cache` semantics.
#[derive(Clone, Debug)]
pub struct CachingAllocator {
    table: AddressTable,
    segments: Vec<Segment>,
    stats: AllocatorStats,
}

impl Default for CachingAllocator {
    fn default() -> Self {
        Self::new(DEFAULT_DEVICE_VA_BASE)
    }
}

impl CachingAllocator {
    /// Creates an empty caching allocator starting at virtual address `base_addr`.
    #[must_use]
    pub const fn new(base_addr: u64) -> Self {
        Self {
            table: AddressTable::new(base_addr),
            segments: Vec::new(),
            stats: AllocatorStats {
                live_bytes: 0,
                reserved_bytes: 0,
                peak_live_bytes: 0,
                active_segments: 0,
                alloc_count: 0,
                free_count: 0,
                reuse_count: 0,
                split_count: 0,
                coalesce_count: 0,
                reclaimed_segments: 0,
            },
        }
    }

    /// Returns a snapshot of allocator metrics.
    #[must_use]
    pub const fn stats(&self) -> AllocatorStats {
        self.stats
    }

    /// Allocates at least `size` bytes scoped to `stream_id`.
    ///
    /// Attempts best-fit reuse from an existing matching pool & stream segment
    /// before carving a new segment from [`AddressTable`]. Oversized free blocks
    /// are split cleanly into allocated and remainder halves.
    pub fn alloc_bytes(&mut self, size: u64, stream_id: u64) -> Result<u64, ConformanceError> {
        let aligned = round_up_block_size(size).ok_or(ConformanceError::InvalidAllocation {
            reason: "allocation size must be non-zero and fit aligned u64",
        })?;
        let pool = PoolClass::classify(aligned);

        if let Some((seg_idx, blk_idx)) = self.find_best_fit(pool, stream_id, aligned) {
            let ptr = self.claim_block(seg_idx, blk_idx, aligned, stream_id, true)?;
            return Ok(ptr);
        }

        if self.segments.len() >= MAX_ARENA_SEGMENTS {
            return Err(ConformanceError::ArenaExhausted {
                reason: "reached MAX_ARENA_SEGMENTS",
            });
        }

        let seg_size = Self::segment_size_for(pool, aligned)?;
        let alloc = self
            .table
            .alloc_aligned(seg_size, ALLOC_ALIGN_BYTES)
            .map_err(|_| ConformanceError::ArenaExhausted {
                reason: "backing AddressTable rejected segment allocation",
            })?;

        self.segments.push(Segment {
            base_ptr: alloc.base_ptr,
            size: alloc.size,
            pool,
            stream_id,
            blocks: vec![Block {
                offset: 0,
                size: alloc.size,
                allocated: false,
                stream_id,
                used_before: false,
            }],
        });
        self.stats.reserved_bytes = self.stats.reserved_bytes.saturating_add(alloc.size);
        self.stats.active_segments = self.segments.len();

        let seg_idx = self.segments.len() - 1;
        self.claim_block(seg_idx, 0, aligned, stream_id, false)
    }

    /// Frees a live device pointer, coalescing with adjacent free blocks in the
    /// same segment. Rejects unknown or double-freed pointers.
    pub fn free_block(&mut self, ptr: u64) -> Result<(), ConformanceError> {
        let Some((seg_idx, blk_idx)) = self.locate_live_block(ptr) else {
            return Err(ConformanceError::InvalidPointer { ptr });
        };

        let seg = &mut self.segments[seg_idx];
        let freed_size = seg.blocks[blk_idx].size;
        seg.blocks[blk_idx].allocated = false;
        self.stats.live_bytes = self.stats.live_bytes.saturating_sub(freed_size);
        self.stats.free_count = self.stats.free_count.saturating_add(1);

        // Coalesce with right neighbor first so `blk_idx` remains valid.
        if blk_idx + 1 < seg.blocks.len() && !seg.blocks[blk_idx + 1].allocated {
            let left = seg.blocks[blk_idx];
            let right = seg.blocks[blk_idx + 1];
            if can_coalesce_pair(left.offset, left.size, right.offset) {
                seg.blocks[blk_idx].size = left.size.saturating_add(right.size);
                seg.blocks[blk_idx].used_before = left.used_before || right.used_before;
                seg.blocks.remove(blk_idx + 1);
                self.stats.coalesce_count = self.stats.coalesce_count.saturating_add(1);
            }
        }

        // Coalesce with left neighbor.
        if blk_idx > 0 && !seg.blocks[blk_idx - 1].allocated {
            let left = seg.blocks[blk_idx - 1];
            let right = seg.blocks[blk_idx];
            if can_coalesce_pair(left.offset, left.size, right.offset) {
                seg.blocks[blk_idx - 1].size = left.size.saturating_add(right.size);
                seg.blocks[blk_idx - 1].used_before = left.used_before || right.used_before;
                seg.blocks.remove(blk_idx);
                self.stats.coalesce_count = self.stats.coalesce_count.saturating_add(1);
            }
        }

        Ok(())
    }

    /// Releases every completely free segment back to the backing [`AddressTable`].
    pub fn empty_cache(&mut self) -> Result<usize, ConformanceError> {
        let mut reclaimed = 0usize;
        let mut i = 0usize;
        while i < self.segments.len() {
            if self.segments[i].is_all_free() {
                let seg = self.segments.remove(i);
                self.table
                    .free(seg.base_ptr)
                    .map_err(|_| ConformanceError::ArenaExhausted {
                        reason: "failed to free segment from AddressTable",
                    })?;
                self.stats.reserved_bytes = self.stats.reserved_bytes.saturating_sub(seg.size);
                self.stats.reclaimed_segments = self.stats.reclaimed_segments.saturating_add(1);
                reclaimed += 1;
            } else {
                i += 1;
            }
        }
        self.stats.active_segments = self.segments.len();
        Ok(reclaimed)
    }

    /// Verifies structural and accounting invariants across all segments and the
    /// backing [`AddressTable`].
    #[must_use]
    pub fn invariants_hold(&self) -> bool {
        if !self.table.invariants_hold() {
            return false;
        }
        if self.stats.live_bytes > self.stats.reserved_bytes {
            return false;
        }
        if self.stats.live_bytes > self.stats.peak_live_bytes {
            return false;
        }
        if self.stats.active_segments != self.segments.len() {
            return false;
        }

        let mut live_sum = 0u64;
        let mut reserved_sum = 0u64;
        for (i, seg) in self.segments.iter().enumerate() {
            if !seg.invariants_hold() {
                return false;
            }
            if self.table.get(seg.base_ptr).is_none() {
                return false;
            }
            for other in &self.segments[..i] {
                if ranges_overlap(other.base_ptr, other.size, seg.base_ptr, seg.size) {
                    return false;
                }
            }
            reserved_sum = match reserved_sum.checked_add(seg.size) {
                Some(v) => v,
                None => return false,
            };
            for b in &seg.blocks {
                if b.allocated {
                    live_sum = match live_sum.checked_add(b.size) {
                        Some(v) => v,
                        None => return false,
                    };
                }
            }
        }

        live_sum == self.stats.live_bytes && reserved_sum == self.stats.reserved_bytes
    }

    fn segment_size_for(pool: PoolClass, aligned: u64) -> Result<u64, ConformanceError> {
        let size = match pool {
            PoolClass::Small => SMALL_SEGMENT_BYTES,
            PoolClass::Large => align_up_checked(aligned, LARGE_SEGMENT_GRANULARITY_BYTES).ok_or(
                ConformanceError::InvalidAllocation {
                    reason: "large segment size overflow",
                },
            )?,
        };
        Ok(size)
    }

    fn find_best_fit(
        &self,
        pool: PoolClass,
        stream_id: u64,
        needed: u64,
    ) -> Option<(usize, usize)> {
        let mut best: Option<(usize, usize, u64)> = None;
        for (si, seg) in self.segments.iter().enumerate() {
            if seg.pool != pool || seg.stream_id != stream_id {
                continue;
            }
            for (bi, blk) in seg.blocks.iter().enumerate() {
                if blk.allocated || blk.size < needed {
                    continue;
                }
                match best {
                    None => best = Some((si, bi, blk.size)),
                    Some((_, _, best_size)) if blk.size < best_size => {
                        best = Some((si, bi, blk.size));
                    }
                    _ => {}
                }
            }
        }
        best.map(|(si, bi, _)| (si, bi))
    }

    fn locate_live_block(&self, ptr: u64) -> Option<(usize, usize)> {
        for (si, seg) in self.segments.iter().enumerate() {
            if ptr < seg.base_ptr {
                continue;
            }
            let rel = ptr - seg.base_ptr;
            if rel >= seg.size {
                continue;
            }
            for (bi, blk) in seg.blocks.iter().enumerate() {
                if blk.allocated && blk.offset == rel {
                    return Some((si, bi));
                }
            }
        }
        None
    }

    fn claim_block(
        &mut self,
        seg_idx: usize,
        blk_idx: usize,
        aligned: u64,
        stream_id: u64,
        reused_segment: bool,
    ) -> Result<u64, ConformanceError> {
        let seg = &mut self.segments[seg_idx];
        let blk = seg.blocks[blk_idx];
        let ptr = seg
            .base_ptr
            .checked_add(blk.offset)
            .ok_or(ConformanceError::ArenaExhausted {
                reason: "block pointer overflow",
            })?;
        let remainder = blk.size.saturating_sub(aligned);
        let was_reused = reused_segment && blk.used_before;

        seg.blocks[blk_idx] = Block {
            offset: blk.offset,
            size: aligned,
            allocated: true,
            stream_id,
            used_before: true,
        };
        if remainder > 0 {
            seg.blocks.insert(
                blk_idx + 1,
                Block {
                    offset: blk.offset.saturating_add(aligned),
                    size: remainder,
                    allocated: false,
                    stream_id,
                    used_before: false,
                },
            );
            self.stats.split_count = self.stats.split_count.saturating_add(1);
        }

        self.stats.live_bytes = self.stats.live_bytes.saturating_add(aligned);
        if self.stats.live_bytes > self.stats.peak_live_bytes {
            self.stats.peak_live_bytes = self.stats.live_bytes;
        }
        self.stats.alloc_count = self.stats.alloc_count.saturating_add(1);
        if was_reused {
            self.stats.reuse_count = self.stats.reuse_count.saturating_add(1);
        }
        Ok(ptr)
    }
}

#[cfg(all(test, not(loom)))]
mod tests {
    use super::*;

    #[test]
    fn split_reuse_coalesce_and_empty_cache() {
        let mut alloc = CachingAllocator::default();
        assert!(alloc.alloc_bytes(0, 0).is_err());

        let p1 = alloc.alloc_bytes(100, 1).unwrap();
        let p2 = alloc.alloc_bytes(1000, 1).unwrap();
        assert_eq!(p1 % ALLOC_ALIGN_BYTES, 0);
        assert_eq!(p2 % ALLOC_ALIGN_BYTES, 0);
        assert_ne!(p1, p2);
        assert!(alloc.invariants_hold());

        // Double-free and unknown pointers fail closed.
        alloc.free_block(p1).unwrap();
        assert!(alloc.free_block(p1).is_err());
        assert!(alloc.free_block(0xDEAD_BEEF).is_err());

        // Reusing freed block increments reuse_count and returns the same base.
        let p1_reused = alloc.alloc_bytes(512, 1).unwrap();
        assert_eq!(p1_reused, p1);
        assert_eq!(alloc.stats().reuse_count, 1);

        // Coalescing frees both adjacent blocks into the full segment.
        alloc.free_block(p1_reused).unwrap();
        alloc.free_block(p2).unwrap();
        assert!(alloc.stats().coalesce_count >= 2);
        assert_eq!(alloc.stats().live_bytes, 0);
        assert!(alloc.invariants_hold());

        // empty_cache releases the fully free segment back to AddressTable.
        let reclaimed = alloc.empty_cache().unwrap();
        assert_eq!(reclaimed, 1);
        assert_eq!(alloc.stats().reserved_bytes, 0);
        assert_eq!(alloc.stats().active_segments, 0);
        assert!(alloc.invariants_hold());
    }

    #[test]
    fn stream_isolation_and_large_pool_separation() {
        let mut alloc = CachingAllocator::default();
        let s1 = alloc.alloc_bytes(1024, 1).unwrap();
        let s2 = alloc.alloc_bytes(1024, 2).unwrap();
        let large = alloc
            .alloc_bytes(SMALL_POOL_THRESHOLD_BYTES + 1, 1)
            .unwrap();

        assert_eq!(alloc.stats().active_segments, 3);
        assert!(alloc.invariants_hold());

        alloc.free_block(s1).unwrap();
        assert_eq!(alloc.empty_cache().unwrap(), 1);
        assert_eq!(alloc.stats().active_segments, 2);

        alloc.free_block(s2).unwrap();
        alloc.free_block(large).unwrap();
        assert_eq!(alloc.empty_cache().unwrap(), 2);
        assert!(alloc.invariants_hold());
    }
}
