//! Bounded `MEM_WRITE_WATCH` coherent heap dirty-page tracking hooks.
//!
//! Tracks CPU-written pages within a DX12 upload or coherent heap so
//! `vkd3d-proton` uploads only modified pages over Vulkan memory barriers
//! without risking unbounded bitmaps or integer overflow.

use alloc::vec;
use alloc::vec::Vec;

use crate::Dx12RuntimeError;

/// Canonical virtual memory page size in bytes (4 KiB).
pub const PAGE_SIZE_BYTES: u64 = 4_096;
/// Maximum number of tracked 4 KiB pages per heap (64 MiB window per tracker).
pub const MAX_HEAP_PAGES: usize = 16_384;
/// Maximum number of dirty page indices drained in a single query call.
pub const MAX_DIRTY_BATCH: usize = 4_096;

/// Configuration describing a write-watched coherent heap region.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WriteWatchHeapConfig {
    /// Page-aligned virtual base address of the heap.
    pub base_addr: u64,
    /// Number of 4 KiB pages in the tracked region (`1..=MAX_HEAP_PAGES`).
    pub total_pages: usize,
}

/// Snapshot counters for write-watch activity.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct WriteWatchStats {
    /// Cumulative number of mark calls accepted.
    pub mark_calls: u64,
    /// Cumulative number of page indices returned by drain calls.
    pub drained_pages: u64,
    /// Current number of dirty pages recorded.
    pub dirty_pages: usize,
}

/// Pure-safe bitmap tracker for `MEM_WRITE_WATCH` coherent heap regions.
#[derive(Clone, Debug)]
pub struct WriteWatchTracker {
    config: WriteWatchHeapConfig,
    words: Vec<u64>,
    dirty_pages: usize,
    mark_calls: u64,
    drained_pages: u64,
}

/// Rounds a byte size up to a multiple of [`PAGE_SIZE_BYTES`].
pub const fn align_up_page(size: u64) -> Result<u64, Dx12RuntimeError> {
    let rem = size % PAGE_SIZE_BYTES;
    if rem == 0 {
        return Ok(size);
    }
    let add = PAGE_SIZE_BYTES - rem;
    match size.checked_add(add) {
        Some(aligned) => Ok(aligned),
        None => Err(Dx12RuntimeError::ArithmeticOverflow),
    }
}

/// Maps a byte range `[offset, offset + len)` onto a half-open page span `[start, end)`.
pub const fn range_to_page_span(
    base_addr: u64,
    offset: u64,
    len: u64,
    total_pages: usize,
) -> Result<(usize, usize), Dx12RuntimeError> {
    if total_pages == 0
        || total_pages > MAX_HEAP_PAGES
        || !base_addr.is_multiple_of(PAGE_SIZE_BYTES)
    {
        return Err(Dx12RuntimeError::InvalidHeapConfig);
    }
    if len == 0 {
        return Ok((0, 0));
    }
    let heap_bytes = (total_pages as u64) * PAGE_SIZE_BYTES;
    if base_addr.checked_add(heap_bytes).is_none() {
        return Err(Dx12RuntimeError::ArithmeticOverflow);
    }
    let end_byte = match offset.checked_add(len) {
        Some(v) => v,
        None => return Err(Dx12RuntimeError::InvalidHeapRange),
    };
    if end_byte > heap_bytes {
        return Err(Dx12RuntimeError::InvalidHeapRange);
    }
    let start_page = (offset / PAGE_SIZE_BYTES) as usize;
    let end_page = (end_byte.div_ceil(PAGE_SIZE_BYTES)) as usize;
    Ok((start_page, end_page))
}

impl WriteWatchTracker {
    /// Creates a new tracker after validating heap alignment and bounds.
    pub fn new(config: WriteWatchHeapConfig) -> Result<Self, Dx12RuntimeError> {
        if config.total_pages == 0
            || config.total_pages > MAX_HEAP_PAGES
            || !config.base_addr.is_multiple_of(PAGE_SIZE_BYTES)
        {
            return Err(Dx12RuntimeError::InvalidHeapConfig);
        }
        let heap_bytes = (config.total_pages as u64) * PAGE_SIZE_BYTES;
        if config.base_addr.checked_add(heap_bytes).is_none() {
            return Err(Dx12RuntimeError::ArithmeticOverflow);
        }
        let word_count = config.total_pages.div_ceil(64);
        Ok(Self {
            config,
            words: vec![0u64; word_count],
            dirty_pages: 0,
            mark_calls: 0,
            drained_pages: 0,
        })
    }

    /// Returns the heap configuration.
    pub const fn config(&self) -> WriteWatchHeapConfig {
        self.config
    }

    /// Returns current dirty page count.
    pub const fn dirty_page_count(&self) -> usize {
        self.dirty_pages
    }

    /// Returns cumulative tracker statistics.
    pub const fn stats(&self) -> WriteWatchStats {
        WriteWatchStats {
            mark_calls: self.mark_calls,
            drained_pages: self.drained_pages,
            dirty_pages: self.dirty_pages,
        }
    }

    /// Queries whether `page_idx` is currently marked dirty.
    pub fn is_page_dirty(&self, page_idx: usize) -> Result<bool, Dx12RuntimeError> {
        if page_idx >= self.config.total_pages {
            return Err(Dx12RuntimeError::InvalidHeapRange);
        }
        let word = self.words[page_idx / 64];
        Ok((word & (1u64 << (page_idx % 64))) != 0)
    }

    /// Marks every page intersecting `[offset, offset + len)` as dirty.
    pub fn mark_dirty_range(&mut self, offset: u64, len: u64) -> Result<usize, Dx12RuntimeError> {
        let (start, end) =
            range_to_page_span(self.config.base_addr, offset, len, self.config.total_pages)?;
        let mut newly_dirty = 0usize;
        for page in start..end {
            let word = &mut self.words[page / 64];
            let bit = 1u64 << (page % 64);
            if (*word & bit) == 0 {
                *word |= bit;
                self.dirty_pages += 1;
                newly_dirty += 1;
            }
        }
        self.mark_calls = self.mark_calls.saturating_add(1);
        Ok(newly_dirty)
    }

    /// Clears dirty bits for every page intersecting `[offset, offset + len)`.
    pub fn reset_range(&mut self, offset: u64, len: u64) -> Result<usize, Dx12RuntimeError> {
        let (start, end) =
            range_to_page_span(self.config.base_addr, offset, len, self.config.total_pages)?;
        let mut cleared = 0usize;
        for page in start..end {
            let word = &mut self.words[page / 64];
            let bit = 1u64 << (page % 64);
            if (*word & bit) != 0 {
                *word &= !bit;
                self.dirty_pages -= 1;
                cleared += 1;
            }
        }
        Ok(cleared)
    }

    /// Collects up to `max_pages` dirty page indices into `out_pages`.
    ///
    /// When `reset` is `true`, each returned page bit is cleared atomically
    /// with respect to this tracker instance.
    pub fn collect_dirty_pages(
        &mut self,
        out_pages: &mut Vec<usize>,
        max_pages: usize,
        reset: bool,
    ) -> Result<usize, Dx12RuntimeError> {
        if max_pages == 0 || max_pages > MAX_DIRTY_BATCH {
            return Err(Dx12RuntimeError::InvalidDirtyBatch);
        }
        let mut written = 0usize;
        for (word_idx, word) in self.words.iter_mut().enumerate() {
            if written >= max_pages {
                break;
            }
            let mut snapshot = *word;
            while snapshot != 0 && written < max_pages {
                let tz = snapshot.trailing_zeros() as usize;
                let page_idx = word_idx * 64 + tz;
                if page_idx >= self.config.total_pages {
                    break;
                }
                let bit = 1u64 << tz;
                snapshot &= !bit;
                out_pages.push(page_idx);
                written += 1;
                if reset {
                    *word &= !bit;
                    self.dirty_pages -= 1;
                }
            }
        }
        self.drained_pages = self.drained_pages.saturating_add(written as u64);
        Ok(written)
    }
}
