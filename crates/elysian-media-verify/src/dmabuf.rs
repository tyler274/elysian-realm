//! Bounded DMA-BUF frame handle refcount pool with fail-closed leak audits.

use crate::MediaError;

/// Generational handle referencing a leased DMA-BUF frame slot.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FrameHandle {
    /// Slot index inside `DmaBufPool`.
    pub slot: u16,
    /// Generation counter preventing stale/use-after-free operations.
    pub generation: u32,
}

/// Report emitted when teardown finds leaked DMA-BUF handles or bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LeakReport {
    /// Number of slots still occupied at teardown.
    pub live_handles: usize,
    /// Sum of outstanding reference counts across all live slots.
    pub total_refs: u64,
    /// Sum of tracked bytes across all live slots.
    pub live_bytes: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Slot {
    in_use: bool,
    generation: u32,
    refcount: u32,
    bytes: u64,
}

impl Slot {
    const EMPTY: Self = Self {
        in_use: false,
        generation: 1,
        refcount: 0,
        bytes: 0,
    };
}

/// Fixed-capacity DMA-BUF handle pool tracking live slots, refcounts, and bytes.
#[derive(Debug, Clone)]
pub struct DmaBufPool<const CAP: usize> {
    slots: [Slot; CAP],
    live_handles: usize,
    total_refs: u64,
    live_bytes: u64,
    /// Cumulative number of allocations performed.
    pub alloc_count: u64,
    /// Cumulative number of full reclamations performed.
    pub free_count: u64,
}

impl<const CAP: usize> Default for DmaBufPool<CAP> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const CAP: usize> DmaBufPool<CAP> {
    /// Construct an empty handle pool.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            slots: [Slot::EMPTY; CAP],
            live_handles: 0,
            total_refs: 0,
            live_bytes: 0,
            alloc_count: 0,
            free_count: 0,
        }
    }

    /// Number of currently live slots (`0..=CAP`).
    #[must_use]
    pub const fn live_handles(&self) -> usize {
        self.live_handles
    }

    /// Total outstanding references across all live slots.
    #[must_use]
    pub const fn total_refs(&self) -> u64 {
        self.total_refs
    }

    /// Total tracked bytes across all live slots.
    #[must_use]
    pub const fn live_bytes(&self) -> u64 {
        self.live_bytes
    }

    /// Allocate a new DMA-BUF handle with `refcount = 1`.
    pub fn alloc(&mut self, bytes: u64) -> Result<FrameHandle, MediaError> {
        let mut i = 0;
        while i < CAP {
            if !self.slots[i].in_use {
                let next_bytes = self
                    .live_bytes
                    .checked_add(bytes)
                    .ok_or(MediaError::Overflow)?;
                self.slots[i].in_use = true;
                self.slots[i].refcount = 1;
                self.slots[i].bytes = bytes;
                self.live_handles += 1;
                self.total_refs = self.total_refs.saturating_add(1);
                self.live_bytes = next_bytes;
                self.alloc_count = self.alloc_count.saturating_add(1);
                let slot = u16::try_from(i).map_err(|_| MediaError::Overflow)?;
                return Ok(FrameHandle {
                    slot,
                    generation: self.slots[i].generation,
                });
            }
            i += 1;
        }
        Err(MediaError::Full)
    }

    /// Increment the reference count of an active handle.
    pub fn clone_ref(&mut self, handle: FrameHandle) -> Result<FrameHandle, MediaError> {
        let idx = usize::from(handle.slot);
        if idx >= CAP {
            return Err(MediaError::StaleOrInvalidHandle);
        }
        let slot = &mut self.slots[idx];
        if !slot.in_use || slot.generation != handle.generation || slot.refcount == 0 {
            return Err(MediaError::StaleOrInvalidHandle);
        }
        let next_rc = slot
            .refcount
            .checked_add(1)
            .ok_or(MediaError::RefCountOverflow)?;
        slot.refcount = next_rc;
        self.total_refs = self.total_refs.saturating_add(1);
        Ok(handle)
    }

    /// Drop one reference to `handle`; returns `true` when the slot is reclaimed.
    pub fn release_ref(&mut self, handle: FrameHandle) -> Result<bool, MediaError> {
        let idx = usize::from(handle.slot);
        if idx >= CAP {
            return Err(MediaError::StaleOrInvalidHandle);
        }
        let slot = &mut self.slots[idx];
        if !slot.in_use || slot.generation != handle.generation || slot.refcount == 0 {
            return Err(MediaError::StaleOrInvalidHandle);
        }
        slot.refcount -= 1;
        self.total_refs = self.total_refs.saturating_sub(1);
        if slot.refcount == 0 {
            slot.in_use = false;
            slot.generation = slot.generation.wrapping_add(1).max(1);
            let freed_bytes = slot.bytes;
            slot.bytes = 0;
            self.live_handles = self.live_handles.saturating_sub(1);
            self.live_bytes = self.live_bytes.saturating_sub(freed_bytes);
            self.free_count = self.free_count.saturating_add(1);
            return Ok(true);
        }
        Ok(false)
    }

    /// Force-reclaim every live slot (guaranteed teardown/fault rollback path).
    pub fn drain_all(&mut self) {
        let mut i = 0;
        while i < CAP {
            if self.slots[i].in_use {
                self.slots[i].in_use = false;
                self.slots[i].refcount = 0;
                self.slots[i].bytes = 0;
                self.slots[i].generation = self.slots[i].generation.wrapping_add(1).max(1);
                self.free_count = self.free_count.saturating_add(1);
            }
            i += 1;
        }
        self.live_handles = 0;
        self.total_refs = 0;
        self.live_bytes = 0;
    }

    /// Fail closed if any DMA-BUF handle, reference, or byte remains live.
    pub fn audit_clean_teardown(&self) -> Result<(), LeakReport> {
        if self.live_handles == 0 && self.total_refs == 0 && self.live_bytes == 0 {
            Ok(())
        } else {
            Err(LeakReport {
                live_handles: self.live_handles,
                total_refs: self.total_refs,
                live_bytes: self.live_bytes,
            })
        }
    }
}
