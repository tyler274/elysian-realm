//! Pure-safe `ElyMalloc` allocator hook contract for `elysian-relibc`.
//!
//! Provides a trait boundary for binding the real `ElyMalloc` (`MI_SECURE`)
//! allocator alongside a zero-`alloc` deterministic reference implementation
//! (`TrackingArena`) for offline CI, Miri strict-provenance, and Kani checks.

/// Maximum tracked allocations in the offline reference arena.
pub const MAX_ARENA_SLOTS: usize = 32;

/// Allocator error mapped to POSIX `errno`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AllocError {
    /// Zero size, non-power-of-2 alignment, or invalid handle.
    InvalidLayout,
    /// Size + alignment arithmetic overflowed `usize`.
    Overflow,
    /// Backing arena capacity exhausted (`ENOMEM`).
    OutOfMemory,
    /// Attempted double-free or mismatched size on `dealloc`.
    InvalidFree,
}

/// Validated allocation layout request (`size > 0`, `align` power of 2).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AllocRequest {
    /// Requested byte size (`> 0`).
    pub size: usize,
    /// Requested byte alignment (power of 2).
    pub align: usize,
}

impl AllocRequest {
    /// Validates and constructs an allocation request.
    pub const fn new(size: usize, align: usize) -> Result<Self, AllocError> {
        if size == 0 || align == 0 || !align.is_power_of_two() {
            return Err(AllocError::InvalidLayout);
        }
        if align_up_checked(size, align).is_none() {
            return Err(AllocError::Overflow);
        }
        Ok(Self { size, align })
    }
}

/// Checked alignment rounding (`None` on overflow or non-power-of-2 `align`).
#[must_use]
pub const fn align_up_checked(value: usize, align: usize) -> Option<usize> {
    if align == 0 || !align.is_power_of_two() {
        return None;
    }
    let mask = align - 1;
    let Some(added) = value.checked_add(mask) else {
        return None;
    };
    Some(added & !mask)
}

/// Opaque allocation descriptor returned by [`ElyMallocHooks`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AllocHandle {
    /// Monotonic slot identifier.
    pub slot: usize,
    /// Byte offset inside the backing arena (guaranteed aligned to `align`).
    pub offset: usize,
    /// Granted byte size.
    pub size: usize,
}

/// Safe `ElyMalloc` hook interface for `elysian-relibc` (`malloc`/`calloc`/`realloc`/`free`).
pub trait ElyMallocHooks {
    /// Allocates a block satisfying `req`.
    fn alloc(&mut self, req: AllocRequest) -> Result<AllocHandle, AllocError>;
    /// Releases a previously returned handle.
    fn dealloc(&mut self, handle: AllocHandle) -> Result<(), AllocError>;
    /// Returns live allocated byte count (used for zero-leak verification).
    fn live_bytes(&self) -> usize;
    /// Returns peak live byte count observed since initialization.
    fn peak_bytes(&self) -> usize;
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct ArenaSlot {
    active: bool,
    offset: usize,
    size: usize,
}

/// Deterministic zero-`unsafe` reference arena implementing [`ElyMallocHooks`].
#[derive(Debug)]
pub struct TrackingArena<const CAP: usize> {
    cursor: usize,
    live: usize,
    peak: usize,
    slots: [ArenaSlot; MAX_ARENA_SLOTS],
}

impl<const CAP: usize> Default for TrackingArena<CAP> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const CAP: usize> TrackingArena<CAP> {
    /// Creates an empty arena of `CAP` bytes.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            cursor: 0,
            live: 0,
            peak: 0,
            slots: [ArenaSlot {
                active: false,
                offset: 0,
                size: 0,
            }; MAX_ARENA_SLOTS],
        }
    }

    /// Returns `true` if every allocated handle has been cleanly released.
    #[must_use]
    pub const fn is_leak_free(&self) -> bool {
        self.live == 0
    }
}

impl<const CAP: usize> ElyMallocHooks for TrackingArena<CAP> {
    fn alloc(&mut self, req: AllocRequest) -> Result<AllocHandle, AllocError> {
        let aligned_off = align_up_checked(self.cursor, req.align).ok_or(AllocError::Overflow)?;
        let end = aligned_off
            .checked_add(req.size)
            .ok_or(AllocError::Overflow)?;
        if end > CAP {
            return Err(AllocError::OutOfMemory);
        }
        let mut slot_idx = None;
        for (i, s) in self.slots.iter().enumerate() {
            if !s.active {
                slot_idx = Some(i);
                break;
            }
        }
        let Some(slot) = slot_idx else {
            return Err(AllocError::OutOfMemory);
        };
        let next_live = self
            .live
            .checked_add(req.size)
            .ok_or(AllocError::Overflow)?;
        self.slots[slot] = ArenaSlot {
            active: true,
            offset: aligned_off,
            size: req.size,
        };
        self.cursor = end;
        self.live = next_live;
        if next_live > self.peak {
            self.peak = next_live;
        }
        Ok(AllocHandle {
            slot,
            offset: aligned_off,
            size: req.size,
        })
    }

    fn dealloc(&mut self, handle: AllocHandle) -> Result<(), AllocError> {
        let Some(slot) = self.slots.get_mut(handle.slot) else {
            return Err(AllocError::InvalidFree);
        };
        if !slot.active || slot.offset != handle.offset || slot.size != handle.size {
            return Err(AllocError::InvalidFree);
        }
        slot.active = false;
        self.live -= handle.size;
        Ok(())
    }

    fn live_bytes(&self) -> usize {
        self.live
    }

    fn peak_bytes(&self) -> usize {
        self.peak
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn arena_enforces_alignment_bounds_and_double_free() {
        let mut arena = TrackingArena::<256>::new();
        assert_eq!(AllocRequest::new(0, 8), Err(AllocError::InvalidLayout));
        assert_eq!(AllocRequest::new(8, 3), Err(AllocError::InvalidLayout));
        assert_eq!(align_up_checked(usize::MAX, 16), None);

        let a = arena.alloc(AllocRequest::new(13, 16).unwrap()).unwrap();
        assert_eq!(a.offset % 16, 0);
        let b = arena.alloc(AllocRequest::new(32, 64).unwrap()).unwrap();
        assert_eq!(b.offset % 64, 0);
        assert_eq!(arena.live_bytes(), 45);
        assert_eq!(arena.peak_bytes(), 45);

        arena.dealloc(a).unwrap();
        assert_eq!(arena.dealloc(a), Err(AllocError::InvalidFree));
        arena.dealloc(b).unwrap();
        assert!(arena.is_leak_free());
        assert_eq!(
            arena.alloc(AllocRequest::new(256, 8).unwrap()),
            Err(AllocError::OutOfMemory)
        );
    }
}
