//! Pure-safe `ElyMalloc` allocator hook contract for `elysian-relibc`.
//!
//! Provides a trait boundary for binding the real `ElyMalloc` (`MI_SECURE`)
//! allocator alongside a zero-`alloc` deterministic reference implementation
//! (`TrackingArena`) for offline CI, Miri strict-provenance, and Kani checks.

/// Maximum tracked allocations in the offline reference arena.
pub const MAX_ARENA_SLOTS: usize = 32;
/// Default maximum single allocation for the kernel `ElyMalloc` profile (64 MiB).
pub const KERNEL_MAX_SINGLE_ALLOC: usize = 64 * 1024 * 1024;
/// Default maximum single allocation for the userspace `ElyMalloc` profile (1 GiB).
pub const USERSPACE_MAX_SINGLE_ALLOC: usize = 1024 * 1024 * 1024;
/// Default minimum alignment for the kernel `ElyMalloc` profile (16 bytes).
pub const KERNEL_MIN_ALIGN: usize = 16;
/// Default minimum alignment for the userspace `ElyMalloc` profile (16 bytes).
pub const USERSPACE_MIN_ALIGN: usize = 16;

/// Target execution domain specializing `ElyMalloc` policy defaults.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AllocProfile {
    /// Non-sleeping kernel heap specialization (`zero_on_free = true`).
    Kernel,
    /// Userspace `relibc` heap specialization (`can_sleep = true`).
    Userspace,
}

/// Specialization policy governing how `elysian-relibc` drives an `ElyMalloc` backend.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ElyMallocPolicy {
    /// Kernel or userspace specialization domain.
    pub profile: AllocProfile,
    /// Whether freed blocks must be zero-wiped before reuse.
    pub zero_on_free: bool,
    /// Whether the backend is permitted to sleep/block during page refill.
    pub can_sleep: bool,
    /// Hard upper bound on any single allocation request in bytes (`> 0`).
    pub max_single_alloc: usize,
    /// Minimum alignment enforced on every request (non-zero power of 2).
    pub min_align: usize,
    /// Target FIFO quarantine ring depth for delayed reuse / UAF hardening.
    pub quarantine_depth: usize,
    /// Whether guard canaries are enabled on allocated blocks.
    pub canary_enabled: bool,
}

impl ElyMallocPolicy {
    /// Default non-sleeping kernel specialization policy (`zero_on_free = true`).
    #[must_use]
    pub const fn kernel_default() -> Self {
        Self {
            profile: AllocProfile::Kernel,
            zero_on_free: true,
            can_sleep: false,
            max_single_alloc: KERNEL_MAX_SINGLE_ALLOC,
            min_align: KERNEL_MIN_ALIGN,
            quarantine_depth: 8,
            canary_enabled: true,
        }
    }

    /// Default userspace `relibc` specialization policy (`can_sleep = true`).
    #[must_use]
    pub const fn userspace_default() -> Self {
        Self {
            profile: AllocProfile::Userspace,
            zero_on_free: false,
            can_sleep: true,
            max_single_alloc: USERSPACE_MAX_SINGLE_ALLOC,
            min_align: USERSPACE_MIN_ALIGN,
            quarantine_depth: 4,
            canary_enabled: true,
        }
    }

    /// Returns the default policy for `profile`.
    #[must_use]
    pub const fn for_profile(profile: AllocProfile) -> Self {
        match profile {
            AllocProfile::Kernel => Self::kernel_default(),
            AllocProfile::Userspace => Self::userspace_default(),
        }
    }

    /// Validates internal policy invariants (`max_single_alloc > 0`, power-of-2
    /// `min_align`, and non-sleeping kernel invariant).
    pub const fn validate(&self) -> Result<(), AllocError> {
        if self.max_single_alloc == 0 || self.min_align == 0 || !self.min_align.is_power_of_two() {
            return Err(AllocError::InvalidLayout);
        }
        if matches!(self.profile, AllocProfile::Kernel) && self.can_sleep {
            return Err(AllocError::PolicyViolation);
        }
        Ok(())
    }

    /// Normalizes a caller request against `min_align` and `max_single_alloc`.
    pub const fn enforce(&self, size: usize, align: usize) -> Result<AllocRequest, AllocError> {
        if let Err(e) = self.validate() {
            return Err(e);
        }
        if size == 0 || align == 0 || !align.is_power_of_two() {
            return Err(AllocError::InvalidLayout);
        }
        if size > self.max_single_alloc {
            return Err(AllocError::PolicyViolation);
        }
        let eff_align = if align < self.min_align {
            self.min_align
        } else {
            align
        };
        AllocRequest::new(size, eff_align)
    }
}

/// Runtime accounting metrics observed by [`RelibcAllocator`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ElyMallocStats {
    /// Successful `malloc` calls.
    pub alloc_calls: u64,
    /// Successful `calloc` calls.
    pub calloc_calls: u64,
    /// Successful `realloc` calls.
    pub realloc_calls: u64,
    /// Successful `free` calls.
    pub free_calls: u64,
    /// Requests rejected by layout, overflow, policy, or backend errors.
    pub rejected_calls: u64,
    /// Freed blocks placed into the quarantine ring.
    pub quarantine_hits: u64,
    /// Freed blocks accounted as zero-wiped before reuse (`zero_on_free`).
    pub zeroed_frees: u64,
    /// Currently live bytes (excluding quarantined blocks).
    pub live_bytes: usize,
    /// Peak live bytes observed since construction.
    pub peak_bytes: usize,
    /// Bytes currently retained in the quarantine ring.
    pub quarantined_bytes: usize,
}

/// Allocator error mapped to POSIX `errno`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AllocError {
    /// Zero size, non-power-of-2 alignment, or invalid handle.
    InvalidLayout,
    /// Size + alignment arithmetic overflowed `usize`.
    Overflow,
    /// Request violated the active [`ElyMallocPolicy`] (e.g., exceeded `max_single_alloc`).
    PolicyViolation,
    /// Backing arena capacity exhausted (`ENOMEM`).
    OutOfMemory,
    /// Attempted double-free, quarantined re-free, or mismatched handle on `dealloc`.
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

/// Computes an overflow-safe `calloc(nmemb, size)` layout with minimum alignment `align`.
pub const fn calloc_layout(
    nmemb: usize,
    size: usize,
    align: usize,
) -> Result<AllocRequest, AllocError> {
    let Some(total) = nmemb.checked_mul(size) else {
        return Err(AllocError::Overflow);
    };
    AllocRequest::new(total, align)
}

/// Checked alignment rounding (`None` on overflow or non-power-of-2 `align`).
#[inline]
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

/// Policy-enforcing `elysian-relibc` allocator facade over any [`ElyMallocHooks`] backend.
///
/// Enforces [`ElyMallocPolicy`] (`max_single_alloc`, `min_align`, kernel
/// non-sleeping invariant), overflow-safe `calloc`/`realloc`, `zero_on_free`
/// tracking, and a fixed-size FIFO quarantine ring of up to `Q` handles to
/// delay reuse and catch double-free / premature-reuse bugs.
#[derive(Debug)]
pub struct RelibcAllocator<B: ElyMallocHooks, const Q: usize> {
    backend: B,
    policy: ElyMallocPolicy,
    stats: ElyMallocStats,
    quarantine: [Option<AllocHandle>; Q],
    q_head: usize,
    q_len: usize,
}

impl<B: ElyMallocHooks, const Q: usize> RelibcAllocator<B, Q> {
    /// Creates a new policy-checked allocator facade over `backend`.
    pub fn new(backend: B, policy: ElyMallocPolicy) -> Result<Self, AllocError> {
        policy.validate()?;
        Ok(Self {
            backend,
            policy,
            stats: ElyMallocStats {
                alloc_calls: 0,
                calloc_calls: 0,
                realloc_calls: 0,
                free_calls: 0,
                rejected_calls: 0,
                quarantine_hits: 0,
                zeroed_frees: 0,
                live_bytes: 0,
                peak_bytes: 0,
                quarantined_bytes: 0,
            },
            quarantine: [None; Q],
            q_head: 0,
            q_len: 0,
        })
    }

    /// Returns the active specialization policy.
    #[must_use]
    pub const fn policy(&self) -> ElyMallocPolicy {
        self.policy
    }

    /// Returns a snapshot of allocator accounting metrics.
    #[must_use]
    pub const fn stats(&self) -> ElyMallocStats {
        self.stats
    }

    /// Borrows the underlying backend.
    #[must_use]
    pub const fn backend(&self) -> &B {
        &self.backend
    }

    /// Returns `true` if no live bytes and no quarantined bytes remain.
    #[must_use]
    pub fn is_leak_free(&self) -> bool {
        self.stats.live_bytes == 0
            && self.stats.quarantined_bytes == 0
            && self.backend.live_bytes() == 0
    }

    /// Policy-checked `malloc(size, align)`.
    pub fn malloc(&mut self, size: usize, align: usize) -> Result<AllocHandle, AllocError> {
        let req = match self.policy.enforce(size, align) {
            Ok(r) => r,
            Err(e) => {
                self.stats.rejected_calls += 1;
                return Err(e);
            }
        };
        match self.backend.alloc(req) {
            Ok(handle) => {
                self.stats.alloc_calls += 1;
                self.record_live_add(handle.size)?;
                Ok(handle)
            }
            Err(e) => {
                self.stats.rejected_calls += 1;
                Err(e)
            }
        }
    }

    /// Overflow-safe, policy-checked `calloc(nmemb, size, align)`.
    pub fn calloc(
        &mut self,
        nmemb: usize,
        size: usize,
        align: usize,
    ) -> Result<AllocHandle, AllocError> {
        let base_req = match calloc_layout(nmemb, size, align) {
            Ok(r) => r,
            Err(e) => {
                self.stats.rejected_calls += 1;
                return Err(e);
            }
        };
        let req = match self.policy.enforce(base_req.size, base_req.align) {
            Ok(r) => r,
            Err(e) => {
                self.stats.rejected_calls += 1;
                return Err(e);
            }
        };
        match self.backend.alloc(req) {
            Ok(handle) => {
                self.stats.calloc_calls += 1;
                self.record_live_add(handle.size)?;
                Ok(handle)
            }
            Err(e) => {
                self.stats.rejected_calls += 1;
                Err(e)
            }
        }
    }

    /// Policy-checked `realloc(handle, new_size, align)`.
    ///
    /// Allocates the replacement block before releasing `old`, preserving `old`
    /// untouched if the new allocation fails.
    pub fn realloc(
        &mut self,
        old: AllocHandle,
        new_size: usize,
        align: usize,
    ) -> Result<AllocHandle, AllocError> {
        if self.is_quarantined(old) {
            self.stats.rejected_calls += 1;
            return Err(AllocError::InvalidFree);
        }
        let req = match self.policy.enforce(new_size, align) {
            Ok(r) => r,
            Err(e) => {
                self.stats.rejected_calls += 1;
                return Err(e);
            }
        };
        let next = match self.backend.alloc(req) {
            Ok(h) => h,
            Err(e) => {
                self.stats.rejected_calls += 1;
                return Err(e);
            }
        };
        self.record_live_add(next.size)?;
        if let Err(e) = self.free(old) {
            // Roll back the newly allocated block if releasing `old` failed.
            let _ = self.backend.dealloc(next);
            self.stats.live_bytes = self.stats.live_bytes.saturating_sub(next.size);
            self.stats.rejected_calls += 1;
            return Err(e);
        }
        self.stats.realloc_calls += 1;
        Ok(next)
    }

    /// Releases `handle`, routing it through the FIFO quarantine ring when enabled.
    pub fn free(&mut self, handle: AllocHandle) -> Result<(), AllocError> {
        if self.is_quarantined(handle) {
            self.stats.rejected_calls += 1;
            return Err(AllocError::InvalidFree);
        }
        let eff_depth = if self.policy.quarantine_depth < Q {
            self.policy.quarantine_depth
        } else {
            Q
        };
        if eff_depth == 0 {
            if let Err(e) = self.backend.dealloc(handle) {
                self.stats.rejected_calls += 1;
                return Err(e);
            }
            self.stats.free_calls += 1;
            self.stats.live_bytes = self.stats.live_bytes.saturating_sub(handle.size);
            if self.policy.zero_on_free {
                self.stats.zeroed_frees += 1;
            }
            return Ok(());
        }

        if self.q_len == eff_depth {
            let Some(evicted) = self.quarantine[self.q_head].take() else {
                return Err(AllocError::InvalidFree);
            };
            self.backend.dealloc(evicted)?;
            self.stats.quarantined_bytes =
                self.stats.quarantined_bytes.saturating_sub(evicted.size);
            self.q_head = ring_inc(self.q_head, Q);
            self.q_len -= 1;
        }
        let insert_idx = ring_add(self.q_head, self.q_len, Q);
        self.quarantine[insert_idx] = Some(handle);
        self.q_len += 1;
        self.stats.free_calls += 1;
        self.stats.quarantine_hits += 1;
        self.stats.live_bytes = self.stats.live_bytes.saturating_sub(handle.size);
        self.stats.quarantined_bytes = self.stats.quarantined_bytes.saturating_add(handle.size);
        if self.policy.zero_on_free {
            self.stats.zeroed_frees += 1;
        }
        Ok(())
    }

    /// Flushes all quarantined handles back to the underlying backend.
    pub fn drain_quarantine(&mut self) -> Result<usize, AllocError> {
        let mut drained = 0usize;
        while self.q_len > 0 {
            let Some(h) = self.quarantine[self.q_head].take() else {
                return Err(AllocError::InvalidFree);
            };
            self.backend.dealloc(h)?;
            self.stats.quarantined_bytes = self.stats.quarantined_bytes.saturating_sub(h.size);
            self.q_head = ring_inc(self.q_head, Q);
            self.q_len -= 1;
            drained += 1;
        }
        Ok(drained)
    }

    fn is_quarantined(&self, handle: AllocHandle) -> bool {
        let mut idx = self.q_head;
        let mut i = 0usize;
        while i < self.q_len {
            if let Some(q) = self.quarantine[idx]
                && q.slot == handle.slot
                && q.offset == handle.offset
                && q.size == handle.size
            {
                return true;
            }
            idx = ring_inc(idx, Q);
            i += 1;
        }
        false
    }

    fn record_live_add(&mut self, bytes: usize) -> Result<(), AllocError> {
        let next = self
            .stats
            .live_bytes
            .checked_add(bytes)
            .ok_or(AllocError::Overflow)?;
        self.stats.live_bytes = next;
        if next > self.stats.peak_bytes {
            self.stats.peak_bytes = next;
        }
        Ok(())
    }
}

#[inline]
pub(crate) const fn ring_inc(idx: usize, cap: usize) -> usize {
    let next = idx + 1;
    if next == cap { 0 } else { next }
}

#[inline]
pub(crate) const fn ring_add(base: usize, offset: usize, cap: usize) -> usize {
    let sum = base + offset;
    if sum >= cap { sum - cap } else { sum }
}

/// Zero-wipes a slice in `#![no_std]` safe Rust with an optimization barrier
/// so compilers cannot elide clearing before `ElyMalloc` block release/reuse.
pub fn zero_wipe_bytes(buf: &mut [u8]) {
    buf.fill(0);
    core::hint::black_box(buf);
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

    #[test]
    fn kernel_and_userspace_policies_enforce_invariants_and_quarantine() {
        let kp = ElyMallocPolicy::kernel_default();
        assert_eq!(kp.profile, AllocProfile::Kernel);
        assert!(kp.zero_on_free);
        assert!(!kp.can_sleep);
        assert_eq!(kp.validate(), Ok(()));

        let mut bad_kp = kp;
        bad_kp.can_sleep = true;
        assert_eq!(bad_kp.validate(), Err(AllocError::PolicyViolation));

        let up = ElyMallocPolicy::userspace_default();
        assert_eq!(up.profile, AllocProfile::Userspace);
        assert!(up.can_sleep);
        assert_eq!(up.validate(), Ok(()));

        let mut alloc = RelibcAllocator::<TrackingArena<512>, 2>::new(
            TrackingArena::<512>::new(),
            ElyMallocPolicy {
                quarantine_depth: 2,
                max_single_alloc: 128,
                ..ElyMallocPolicy::kernel_default()
            },
        )
        .unwrap();

        // Exceeding max_single_alloc rejected.
        assert_eq!(alloc.malloc(129, 16), Err(AllocError::PolicyViolation));
        // Overflowing calloc rejected.
        assert_eq!(alloc.calloc(usize::MAX, 2, 8), Err(AllocError::Overflow));

        // min_align bump from 1 to 16.
        let h1 = alloc.malloc(16, 1).unwrap();
        assert_eq!(h1.offset % 16, 0);
        let h2 = alloc.calloc(4, 8, 8).unwrap();
        assert_eq!(h2.size, 32);
        assert_eq!(h2.offset % 16, 0);

        // realloc grows into a new handle and quarantines the old one.
        let h3 = alloc.realloc(h1, 64, 16).unwrap();
        assert_eq!(alloc.free(h1), Err(AllocError::InvalidFree));
        assert_eq!(alloc.realloc(h1, 32, 16), Err(AllocError::InvalidFree));
        assert_eq!(alloc.stats().quarantine_hits, 1);
        assert_eq!(alloc.stats().zeroed_frees, 1);

        // Free h2 (quarantine full at 2) and h3 (evicts h1 to backend).
        alloc.free(h2).unwrap();
        alloc.free(h3).unwrap();
        assert_eq!(alloc.stats().quarantined_bytes, 96);
        assert_eq!(alloc.drain_quarantine().unwrap(), 2);
        assert!(alloc.is_leak_free());
    }
}
