//! Fixed-capacity bidirectional Translation Block (TB) lookup and invalidation
//! cache with a strict `W^X` state machine and single-word packed atomic epoch
//! reclamation (`DAB-285`).
//!
//! No `ReadWriteExec` state exists by construction: a slot is either writable
//! (`Compiling`), executable (`Executable`), or neither (`Empty`,
//! `Invalidating`, `Reclaimable`).

#[cfg(not(all(test, loom)))]
use core::sync::atomic::{AtomicU64, Ordering};
#[cfg(all(test, loom))]
use loom::sync::atomic::{AtomicU64, Ordering};

use crate::bt_planner::Arch;

/// Strict page permission descriptor with no simultaneous `W+X` constructor.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WxPerm {
    /// Page is writable (mutually exclusive with `executable`).
    pub writable: bool,
    /// Page is executable (mutually exclusive with `writable`).
    pub executable: bool,
}

impl WxPerm {
    /// Non-writable, non-executable (`PROT_NONE` / quiescent).
    pub const NONE: Self = Self {
        writable: false,
        executable: false,
    };
    /// Read-write, non-executable (`PROT_READ | PROT_WRITE`).
    pub const READ_WRITE: Self = Self {
        writable: true,
        executable: false,
    };
    /// Read-execute, non-writable (`PROT_READ | PROT_EXEC`).
    pub const READ_EXEC: Self = Self {
        writable: false,
        executable: true,
    };

    /// Returns `true` iff the `W^X` invariant holds (`!(W && X)`).
    #[inline]
    #[must_use]
    pub const fn satisfies_wx(self) -> bool {
        !(self.writable && self.executable)
    }
}

/// Lifecycle state of a single translation-block cache slot.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum TbState {
    /// Unused slot (`!W, !X`).
    Empty = 0,
    /// Code emission in progress (`W, !X`).
    Compiling = 1,
    /// Published immutable translated code (`!W, X`).
    Executable = 2,
    /// Shootdown in progress after self-modifying code or `munmap` (`!W, !X`).
    Invalidating = 3,
    /// I-cache/epoch drained; safe to recycle (`!W, !X`).
    Reclaimable = 4,
}

impl TbState {
    const fn from_bits(bits: u8) -> Self {
        match bits & 0x7 {
            1 => Self::Compiling,
            2 => Self::Executable,
            3 => Self::Invalidating,
            4 => Self::Reclaimable,
            _ => Self::Empty,
        }
    }

    /// Returns the strict `W^X` permission corresponding to `self`.
    #[inline]
    #[must_use]
    pub const fn wx_perm(self) -> WxPerm {
        match self {
            Self::Compiling => WxPerm::READ_WRITE,
            Self::Executable => WxPerm::READ_EXEC,
            Self::Empty | Self::Invalidating | Self::Reclaimable => WxPerm::NONE,
        }
    }
}

/// Returns `true` iff transitioning `from -> to` obeys strict `W^X` lifecycle rules.
#[inline]
#[must_use]
pub const fn can_transition_tb(from: TbState, to: TbState) -> bool {
    matches!(
        (from, to),
        (TbState::Empty | TbState::Reclaimable, TbState::Compiling)
            | (TbState::Compiling, TbState::Executable)
            | (TbState::Executable, TbState::Invalidating)
            | (TbState::Invalidating, TbState::Reclaimable)
    )
}

/// Errors produced by [`AtomicTbSlot`] and [`TbCache`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TbError {
    /// Guest and host architectures are identical.
    SameArchitecture,
    /// Requested state transition violates the `W^X` lifecycle graph.
    InvalidTransition {
        /// Observed slot state.
        from: TbState,
        /// Requested target state.
        to: TbState,
    },
    /// Supplied epoch does not match the slot's current generation (ABA/stale).
    EpochMismatch,
    /// Guest PC or code length is zero or overflows `u64`.
    InvalidRange,
    /// Fixed-capacity TB cache has no recyclable slot available.
    CacheFull,
    /// Slot index is out of bounds.
    SlotOutOfBounds,
}

const TB_STATE_MASK: u64 = 0x7;
const TB_EPOCH_SHIFT: u32 = 3;
const TB_MAX_EPOCH: u64 = (1u64 << 61) - 1;

#[inline]
const fn pack_tb_word(state: TbState, epoch: u64) -> u64 {
    ((epoch & TB_MAX_EPOCH) << TB_EPOCH_SHIFT) | (state as u64)
}

#[inline]
const fn unpack_tb_word(word: u64) -> (TbState, u64) {
    (
        TbState::from_bits((word & TB_STATE_MASK) as u8),
        word >> TB_EPOCH_SHIFT,
    )
}

/// Single-word lock-free `W^X` state + 61-bit epoch latch for one TB slot.
///
/// Packing both fields in one `AtomicU64` eliminates split-atomic publish races
/// between code emission, execution lookup, invalidation, and slot recycling.
pub struct AtomicTbSlot {
    word: AtomicU64,
}

impl Default for AtomicTbSlot {
    fn default() -> Self {
        Self::new()
    }
}

impl AtomicTbSlot {
    /// Creates an empty slot at epoch `0`.
    #[cfg(not(all(test, loom)))]
    #[must_use]
    pub const fn new() -> Self {
        Self {
            word: AtomicU64::new(0),
        }
    }

    /// Creates an empty slot at epoch `0` under Loom.
    #[cfg(all(test, loom))]
    #[must_use]
    pub fn new() -> Self {
        Self {
            word: AtomicU64::new(0),
        }
    }

    /// Reads a coherent `(TbState, epoch)` snapshot.
    #[inline]
    #[must_use]
    pub fn snapshot(&self) -> (TbState, u64) {
        unpack_tb_word(self.word.load(Ordering::Acquire))
    }

    /// Transitions `Empty | Reclaimable -> Compiling` and returns the new epoch.
    pub fn begin_compile(&self) -> Result<u64, TbError> {
        let mut cur = self.word.load(Ordering::Acquire);
        loop {
            let (st, ep) = unpack_tb_word(cur);
            if !can_transition_tb(st, TbState::Compiling) {
                return Err(TbError::InvalidTransition {
                    from: st,
                    to: TbState::Compiling,
                });
            }
            if ep >= TB_MAX_EPOCH {
                return Err(TbError::EpochMismatch);
            }
            let next_ep = ep + 1;
            let next = pack_tb_word(TbState::Compiling, next_ep);
            match self
                .word
                .compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Acquire)
            {
                Ok(_) => return Ok(next_ep),
                Err(obs) => cur = obs,
            }
        }
    }

    /// Publishes `Compiling -> Executable` only if `epoch` still matches.
    pub fn publish_executable(&self, expected_epoch: u64) -> Result<(), TbError> {
        let cur = pack_tb_word(TbState::Compiling, expected_epoch);
        let next = pack_tb_word(TbState::Executable, expected_epoch);
        match self
            .word
            .compare_exchange(cur, next, Ordering::AcqRel, Ordering::Acquire)
        {
            Ok(_) => Ok(()),
            Err(obs) => {
                let (st, ep) = unpack_tb_word(obs);
                if ep != expected_epoch {
                    Err(TbError::EpochMismatch)
                } else {
                    Err(TbError::InvalidTransition {
                        from: st,
                        to: TbState::Executable,
                    })
                }
            }
        }
    }

    /// Drops execute permission (`Executable -> Invalidating`) and bumps epoch.
    pub fn begin_invalidate(&self, expected_epoch: u64) -> Result<u64, TbError> {
        let cur = pack_tb_word(TbState::Executable, expected_epoch);
        if expected_epoch >= TB_MAX_EPOCH {
            return Err(TbError::EpochMismatch);
        }
        let next_ep = expected_epoch + 1;
        let next = pack_tb_word(TbState::Invalidating, next_ep);
        match self
            .word
            .compare_exchange(cur, next, Ordering::AcqRel, Ordering::Acquire)
        {
            Ok(_) => Ok(next_ep),
            Err(obs) => {
                let (st, ep) = unpack_tb_word(obs);
                if ep != expected_epoch {
                    Err(TbError::EpochMismatch)
                } else {
                    Err(TbError::InvalidTransition {
                        from: st,
                        to: TbState::Invalidating,
                    })
                }
            }
        }
    }

    /// Completes epoch/I-cache drain (`Invalidating -> Reclaimable`).
    pub fn finish_reclaim(&self, expected_epoch: u64) -> Result<(), TbError> {
        let cur = pack_tb_word(TbState::Invalidating, expected_epoch);
        let next = pack_tb_word(TbState::Reclaimable, expected_epoch);
        match self
            .word
            .compare_exchange(cur, next, Ordering::AcqRel, Ordering::Acquire)
        {
            Ok(_) => Ok(()),
            Err(obs) => {
                let (st, ep) = unpack_tb_word(obs);
                if ep != expected_epoch {
                    Err(TbError::EpochMismatch)
                } else {
                    Err(TbError::InvalidTransition {
                        from: st,
                        to: TbState::Reclaimable,
                    })
                }
            }
        }
    }
}

/// Metadata stored alongside each slot inside [`TbCache`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TbEntry {
    /// Guest architecture of the translated block.
    pub guest_arch: Arch,
    /// Host architecture of the emitted code.
    pub host_arch: Arch,
    /// Inclusive guest virtual start address.
    pub guest_pc: u64,
    /// Guest byte length covered by this block (`> 0`).
    pub guest_len: u64,
    /// Emitted host code start offset.
    pub host_pc: u64,
    /// Emitted host code byte length (`> 0`).
    pub host_len: u64,
    /// Epoch bound when published executable (ABA guard).
    pub epoch: u64,
}

impl TbEntry {
    const fn empty() -> Self {
        Self {
            guest_arch: Arch::X86_64,
            host_arch: Arch::Arm64,
            guest_pc: 0,
            guest_len: 0,
            host_pc: 0,
            host_len: 0,
            epoch: 0,
        }
    }

    /// Returns `true` when `[guest_pc, guest_pc + guest_len)` overlaps `[start, start + len)`.
    #[inline]
    #[must_use]
    pub const fn overlaps_guest_range(&self, start: u64, len: u64) -> bool {
        if self.guest_len == 0 || len == 0 {
            return false;
        }
        let Some(self_end) = self.guest_pc.checked_add(self.guest_len) else {
            return true;
        };
        let Some(other_end) = start.checked_add(len) else {
            return true;
        };
        self.guest_pc < other_end && start < self_end
    }
}

/// Fixed-capacity bidirectional TB cache with strict `W^X` and epoch checks.
pub struct TbCache<const N: usize> {
    slots: [AtomicTbSlot; N],
    entries: [TbEntry; N],
}

impl<const N: usize> Default for TbCache<N> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const N: usize> TbCache<N> {
    /// Creates an empty fixed-capacity TB cache.
    #[cfg(not(all(test, loom)))]
    #[must_use]
    pub const fn new() -> Self {
        Self {
            slots: [const { AtomicTbSlot::new() }; N],
            entries: [TbEntry::empty(); N],
        }
    }

    /// Creates an empty fixed-capacity TB cache under Loom.
    #[cfg(all(test, loom))]
    #[must_use]
    pub fn new() -> Self {
        Self {
            slots: core::array::from_fn(|_| AtomicTbSlot::new()),
            entries: [TbEntry::empty(); N],
        }
    }

    /// Claims a free or reclaimable slot, transitions it to `Compiling`, and
    /// returns `(slot_idx, epoch)`.
    pub fn reserve_compile(&mut self) -> Result<(usize, u64), TbError> {
        let mut i = 0;
        while i < N {
            let (st, _) = self.slots[i].snapshot();
            if matches!(st, TbState::Empty | TbState::Reclaimable) {
                let ep = self.slots[i].begin_compile()?;
                self.entries[i] = TbEntry::empty();
                return Ok((i, ep));
            }
            i += 1;
        }
        Err(TbError::CacheFull)
    }

    /// Installs translated block metadata and publishes `Compiling -> Executable`.
    pub fn publish(&mut self, slot: usize, entry: TbEntry) -> Result<(), TbError> {
        if slot >= N {
            return Err(TbError::SlotOutOfBounds);
        }
        if entry.guest_arch == entry.host_arch {
            return Err(TbError::SameArchitecture);
        }
        if entry.guest_pc == 0
            || entry.guest_len == 0
            || entry.host_len == 0
            || entry.guest_pc.checked_add(entry.guest_len).is_none()
            || entry.host_pc.checked_add(entry.host_len).is_none()
        {
            return Err(TbError::InvalidRange);
        }
        self.slots[slot].publish_executable(entry.epoch)?;
        self.entries[slot] = entry;
        Ok(())
    }

    /// Looks up a live `Executable` block matching `(guest_arch, guest_pc)` and epoch.
    #[must_use]
    pub fn lookup(&self, guest_arch: Arch, guest_pc: u64) -> Option<(usize, TbEntry)> {
        let mut i = 0;
        while i < N {
            let entry = self.entries[i];
            if entry.guest_arch == guest_arch && entry.guest_pc == guest_pc {
                let (st, ep) = self.slots[i].snapshot();
                if st == TbState::Executable && ep == entry.epoch {
                    return Some((i, entry));
                }
            }
            i += 1;
        }
        None
    }

    /// Invalidates and drains every executable block overlapping `[start, start + len)`.
    ///
    /// Returns the count of blocks invalidated.
    pub fn invalidate_guest_range(&mut self, guest_arch: Arch, start: u64, len: u64) -> usize {
        if len == 0 || start.checked_add(len).is_none() {
            return 0;
        }
        let mut count = 0usize;
        let mut i = 0;
        while i < N {
            let entry = self.entries[i];
            if entry.guest_arch == guest_arch && entry.overlaps_guest_range(start, len) {
                let (st, ep) = self.slots[i].snapshot();
                if st == TbState::Executable
                    && let Ok(inv_ep) = self.slots[i].begin_invalidate(ep)
                {
                    let _ = self.slots[i].finish_reclaim(inv_ep);
                    self.entries[i] = TbEntry::empty();
                    count += 1;
                }
            }
            i += 1;
        }
        count
    }
}

#[cfg(all(test, not(loom)))]
mod tests {
    use super::*;

    #[test]
    fn wx_invariant_holds_across_all_states_and_transitions() {
        for s in [
            TbState::Empty,
            TbState::Compiling,
            TbState::Executable,
            TbState::Invalidating,
            TbState::Reclaimable,
        ] {
            assert!(s.wx_perm().satisfies_wx());
        }
        assert!(!can_transition_tb(TbState::Empty, TbState::Executable));
        assert!(!can_transition_tb(TbState::Executable, TbState::Compiling));
        assert!(can_transition_tb(TbState::Compiling, TbState::Executable));
        assert!(can_transition_tb(
            TbState::Executable,
            TbState::Invalidating
        ));
        assert!(can_transition_tb(
            TbState::Invalidating,
            TbState::Reclaimable
        ));
        assert!(can_transition_tb(TbState::Reclaimable, TbState::Compiling));
    }

    #[test]
    fn tb_cache_bidirectional_publish_lookup_invalidate_and_recycle() {
        let mut cache = TbCache::<2>::new();
        let (s0, ep0) = cache.reserve_compile().unwrap();
        let entry0 = TbEntry {
            guest_arch: Arch::X86_64,
            host_arch: Arch::Arm64,
            guest_pc: 0x1000,
            guest_len: 16,
            host_pc: 0x8000,
            host_len: 24,
            epoch: ep0,
        };
        assert_eq!(cache.lookup(Arch::X86_64, 0x1000), None);
        cache.publish(s0, entry0).unwrap();
        assert_eq!(cache.lookup(Arch::X86_64, 0x1000), Some((s0, entry0)));
        assert_eq!(cache.lookup(Arch::Arm64, 0x1000), None);

        // Stale same-arch publish fails closed.
        let (s1, ep1) = cache.reserve_compile().unwrap();
        let bad = TbEntry {
            host_arch: Arch::X86_64,
            epoch: ep1,
            ..entry0
        };
        assert_eq!(cache.publish(s1, bad), Err(TbError::SameArchitecture));
        assert_eq!(cache.reserve_compile(), Err(TbError::CacheFull));

        // Overlapping range shootdown drops execute permission and frees s0 for reuse.
        assert_eq!(cache.invalidate_guest_range(Arch::X86_64, 0x1008, 8), 1);
        assert_eq!(cache.lookup(Arch::X86_64, 0x1000), None);
        let (reused, ep_new) = cache.reserve_compile().unwrap();
        assert_eq!(reused, s0);
        assert!(ep_new > ep0);
    }
}
