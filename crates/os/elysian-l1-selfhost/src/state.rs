// SPDX-FileCopyrightText: Copyright 2026 Tyler Port
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Single-word lock-free L1 self-host lifecycle latch with absorbing fault
//! semantics and prerequisite ordering (`DAB-1631`).

use crate::config::SelfhostError;
use crate::sync_prim::{AtomicU64, Ordering};

/// High-bit absorbing fault flag.
pub const LATCH_FAULT_BIT: u64 = 0x8000_0000_0000_0000u64;

/// Flag set once the L1 self-host completes all readiness gates.
pub const LATCH_READY_BIT: u64 = 0x4000_0000_0000_0000u64;

/// Flag set once `elysian-sovereign-ssh` Ed25519 control plane passes smoke.
pub const LATCH_SSH_BIT: u64 = 0x2000_0000_0000_0000u64;

/// Flag set once persistent `elysia-zfs` (`ashift=12`) root is verified mounted.
pub const LATCH_ZFS_BIT: u64 = 0x1000_0000_0000_0000u64;

/// Flag set once `PhiLia093 -> Elysia` UEFI handoff is verified.
pub const LATCH_PHILIA_BIT: u64 = 0x0800_0000_0000_0000u64;

/// Mask covering the 59-bit monotonic epoch counter.
pub const LATCH_EPOCH_MASK: u64 = 0x07FF_FFFF_FFFF_FFFFu64;

/// Mask covering all 5 status/fault control bits.
pub const LATCH_CONTROL_MASK: u64 = 0xF800_0000_0000_0000u64;

/// Snapshot of [`AtomicL1SelfhostLatch`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SelfhostLatchSnapshot {
    /// Absorbing fault state.
    pub faulted: bool,
    /// Full self-host readiness reached.
    pub ready: bool,
    /// `elysian-sovereign-ssh` verified.
    pub ssh_verified: bool,
    /// Persistent `elysia-zfs` root mounted and verified.
    pub zfs_mounted: bool,
    /// `PhiLia093 -> Elysia` boot verified.
    pub philia_verified: bool,
    /// Monotonic transition epoch.
    pub epoch: u64,
}

/// Pack control flags and epoch into one 64-bit latch word.
#[inline]
#[must_use]
pub const fn pack_selfhost_latch(flags: u64, epoch: u64) -> u64 {
    (flags & LATCH_CONTROL_MASK) | (epoch & LATCH_EPOCH_MASK)
}

/// Unpack a 64-bit latch word into `(flags, epoch)`.
#[inline]
#[must_use]
pub const fn unpack_selfhost_latch(word: u64) -> (u64, u64) {
    (word & LATCH_CONTROL_MASK, word & LATCH_EPOCH_MASK)
}

/// Lock-free single-word latch enforcing `PhiLia -> ZFS -> SSH -> Ready` order
/// and absorbing fault semantics.
#[derive(Debug)]
pub struct AtomicL1SelfhostLatch {
    word: AtomicU64,
}

impl AtomicL1SelfhostLatch {
    /// Construct a fresh latch at epoch `0`.
    #[cfg(not(all(test, loom)))]
    #[must_use]
    pub const fn new() -> Self {
        Self {
            word: AtomicU64::new(0),
        }
    }

    /// Construct a fresh latch (Loom build).
    #[cfg(all(test, loom))]
    #[must_use]
    pub fn new() -> Self {
        Self {
            word: AtomicU64::new(0),
        }
    }

    /// Read a consistent snapshot of the latch.
    #[inline]
    #[must_use]
    pub fn snapshot(&self) -> SelfhostLatchSnapshot {
        let (flags, epoch) = unpack_selfhost_latch(self.word.load(Ordering::Acquire));
        SelfhostLatchSnapshot {
            faulted: (flags & LATCH_FAULT_BIT) != 0,
            ready: (flags & LATCH_READY_BIT) != 0,
            ssh_verified: (flags & LATCH_SSH_BIT) != 0,
            zfs_mounted: (flags & LATCH_ZFS_BIT) != 0,
            philia_verified: (flags & LATCH_PHILIA_BIT) != 0,
            epoch,
        }
    }

    fn set_stage(&self, bit: u64, required: u64) -> Result<u64, SelfhostError> {
        let mut cur = self.word.load(Ordering::Acquire);
        loop {
            let (flags, epoch) = unpack_selfhost_latch(cur);
            if (flags & LATCH_FAULT_BIT) != 0 {
                return Err(SelfhostError::LatchFaulted);
            }
            if (flags & required) != required {
                return Err(SelfhostError::InvalidTransition);
            }
            if epoch >= LATCH_EPOCH_MASK {
                return Err(SelfhostError::LatchFaulted);
            }
            let next_epoch = epoch + 1;
            let next = pack_selfhost_latch(flags | bit, next_epoch);
            match self
                .word
                .compare_exchange(cur, next, Ordering::AcqRel, Ordering::Acquire)
            {
                Ok(_) => return Ok(next_epoch),
                Err(obs) => cur = obs,
            }
        }
    }

    /// Mark `PhiLia093 -> Elysia` boot verified.
    pub fn mark_philia_verified(&self) -> Result<u64, SelfhostError> {
        self.set_stage(LATCH_PHILIA_BIT, 0)
    }

    /// Mark persistent `elysia-zfs` root mounted (requires `philia_verified`).
    pub fn mark_zfs_mounted(&self) -> Result<u64, SelfhostError> {
        self.set_stage(LATCH_ZFS_BIT, LATCH_PHILIA_BIT)
    }

    /// Mark `elysian-sovereign-ssh` verified (requires `zfs_mounted`).
    pub fn mark_ssh_verified(&self) -> Result<u64, SelfhostError> {
        self.set_stage(LATCH_SSH_BIT, LATCH_PHILIA_BIT | LATCH_ZFS_BIT)
    }

    /// Mark full L1 self-host readiness (requires all prior stages).
    pub fn mark_ready(&self) -> Result<u64, SelfhostError> {
        self.set_stage(
            LATCH_READY_BIT,
            LATCH_PHILIA_BIT | LATCH_ZFS_BIT | LATCH_SSH_BIT,
        )
    }

    /// Trip the absorbing fault bit, preserving prior stage flags and epoch.
    pub fn trip_fault(&self) {
        let mut cur = self.word.load(Ordering::Acquire);
        loop {
            let (flags, epoch) = unpack_selfhost_latch(cur);
            let next = pack_selfhost_latch(flags | LATCH_FAULT_BIT, epoch);
            match self
                .word
                .compare_exchange(cur, next, Ordering::AcqRel, Ordering::Acquire)
            {
                Ok(_) => return,
                Err(obs) => cur = obs,
            }
        }
    }
}

impl Default for AtomicL1SelfhostLatch {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn enforces_order_and_absorbing_fault() {
        let latch = AtomicL1SelfhostLatch::new();
        assert_eq!(
            latch.mark_zfs_mounted(),
            Err(SelfhostError::InvalidTransition)
        );
        assert_eq!(latch.mark_ready(), Err(SelfhostError::InvalidTransition));
        assert_eq!(latch.mark_philia_verified(), Ok(1));
        assert_eq!(latch.mark_zfs_mounted(), Ok(2));
        assert_eq!(latch.mark_ssh_verified(), Ok(3));
        assert_eq!(latch.mark_ready(), Ok(4));
        assert!(latch.snapshot().ready);

        latch.trip_fault();
        assert!(latch.snapshot().faulted);
        assert_eq!(latch.mark_ready(), Err(SelfhostError::LatchFaulted));
    }
}
