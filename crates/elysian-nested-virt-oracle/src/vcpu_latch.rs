//! Lock-free single-word epoch-tagged `L2` vCPU state latch (`DAB-608`).
//!
//! Packs [`L2VcpuState`] (`bits 0..=2`) and a monotonic 61-bit generation
//! `epoch` (`bits 3..=63`) in one `AtomicU64` so concurrent observers never see
//! a torn `(state, epoch)` pair.

#[cfg(not(all(test, loom)))]
use core::sync::atomic::{AtomicU64, Ordering};
#[cfg(all(test, loom))]
use loom::sync::atomic::{AtomicU64, Ordering};

use crate::matrix::OracleError;

/// Lifecycle state of a nested `L2` vCPU slot.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum L2VcpuState {
    /// vCPU slot is offline / quiescent.
    Offline = 0,
    /// vCPU initialized and eligible for guest entry.
    Ready = 1,
    /// Executing inside `L2` guest mode.
    Running = 2,
    /// Stopped on an intercepted `L2 -> L1` VM-exit.
    VmExit = 3,
    /// Absorbing fault state (requires explicit teardown reset with epoch bump).
    Faulted = 4,
}

impl L2VcpuState {
    const fn from_bits(bits: u8) -> Self {
        match bits & 0x7 {
            1 => Self::Ready,
            2 => Self::Running,
            3 => Self::VmExit,
            4 => Self::Faulted,
            _ => Self::Offline,
        }
    }
}

const STATE_MASK: u64 = 0x7;
const EPOCH_SHIFT: u32 = 3;
const MAX_EPOCH: u64 = (1u64 << 61) - 1;

#[inline]
const fn pack(state: L2VcpuState, epoch: u64) -> u64 {
    ((epoch & MAX_EPOCH) << EPOCH_SHIFT) | (state as u64)
}

#[inline]
const fn unpack(word: u64) -> (L2VcpuState, u64) {
    (
        L2VcpuState::from_bits((word & STATE_MASK) as u8),
        word >> EPOCH_SHIFT,
    )
}

/// Single-word atomic `L2` vCPU state tracker with ABA-safe epoch tags.
pub struct AtomicL2VcpuLatch {
    word: AtomicU64,
}

impl Default for AtomicL2VcpuLatch {
    fn default() -> Self {
        Self::new()
    }
}

impl AtomicL2VcpuLatch {
    /// Creates an offline latch at epoch `0`.
    #[cfg(not(all(test, loom)))]
    #[must_use]
    pub const fn new() -> Self {
        Self {
            word: AtomicU64::new(0),
        }
    }

    /// Creates an offline latch at epoch `0` under Loom.
    #[cfg(all(test, loom))]
    #[must_use]
    pub fn new() -> Self {
        Self {
            word: AtomicU64::new(0),
        }
    }

    /// Returns a coherent `(L2VcpuState, epoch)` snapshot.
    #[inline]
    #[must_use]
    pub fn snapshot(&self) -> (L2VcpuState, u64) {
        unpack(self.word.load(Ordering::Acquire))
    }

    /// Transitions `Offline -> Ready` and returns the new epoch.
    pub fn activate(&self) -> Result<u64, OracleError> {
        let mut cur = self.word.load(Ordering::Acquire);
        loop {
            let (st, ep) = unpack(cur);
            if st != L2VcpuState::Offline {
                return Err(OracleError::InvalidVcpuTransition);
            }
            if ep >= MAX_EPOCH {
                return Err(OracleError::EpochMismatch);
            }
            let next_ep = ep + 1;
            match self.word.compare_exchange_weak(
                cur,
                pack(L2VcpuState::Ready, next_ep),
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => return Ok(next_ep),
                Err(obs) => cur = obs,
            }
        }
    }

    /// Transitions `Ready -> Running` only if `expected_epoch` matches.
    pub fn enter_guest(&self, expected_epoch: u64) -> Result<(), OracleError> {
        if expected_epoch > MAX_EPOCH {
            return Err(OracleError::EpochMismatch);
        }
        let cur = pack(L2VcpuState::Ready, expected_epoch);
        match self.word.compare_exchange(
            cur,
            pack(L2VcpuState::Running, expected_epoch),
            Ordering::AcqRel,
            Ordering::Acquire,
        ) {
            Ok(_) => Ok(()),
            Err(obs) => {
                let (_, ep) = unpack(obs);
                if ep != expected_epoch {
                    Err(OracleError::EpochMismatch)
                } else {
                    Err(OracleError::InvalidVcpuTransition)
                }
            }
        }
    }

    /// Transitions `Running -> VmExit` only if `expected_epoch` matches.
    pub fn vm_exit(&self, expected_epoch: u64) -> Result<(), OracleError> {
        if expected_epoch > MAX_EPOCH {
            return Err(OracleError::EpochMismatch);
        }
        let cur = pack(L2VcpuState::Running, expected_epoch);
        match self.word.compare_exchange(
            cur,
            pack(L2VcpuState::VmExit, expected_epoch),
            Ordering::AcqRel,
            Ordering::Acquire,
        ) {
            Ok(_) => Ok(()),
            Err(obs) => {
                let (_, ep) = unpack(obs);
                if ep != expected_epoch {
                    Err(OracleError::EpochMismatch)
                } else {
                    Err(OracleError::InvalidVcpuTransition)
                }
            }
        }
    }

    /// Transitions `VmExit -> Ready` only if `expected_epoch` matches.
    pub fn resume_ready(&self, expected_epoch: u64) -> Result<(), OracleError> {
        if expected_epoch > MAX_EPOCH {
            return Err(OracleError::EpochMismatch);
        }
        let cur = pack(L2VcpuState::VmExit, expected_epoch);
        match self.word.compare_exchange(
            cur,
            pack(L2VcpuState::Ready, expected_epoch),
            Ordering::AcqRel,
            Ordering::Acquire,
        ) {
            Ok(_) => Ok(()),
            Err(obs) => {
                let (_, ep) = unpack(obs);
                if ep != expected_epoch {
                    Err(OracleError::EpochMismatch)
                } else {
                    Err(OracleError::InvalidVcpuTransition)
                }
            }
        }
    }

    /// Atomically latches `Faulted` from any non-`Faulted` state and bumps epoch.
    pub fn trip_fault(&self) -> Result<u64, OracleError> {
        let mut cur = self.word.load(Ordering::Acquire);
        loop {
            let (st, ep) = unpack(cur);
            if st == L2VcpuState::Faulted {
                return Err(OracleError::InvalidVcpuTransition);
            }
            if ep >= MAX_EPOCH {
                return Err(OracleError::EpochMismatch);
            }
            let next_ep = ep + 1;
            match self.word.compare_exchange_weak(
                cur,
                pack(L2VcpuState::Faulted, next_ep),
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => return Ok(next_ep),
                Err(obs) => cur = obs,
            }
        }
    }

    /// Resets `Faulted -> Offline` with a fresh epoch after teardown.
    pub fn reset_after_teardown(&self, expected_epoch: u64) -> Result<u64, OracleError> {
        let cur = pack(L2VcpuState::Faulted, expected_epoch);
        if expected_epoch >= MAX_EPOCH {
            return Err(OracleError::EpochMismatch);
        }
        let next_ep = expected_epoch + 1;
        match self.word.compare_exchange(
            cur,
            pack(L2VcpuState::Offline, next_ep),
            Ordering::AcqRel,
            Ordering::Acquire,
        ) {
            Ok(_) => Ok(next_ep),
            Err(obs) => {
                let (_, ep) = unpack(obs);
                if ep != expected_epoch {
                    Err(OracleError::EpochMismatch)
                } else {
                    Err(OracleError::InvalidVcpuTransition)
                }
            }
        }
    }
}

#[cfg(all(test, not(loom)))]
mod tests {
    use super::*;

    #[test]
    fn vcpu_lifecycle_and_absorbing_fault_reset() {
        let latch = AtomicL2VcpuLatch::new();
        assert_eq!(latch.snapshot(), (L2VcpuState::Offline, 0));
        let ep = latch.activate().unwrap();
        assert_eq!(ep, 1);
        latch.enter_guest(ep).unwrap();
        latch.vm_exit(ep).unwrap();
        latch.resume_ready(ep).unwrap();
        let fault_ep = latch.trip_fault().unwrap();
        assert_eq!(fault_ep, 2);
        assert_eq!(latch.enter_guest(ep), Err(OracleError::EpochMismatch));
        assert_eq!(
            latch.enter_guest(fault_ep | (1u64 << 61)),
            Err(OracleError::EpochMismatch)
        );
        assert_eq!(
            latch.reset_after_teardown(ep),
            Err(OracleError::EpochMismatch)
        );
        let offline_ep = latch.reset_after_teardown(fault_ep).unwrap();
        assert_eq!(offline_ep, 3);
        assert_eq!(latch.snapshot(), (L2VcpuState::Offline, 3));
    }
}
