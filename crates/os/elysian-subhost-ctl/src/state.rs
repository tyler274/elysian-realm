//! Lock-free single-word epoch-tagged lifecycle state latch for the L1 Elysian
//! sub-host VM (`DAB-1475`, `M28.1`).
//!
//! Packs [`SubhostState`] (`bits 0..=2`) and a monotonic 61-bit `epoch`
//! (`bits 3..=63`) into one `AtomicU64` so concurrent observers never see a
//! torn `(state, epoch)` pair. Composes with
//! [`elysian_nested_virt_oracle::AtomicL2VcpuLatch`] inside
//! [`SubhostController`].

#[cfg(not(all(test, loom)))]
use core::sync::atomic::{AtomicU64, Ordering};
#[cfg(all(test, loom))]
use loom::sync::atomic::{AtomicU64, Ordering};

use elysian_nested_virt_oracle::AtomicL2VcpuLatch;

use crate::policy::SubhostError;

/// Lifecycle state of the L1 Elysian sub-host VM.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum SubhostState {
    /// VM is stopped and ZFS clone is quiescent.
    Stopped = 0,
    /// Preparing ZFS CoW clone, `kvm_amd.nested` gate, and TPM state.
    Preparing = 1,
    /// Launching `swtpm` and QEMU process with QMP handshake pending.
    Starting = 2,
    /// L1 VM is executing and QMP is ready.
    Running = 3,
    /// L1 VM execution is paused via QMP `stop`.
    Paused = 4,
    /// Graceful shutdown or teardown is in flight.
    Stopping = 5,
    /// Absorbing fault state requiring explicit teardown reset with epoch bump.
    Faulted = 6,
}

impl SubhostState {
    const fn from_bits(bits: u8) -> Self {
        match bits & 0x7 {
            1 => Self::Preparing,
            2 => Self::Starting,
            3 => Self::Running,
            4 => Self::Paused,
            5 => Self::Stopping,
            6 => Self::Faulted,
            _ => Self::Stopped,
        }
    }
}

const STATE_MASK: u64 = 0x7;
const EPOCH_SHIFT: u32 = 3;
const MAX_EPOCH: u64 = (1u64 << 61) - 1;

#[inline]
const fn pack(state: SubhostState, epoch: u64) -> u64 {
    ((epoch & MAX_EPOCH) << EPOCH_SHIFT) | (state as u64)
}

#[inline]
const fn unpack(word: u64) -> (SubhostState, u64) {
    (
        SubhostState::from_bits((word & STATE_MASK) as u8),
        word >> EPOCH_SHIFT,
    )
}

/// Returns `true` when transitioning `from -> to` under the same epoch is
/// permitted by the L1 sub-host lifecycle state machine.
#[inline]
#[must_use]
pub const fn is_valid_transition(from: SubhostState, to: SubhostState) -> bool {
    matches!(
        (from, to),
        (SubhostState::Stopped, SubhostState::Preparing)
            | (SubhostState::Preparing, SubhostState::Starting)
            | (SubhostState::Starting, SubhostState::Running)
            | (SubhostState::Running, SubhostState::Paused)
            | (SubhostState::Paused, SubhostState::Running)
            | (SubhostState::Running, SubhostState::Stopping)
            | (SubhostState::Paused, SubhostState::Stopping)
            | (SubhostState::Starting, SubhostState::Stopping)
            | (SubhostState::Stopping, SubhostState::Stopped)
    )
}

/// Single-word atomic L1 sub-host VM state latch with ABA-safe epoch tags.
pub struct AtomicSubhostState {
    word: AtomicU64,
}

impl Default for AtomicSubhostState {
    fn default() -> Self {
        Self::new()
    }
}

impl AtomicSubhostState {
    /// Creates a `Stopped` latch at epoch `0`.
    #[cfg(not(all(test, loom)))]
    #[must_use]
    pub const fn new() -> Self {
        Self {
            word: AtomicU64::new(0),
        }
    }

    /// Creates a `Stopped` latch at epoch `0` under Loom.
    #[cfg(all(test, loom))]
    #[must_use]
    pub fn new() -> Self {
        Self {
            word: AtomicU64::new(0),
        }
    }

    /// Returns a coherent `(SubhostState, epoch)` snapshot.
    #[inline]
    #[must_use]
    pub fn snapshot(&self) -> (SubhostState, u64) {
        unpack(self.word.load(Ordering::Acquire))
    }

    /// Begins a new boot cycle `Stopped -> Preparing` and returns the new epoch.
    pub fn begin_prepare(&self) -> Result<u64, SubhostError> {
        let mut cur = self.word.load(Ordering::Acquire);
        loop {
            let (st, ep) = unpack(cur);
            if st != SubhostState::Stopped {
                return Err(SubhostError::InvalidTransition);
            }
            if ep >= MAX_EPOCH {
                return Err(SubhostError::EpochMismatch);
            }
            let next_ep = ep + 1;
            match self.word.compare_exchange_weak(
                cur,
                pack(SubhostState::Preparing, next_ep),
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => return Ok(next_ep),
                Err(obs) => cur = obs,
            }
        }
    }

    /// Performs an epoch-checked transition matching [`is_valid_transition`].
    pub fn transition(
        &self,
        expected_from: SubhostState,
        to: SubhostState,
        expected_epoch: u64,
    ) -> Result<(), SubhostError> {
        if !is_valid_transition(expected_from, to) {
            return Err(SubhostError::InvalidTransition);
        }
        if expected_epoch > MAX_EPOCH {
            return Err(SubhostError::EpochMismatch);
        }
        let cur = pack(expected_from, expected_epoch);
        match self.word.compare_exchange(
            cur,
            pack(to, expected_epoch),
            Ordering::AcqRel,
            Ordering::Acquire,
        ) {
            Ok(_) => Ok(()),
            Err(obs) => {
                let (_, ep) = unpack(obs);
                if ep != expected_epoch {
                    Err(SubhostError::EpochMismatch)
                } else {
                    Err(SubhostError::InvalidTransition)
                }
            }
        }
    }

    /// Atomically latches `Faulted` from any non-`Faulted` state and bumps epoch.
    pub fn trip_fault(&self) -> Result<u64, SubhostError> {
        let mut cur = self.word.load(Ordering::Acquire);
        loop {
            let (st, ep) = unpack(cur);
            if st == SubhostState::Faulted {
                return Err(SubhostError::InvalidTransition);
            }
            if ep >= MAX_EPOCH {
                return Err(SubhostError::EpochMismatch);
            }
            let next_ep = ep + 1;
            match self.word.compare_exchange_weak(
                cur,
                pack(SubhostState::Faulted, next_ep),
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => return Ok(next_ep),
                Err(obs) => cur = obs,
            }
        }
    }

    /// Resets `Faulted -> Stopped` with a fresh epoch after teardown completes.
    pub fn reset_after_teardown(&self, expected_epoch: u64) -> Result<u64, SubhostError> {
        if expected_epoch >= MAX_EPOCH {
            return Err(SubhostError::EpochMismatch);
        }
        let cur = pack(SubhostState::Faulted, expected_epoch);
        let next_ep = expected_epoch + 1;
        match self.word.compare_exchange(
            cur,
            pack(SubhostState::Stopped, next_ep),
            Ordering::AcqRel,
            Ordering::Acquire,
        ) {
            Ok(_) => Ok(next_ep),
            Err(obs) => {
                let (_, ep) = unpack(obs);
                if ep != expected_epoch {
                    Err(SubhostError::EpochMismatch)
                } else {
                    Err(SubhostError::InvalidTransition)
                }
            }
        }
    }
}

/// Combined L1 sub-host VM lifecycle latch and nested L2 vCPU state latch.
pub struct SubhostController {
    /// L1 sub-host VM lifecycle latch.
    pub vm_state: AtomicSubhostState,
    /// Nested L2 vCPU latch reused from `elysian-nested-virt-oracle`.
    pub l2_vcpu: AtomicL2VcpuLatch,
}

impl Default for SubhostController {
    fn default() -> Self {
        Self::new()
    }
}

impl SubhostController {
    /// Creates a quiescent controller with both latches offline at epoch `0`.
    #[cfg(not(all(test, loom)))]
    #[must_use]
    pub const fn new() -> Self {
        Self {
            vm_state: AtomicSubhostState::new(),
            l2_vcpu: AtomicL2VcpuLatch::new(),
        }
    }

    /// Creates a quiescent controller under Loom.
    #[cfg(all(test, loom))]
    #[must_use]
    pub fn new() -> Self {
        Self {
            vm_state: AtomicSubhostState::new(),
            l2_vcpu: AtomicL2VcpuLatch::new(),
        }
    }
}

#[cfg(all(test, not(loom)))]
mod tests {
    use super::*;
    use elysian_nested_virt_oracle::L2VcpuState;

    #[test]
    fn full_lifecycle_and_absorbing_fault_reset() {
        let ctl = SubhostController::new();
        assert_eq!(ctl.vm_state.snapshot(), (SubhostState::Stopped, 0));
        assert_eq!(ctl.l2_vcpu.snapshot(), (L2VcpuState::Offline, 0));

        let ep = ctl.vm_state.begin_prepare().unwrap();
        assert_eq!(ep, 1);
        assert_eq!(
            ctl.vm_state
                .transition(SubhostState::Preparing, SubhostState::Running, ep),
            Err(SubhostError::InvalidTransition)
        );
        ctl.vm_state
            .transition(SubhostState::Preparing, SubhostState::Starting, ep)
            .unwrap();
        ctl.vm_state
            .transition(SubhostState::Starting, SubhostState::Running, ep)
            .unwrap();
        ctl.vm_state
            .transition(SubhostState::Running, SubhostState::Paused, ep)
            .unwrap();
        ctl.vm_state
            .transition(SubhostState::Paused, SubhostState::Running, ep)
            .unwrap();

        let l2_ep = ctl.l2_vcpu.activate().unwrap();
        ctl.l2_vcpu.enter_guest(l2_ep).unwrap();

        let fault_ep = ctl.vm_state.trip_fault().unwrap();
        assert_eq!(fault_ep, 2);
        assert_eq!(
            ctl.vm_state
                .transition(SubhostState::Running, SubhostState::Stopping, ep),
            Err(SubhostError::EpochMismatch)
        );
        assert_eq!(
            ctl.vm_state.reset_after_teardown(ep),
            Err(SubhostError::EpochMismatch)
        );
        let stopped_ep = ctl.vm_state.reset_after_teardown(fault_ep).unwrap();
        assert_eq!(stopped_ep, 3);
        assert_eq!(ctl.vm_state.snapshot(), (SubhostState::Stopped, 3));
    }
}
