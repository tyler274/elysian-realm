//! Fail-closed host-restore trap for opt-in 2-hop passthrough devices.

use crate::denylist::{DenylistViolation, Hop, PassthroughCandidate, validate_device_for_hop};
use crate::viommu::MMIO_POISON_32;

/// Lifecycle state of an opt-in device traversing `L0 -> L1 -> L2 -> L0`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RestoreState {
    /// Device is owned by L0 host drivers.
    HostOwned,
    /// Device passed M28.6 validation and is bound to L1 Elysia.
    L0ToL1Bound,
    /// Device passed M28.6 validation and is bound through L1 to L2 Elysia.
    L1ToL2Bound,
    /// L2 revocation is in progress.
    RevokingL2,
    /// L1 revocation is in progress (L2 is already quiesced and invalidated).
    RevokingL1,
    /// Both hops were revoked and FLR completed; safe for host driver rebind.
    Restored,
    /// Absorbing quarantine state; host restore is blocked until cold reset.
    Faulted,
}

/// Fault cause latched by [`HostRestoreTrap`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RestoreFault {
    /// PCIe/MMIO read returned the poison sentinel `0xFFFF_FFFF`.
    MmioPoison,
    /// Device disappeared mid-transaction (surprise removal).
    SurpriseRemoval,
    /// Revocation completed without DMA quiescence, IOTLB invalidation, or FLR.
    IncompleteRevocation,
}

/// Error returned by [`HostRestoreTrap`] transitions.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RestoreError {
    /// Rejected by the M28.6 denylist at the target hop.
    DenylistBlocked(DenylistViolation),
    /// Transition is invalid for the current lifecycle state.
    InvalidTransition,
    /// Trap is latched in [`RestoreState::Faulted`].
    FaultedLatched,
    /// L2 or L1 revocation preconditions were not satisfied.
    HopNotRevoked,
    /// Observed `0xFFFF_FFFF` MMIO poison; trap transitioned to `Faulted`.
    PoisonDetected,
}

/// Safe host-restore trap enforcing full 2-hop revocation before host rebind.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HostRestoreTrap {
    state: RestoreState,
    l2_dma_quiesced: bool,
    l2_iotlb_invalidated: bool,
    l1_dma_quiesced: bool,
    l1_iotlb_invalidated: bool,
    flr_completed: bool,
    fault_reason: Option<RestoreFault>,
}

impl Default for HostRestoreTrap {
    fn default() -> Self {
        Self::new()
    }
}

impl HostRestoreTrap {
    /// Constructs a new trap in [`RestoreState::HostOwned`].
    #[must_use]
    pub const fn new() -> Self {
        Self {
            state: RestoreState::HostOwned,
            l2_dma_quiesced: false,
            l2_iotlb_invalidated: false,
            l1_dma_quiesced: false,
            l1_iotlb_invalidated: false,
            flr_completed: false,
            fault_reason: None,
        }
    }

    /// Returns the current lifecycle state.
    #[must_use]
    pub const fn state(&self) -> RestoreState {
        self.state
    }

    /// Returns the latched fault reason, if any.
    #[must_use]
    pub const fn fault_reason(&self) -> Option<RestoreFault> {
        self.fault_reason
    }

    /// Returns `true` iff both hops are revoked, FLR completed, and not faulted.
    #[must_use]
    pub const fn can_restore_to_host(&self) -> bool {
        matches!(
            self.state,
            RestoreState::RevokingL1 | RestoreState::Restored
        ) && self.l2_dma_quiesced
            && self.l2_iotlb_invalidated
            && self.l1_dma_quiesced
            && self.l1_iotlb_invalidated
            && self.flr_completed
    }

    /// Latches the absorbing `Faulted` state while preserving the first cause.
    pub fn latch_fault(&mut self, reason: RestoreFault) {
        self.state = RestoreState::Faulted;
        if self.fault_reason.is_none() {
            self.fault_reason = Some(reason);
        }
    }

    /// Inspects a 32-bit MMIO read and latches `Faulted` on `0xFFFF_FFFF`.
    pub fn check_mmio_word(&mut self, word: u32) -> Result<u32, RestoreError> {
        if word == MMIO_POISON_32 {
            self.latch_fault(RestoreFault::MmioPoison);
            return Err(RestoreError::PoisonDetected);
        }
        if self.state == RestoreState::Faulted {
            return Err(RestoreError::FaultedLatched);
        }
        Ok(word)
    }

    /// Handles surprise PCIe/USB removal by latching `Faulted`.
    pub fn handle_surprise_removal(&mut self) {
        self.latch_fault(RestoreFault::SurpriseRemoval);
    }

    /// Validates and binds a candidate device at `Hop::L0ToL1`.
    pub fn bind_l0_to_l1(
        &mut self,
        candidate: &PassthroughCandidate<'_>,
    ) -> Result<(), RestoreError> {
        if self.state == RestoreState::Faulted {
            return Err(RestoreError::FaultedLatched);
        }
        if !matches!(self.state, RestoreState::HostOwned | RestoreState::Restored) {
            return Err(RestoreError::InvalidTransition);
        }
        validate_device_for_hop(Hop::L0ToL1, candidate).map_err(RestoreError::DenylistBlocked)?;
        self.state = RestoreState::L0ToL1Bound;
        self.l2_dma_quiesced = false;
        self.l2_iotlb_invalidated = false;
        self.l1_dma_quiesced = false;
        self.l1_iotlb_invalidated = false;
        self.flr_completed = false;
        Ok(())
    }

    /// Validates and forwards a bound device at `Hop::L1ToL2`.
    pub fn bind_l1_to_l2(
        &mut self,
        candidate: &PassthroughCandidate<'_>,
    ) -> Result<(), RestoreError> {
        if self.state == RestoreState::Faulted {
            return Err(RestoreError::FaultedLatched);
        }
        if self.state != RestoreState::L0ToL1Bound {
            return Err(RestoreError::InvalidTransition);
        }
        validate_device_for_hop(Hop::L1ToL2, candidate).map_err(RestoreError::DenylistBlocked)?;
        self.state = RestoreState::L1ToL2Bound;
        Ok(())
    }

    /// Begins L2 revocation from `L1ToL2Bound`.
    pub fn begin_l2_revoke(&mut self) -> Result<(), RestoreError> {
        if self.state == RestoreState::Faulted {
            return Err(RestoreError::FaultedLatched);
        }
        if self.state != RestoreState::L1ToL2Bound {
            return Err(RestoreError::InvalidTransition);
        }
        self.state = RestoreState::RevokingL2;
        Ok(())
    }

    /// Completes L2 revocation; latches `Faulted` if DMA or IOTLB was skipped.
    pub fn complete_l2_revoke(
        &mut self,
        dma_quiesced: bool,
        iotlb_invalidated: bool,
    ) -> Result<(), RestoreError> {
        if self.state == RestoreState::Faulted {
            return Err(RestoreError::FaultedLatched);
        }
        if self.state != RestoreState::RevokingL2 {
            return Err(RestoreError::InvalidTransition);
        }
        if !dma_quiesced || !iotlb_invalidated {
            self.latch_fault(RestoreFault::IncompleteRevocation);
            return Err(RestoreError::HopNotRevoked);
        }
        self.l2_dma_quiesced = true;
        self.l2_iotlb_invalidated = true;
        Ok(())
    }

    /// Begins L1 revocation after L2 is revoked (or directly from `L0ToL1Bound`).
    pub fn begin_l1_revoke(&mut self) -> Result<(), RestoreError> {
        if self.state == RestoreState::Faulted {
            return Err(RestoreError::FaultedLatched);
        }
        match self.state {
            RestoreState::RevokingL2 => {
                if !self.l2_dma_quiesced || !self.l2_iotlb_invalidated {
                    self.latch_fault(RestoreFault::IncompleteRevocation);
                    return Err(RestoreError::HopNotRevoked);
                }
            }
            RestoreState::L0ToL1Bound => {
                // Device never entered L2, so L2 hop has no live DMA or IOTLB entries.
                self.l2_dma_quiesced = true;
                self.l2_iotlb_invalidated = true;
            }
            _ => return Err(RestoreError::InvalidTransition),
        }
        self.state = RestoreState::RevokingL1;
        Ok(())
    }

    /// Completes L1 revocation and FLR; latches `Faulted` if any step was skipped.
    pub fn complete_l1_revoke(
        &mut self,
        dma_quiesced: bool,
        iotlb_invalidated: bool,
        flr_completed: bool,
    ) -> Result<(), RestoreError> {
        if self.state == RestoreState::Faulted {
            return Err(RestoreError::FaultedLatched);
        }
        if self.state != RestoreState::RevokingL1 {
            return Err(RestoreError::InvalidTransition);
        }
        if !dma_quiesced || !iotlb_invalidated || !flr_completed {
            self.latch_fault(RestoreFault::IncompleteRevocation);
            return Err(RestoreError::HopNotRevoked);
        }
        self.l1_dma_quiesced = true;
        self.l1_iotlb_invalidated = true;
        self.flr_completed = true;
        Ok(())
    }

    /// Completes host restoration iff all revocation gates and FLR succeeded.
    pub fn finish_host_restore(&mut self) -> Result<(), RestoreError> {
        if self.state == RestoreState::Faulted {
            return Err(RestoreError::FaultedLatched);
        }
        if self.state != RestoreState::RevokingL1 {
            return Err(RestoreError::InvalidTransition);
        }
        if !self.can_restore_to_host() {
            self.latch_fault(RestoreFault::IncompleteRevocation);
            return Err(RestoreError::HopNotRevoked);
        }
        self.state = RestoreState::Restored;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::denylist::{DeviceId, RTX_4090_DEVICE_ID, RTX_4090_VENDOR_ID};

    fn rtx_candidate() -> PassthroughCandidate<'static> {
        PassthroughCandidate {
            device: DeviceId::Pci {
                vendor: RTX_4090_VENDOR_ID,
                device: RTX_4090_DEVICE_ID,
            },
            iommu_group: 17,
            pool_name: None,
            mount_path: None,
            explicit_opt_in: true,
        }
    }

    #[test]
    fn full_two_hop_round_trip_restores_safely() {
        let mut trap = HostRestoreTrap::new();
        let cand = rtx_candidate();
        trap.bind_l0_to_l1(&cand).unwrap();
        trap.bind_l1_to_l2(&cand).unwrap();
        assert_eq!(trap.check_mmio_word(0x0000_1234), Ok(0x0000_1234));
        assert!(!trap.can_restore_to_host());
        trap.begin_l2_revoke().unwrap();
        trap.complete_l2_revoke(true, true).unwrap();
        trap.begin_l1_revoke().unwrap();
        trap.complete_l1_revoke(true, true, true).unwrap();
        assert!(trap.can_restore_to_host());
        trap.finish_host_restore().unwrap();
        assert_eq!(trap.state(), RestoreState::Restored);
    }

    #[test]
    fn mmio_poison_and_incomplete_revoke_latch_faulted() {
        let mut trap = HostRestoreTrap::new();
        let cand = rtx_candidate();
        trap.bind_l0_to_l1(&cand).unwrap();
        assert_eq!(
            trap.check_mmio_word(MMIO_POISON_32),
            Err(RestoreError::PoisonDetected)
        );
        assert_eq!(trap.state(), RestoreState::Faulted);
        assert_eq!(trap.fault_reason(), Some(RestoreFault::MmioPoison));
        assert!(!trap.can_restore_to_host());
        assert_eq!(trap.bind_l1_to_l2(&cand), Err(RestoreError::FaultedLatched));
        assert_eq!(
            trap.finish_host_restore(),
            Err(RestoreError::FaultedLatched)
        );

        let mut trap2 = HostRestoreTrap::new();
        trap2.bind_l0_to_l1(&cand).unwrap();
        trap2.bind_l1_to_l2(&cand).unwrap();
        trap2.begin_l2_revoke().unwrap();
        assert_eq!(
            trap2.complete_l2_revoke(true, false),
            Err(RestoreError::HopNotRevoked)
        );
        assert_eq!(trap2.state(), RestoreState::Faulted);
        assert_eq!(
            trap2.fault_reason(),
            Some(RestoreFault::IncompleteRevocation)
        );
    }

    #[test]
    fn surprise_removal_preserves_first_fault_cause() {
        let mut trap = HostRestoreTrap::new();
        let cand = rtx_candidate();
        trap.bind_l0_to_l1(&cand).unwrap();
        trap.handle_surprise_removal();
        let _ = trap.check_mmio_word(MMIO_POISON_32);
        assert_eq!(trap.state(), RestoreState::Faulted);
        assert_eq!(trap.fault_reason(), Some(RestoreFault::SurpriseRemoval));
    }
}
