//! Discrete FPGA PR/DFX slot broker, capability leasing, IOMMU region binding,
//! preemption/rollback, and honest `[hardware-blocked]` silicon gates.

use crate::capability::{
    BrokerTransportKind, CapabilityLease, CoreCapability, FabricBudget, MAX_LEASE_TICKS,
};
use crate::iommu::{IommuBinding, ranges_overlap, validate_iova_range};

/// Maximum number of PR/DFX slots managed by one [`FpgaBroker`].
pub const MAX_BROKER_SLOTS: usize = 8;

/// Verification status for a discrete FPGA broker hardware gate.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HardwareGateStatus {
    /// Verified deterministically under host mock tests, Kani, Loom, and Miri.
    MockVerified,
    /// Blocked on absent physical discrete FPGA hardware.
    HardwareBlocked,
}

/// One silicon validation gate entry for [`FpgaBroker`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HardwareGateEntry {
    /// Stable gate identifier.
    pub id: &'static str,
    /// Target transport or subsystem.
    pub transport: &'static str,
    /// Current status.
    pub status: HardwareGateStatus,
    /// Factual explanation.
    pub note: &'static str,
}

/// Honest `[hardware-blocked]` matrix for discrete FPGA broker bring-up.
pub const BROKER_HARDWARE_GATES: &[HardwareGateEntry] = &[
    HardwareGateEntry {
        id: "M24.3-BROKER-MOCK",
        transport: "In-memory broker model",
        status: HardwareGateStatus::MockVerified,
        note: "Capability leasing, IOMMU binding, preemption, rollback, and budget accounting verified on host",
    },
    HardwareGateEntry {
        id: "M24.3-BROKER-PCIE",
        transport: "Discrete PCIe FPGA",
        status: HardwareGateStatus::HardwareBlocked,
        note: "[hardware-blocked] requires physical discrete PCIe FPGA card",
    },
    HardwareGateEntry {
        id: "M24.3-BROKER-CXL",
        transport: "Discrete CXL Type-2 FPGA",
        status: HardwareGateStatus::HardwareBlocked,
        note: "[hardware-blocked] requires CXL 2.0+ host root port and physical Type-2 FPGA",
    },
    HardwareGateEntry {
        id: "M24.3-BROKER-USB-JTAG",
        transport: "USB-JTAG adapter",
        status: HardwareGateStatus::HardwareBlocked,
        note: "[hardware-blocked] requires physical USB-JTAG cable and target board",
    },
];

/// Lifecycle state of one brokered PR/DFX slot.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum BrokerSlotState {
    /// Slot empty, decoupled, and available for reservation.
    Empty = 0,
    /// Slot reserved with capability lease and IOMMU binding; bridge decoupled.
    Reserved = 1,
    /// PR reconfiguration in progress (DMA quiesced, IOTLB invalidated, decoupled).
    Reconfiguring = 2,
    /// Accelerator core active and executing for the lease holder.
    Active = 3,
    /// Fail-closed faulted state pending explicit rollback.
    Faulted = 4,
}

/// Errors produced by [`FpgaBroker`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BrokerError {
    /// Slot index is outside `0..MAX_BROKER_SLOTS`.
    InvalidSlot,
    /// Operation is illegal in the current [`BrokerSlotState`].
    InvalidState(BrokerSlotState),
    /// Capability descriptor is invalid or tenant/lease duration is out of bounds.
    InvalidRequest,
    /// Remaining fabric LUT/BRAM/DSP budget cannot satisfy the request.
    InsufficientBudget,
    /// IOMMU binding is missing (when required), invalid, poisoned, or overlaps another slot.
    InvalidIommu,
    /// IOMMU DMA quiesce + IOTLB invalidation prerequisite not satisfied.
    IommuNotIsolated,
    /// Candidate anti-rollback epoch is strictly below the slot's committed floor.
    AntiRollbackViolation,
    /// Caller generation token does not match the active lease.
    GenerationMismatch,
    /// Preemption denied because caller priority does not exceed holder priority.
    PreemptionDenied,
}

/// Internal per-slot record tracked by [`FpgaBroker`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BrokerSlot {
    /// Current lifecycle state.
    pub state: BrokerSlotState,
    /// Active capability lease, if reserved/reconfiguring/active.
    pub lease: Option<CapabilityLease>,
    /// Bound IOMMU region, if any.
    pub iommu: Option<IommuBinding>,
    /// Whether the AXI/PR bridge decoupler is asserted.
    pub decoupled: bool,
    /// Committed monotonic anti-rollback epoch floor.
    pub epoch_floor: u64,
}

impl BrokerSlot {
    const fn empty() -> Self {
        Self {
            state: BrokerSlotState::Empty,
            lease: None,
            iommu: None,
            decoupled: true,
            epoch_floor: 0,
        }
    }
}

/// Pure-safe discrete FPGA dynamic accelerator core broker.
#[derive(Clone, Debug)]
pub struct FpgaBroker {
    transport: BrokerTransportKind,
    total_budget: FabricBudget,
    available_budget: FabricBudget,
    slots: [BrokerSlot; MAX_BROKER_SLOTS],
    next_generation: u64,
}

impl FpgaBroker {
    /// Creates a new broker managing [`MAX_BROKER_SLOTS`] slots over `transport`.
    #[must_use]
    pub const fn new(transport: BrokerTransportKind, total_budget: FabricBudget) -> Self {
        Self {
            transport,
            total_budget,
            available_budget: total_budget,
            slots: [BrokerSlot::empty(); MAX_BROKER_SLOTS],
            next_generation: 1,
        }
    }

    /// Returns the transport class managed by this broker.
    #[must_use]
    pub const fn transport(&self) -> BrokerTransportKind {
        self.transport
    }

    /// Returns total fabric budget.
    #[must_use]
    pub const fn total_budget(&self) -> FabricBudget {
        self.total_budget
    }

    /// Returns currently unallocated fabric budget.
    #[must_use]
    pub const fn available_budget(&self) -> FabricBudget {
        self.available_budget
    }

    /// Returns a read-only view of `slot_id`.
    pub const fn slot(&self, slot_id: u8) -> Result<&BrokerSlot, BrokerError> {
        let idx = slot_id as usize;
        if idx >= MAX_BROKER_SLOTS {
            return Err(BrokerError::InvalidSlot);
        }
        Ok(&self.slots[idx])
    }

    /// Reserves a slot, deducts its checked resource budget, binds IOMMU isolation,
    /// and enforces anti-rollback epoch monotonicity.
    #[allow(clippy::too_many_arguments)]
    pub fn lease_slot(
        &mut self,
        slot_id: u8,
        tenant_id: u32,
        priority: u8,
        capability: CoreCapability,
        iommu: Option<IommuBinding>,
        now_tick: u64,
        lease_ticks: u64,
    ) -> Result<CapabilityLease, BrokerError> {
        let idx = slot_id as usize;
        if idx >= MAX_BROKER_SLOTS {
            return Err(BrokerError::InvalidSlot);
        }
        if tenant_id == 0
            || !capability.is_valid()
            || lease_ticks == 0
            || lease_ticks > MAX_LEASE_TICKS
        {
            return Err(BrokerError::InvalidRequest);
        }
        let expires_tick = now_tick
            .checked_add(lease_ticks)
            .ok_or(BrokerError::InvalidRequest)?;
        if self.slots[idx].state != BrokerSlotState::Empty {
            return Err(BrokerError::InvalidState(self.slots[idx].state));
        }
        if capability.anti_rollback_epoch < self.slots[idx].epoch_floor {
            return Err(BrokerError::AntiRollbackViolation);
        }
        let domain_id = if capability.requires_iommu {
            let Some(binding) = iommu else {
                return Err(BrokerError::InvalidIommu);
            };
            if !validate_iova_range(binding.base_iova, binding.size, binding.domain_id) {
                return Err(BrokerError::InvalidIommu);
            }
            let mut i = 0;
            while i < MAX_BROKER_SLOTS {
                if let Some(existing) = self.slots[i].iommu
                    && ranges_overlap(
                        existing.base_iova,
                        existing.size,
                        binding.base_iova,
                        binding.size,
                    )
                {
                    return Err(BrokerError::InvalidIommu);
                }
                i += 1;
            }
            binding.domain_id
        } else {
            0
        };
        let next_avail = self
            .available_budget
            .checked_sub(&capability.budget)
            .ok_or(BrokerError::InsufficientBudget)?;
        let generation = self.next_generation;
        self.next_generation = self.next_generation.saturating_add(1);
        let lease = CapabilityLease {
            generation,
            slot_id,
            tenant_id,
            domain_id,
            priority,
            expires_tick,
            capability,
        };
        self.available_budget = next_avail;
        let slot = &mut self.slots[idx];
        slot.state = BrokerSlotState::Reserved;
        slot.lease = Some(lease);
        slot.iommu = if capability.requires_iommu {
            iommu
        } else {
            None
        };
        slot.decoupled = true;
        Ok(lease)
    }

    /// Isolates IOMMU DMA/IOTLB (when required) and enters [`BrokerSlotState::Reconfiguring`].
    pub fn begin_reconfigure(&mut self, slot_id: u8, generation: u64) -> Result<(), BrokerError> {
        let idx = slot_id as usize;
        if idx >= MAX_BROKER_SLOTS {
            return Err(BrokerError::InvalidSlot);
        }
        let slot = &mut self.slots[idx];
        if slot.state != BrokerSlotState::Reserved {
            return Err(BrokerError::InvalidState(slot.state));
        }
        let Some(lease) = slot.lease else {
            return Err(BrokerError::InvalidState(slot.state));
        };
        if lease.generation != generation {
            return Err(BrokerError::GenerationMismatch);
        }
        slot.decoupled = true;
        if let Some(ref mut binding) = slot.iommu {
            binding.quiesce_dma();
            if !binding.invalidate_iotlb() {
                slot.state = BrokerSlotState::Faulted;
                return Err(BrokerError::IommuNotIsolated);
            }
        }
        slot.state = BrokerSlotState::Reconfiguring;
        Ok(())
    }

    /// Commits a reconfigured core, updates `epoch_floor`, releases isolation, and
    /// transitions to [`BrokerSlotState::Active`].
    pub fn commit_active(&mut self, slot_id: u8, generation: u64) -> Result<(), BrokerError> {
        let idx = slot_id as usize;
        if idx >= MAX_BROKER_SLOTS {
            return Err(BrokerError::InvalidSlot);
        }
        let slot = &mut self.slots[idx];
        if slot.state != BrokerSlotState::Reconfiguring || !slot.decoupled {
            return Err(BrokerError::InvalidState(slot.state));
        }
        let Some(lease) = slot.lease else {
            return Err(BrokerError::InvalidState(slot.state));
        };
        if lease.generation != generation {
            return Err(BrokerError::GenerationMismatch);
        }
        if let Some(ref mut binding) = slot.iommu
            && !binding.release_for_active()
        {
            slot.state = BrokerSlotState::Faulted;
            return Err(BrokerError::IommuNotIsolated);
        }
        slot.epoch_floor = lease.capability.anti_rollback_epoch;
        slot.decoupled = false;
        slot.state = BrokerSlotState::Active;
        Ok(())
    }

    /// Faults a slot fail-closed: asserts decoupler and holds budget until rollback.
    pub fn fault_slot(&mut self, slot_id: u8) -> Result<(), BrokerError> {
        let idx = slot_id as usize;
        if idx >= MAX_BROKER_SLOTS {
            return Err(BrokerError::InvalidSlot);
        }
        let slot = &mut self.slots[idx];
        slot.decoupled = true;
        slot.state = BrokerSlotState::Faulted;
        Ok(())
    }

    /// Preempts an active slot strictly when `requester_priority > holder_priority`,
    /// returning its budget, decoupling the bridge, and preserving `epoch_floor`.
    pub fn preempt_slot(&mut self, slot_id: u8, requester_priority: u8) -> Result<(), BrokerError> {
        let idx = slot_id as usize;
        if idx >= MAX_BROKER_SLOTS {
            return Err(BrokerError::InvalidSlot);
        }
        let slot = &mut self.slots[idx];
        if slot.state != BrokerSlotState::Active {
            return Err(BrokerError::InvalidState(slot.state));
        }
        let Some(lease) = slot.lease else {
            return Err(BrokerError::InvalidState(slot.state));
        };
        if requester_priority <= lease.priority {
            return Err(BrokerError::PreemptionDenied);
        }
        slot.decoupled = true;
        if let Some(ref mut binding) = slot.iommu {
            binding.quiesce_dma();
            let _ = binding.invalidate_iotlb();
        }
        let restored = self
            .available_budget
            .checked_add(&lease.capability.budget)
            .unwrap_or(self.total_budget);
        self.available_budget = restored;
        let slot = &mut self.slots[idx];
        slot.lease = None;
        slot.iommu = None;
        slot.state = BrokerSlotState::Empty;
        Ok(())
    }

    /// Rolls back a `Faulted`, `Reconfiguring`, or `Reserved` slot, restoring its
    /// budget and keeping `decoupled == true` and `epoch_floor` intact.
    pub fn rollback_slot(&mut self, slot_id: u8) -> Result<u64, BrokerError> {
        let idx = slot_id as usize;
        if idx >= MAX_BROKER_SLOTS {
            return Err(BrokerError::InvalidSlot);
        }
        let slot = &mut self.slots[idx];
        if !matches!(
            slot.state,
            BrokerSlotState::Faulted | BrokerSlotState::Reconfiguring | BrokerSlotState::Reserved
        ) {
            return Err(BrokerError::InvalidState(slot.state));
        }
        slot.decoupled = true;
        if let Some(ref mut binding) = slot.iommu {
            binding.quiesce_dma();
            let _ = binding.invalidate_iotlb();
        }
        if let Some(lease) = slot.lease {
            self.available_budget = self
                .available_budget
                .checked_add(&lease.capability.budget)
                .unwrap_or(self.total_budget);
        }
        let slot = &mut self.slots[idx];
        slot.lease = None;
        slot.iommu = None;
        slot.state = BrokerSlotState::Empty;
        Ok(slot.epoch_floor)
    }

    /// Reclaims all active or reserved leases expired at or before `now_tick`.
    pub fn reclaim_expired(&mut self, now_tick: u64) -> usize {
        let mut reclaimed = 0usize;
        let mut i = 0;
        while i < MAX_BROKER_SLOTS {
            let expired = matches!(
                self.slots[i].state,
                BrokerSlotState::Active | BrokerSlotState::Reserved
            ) && self.slots[i]
                .lease
                .is_some_and(|l| now_tick >= l.expires_tick);
            if expired {
                let lease = self.slots[i].lease;
                self.slots[i].decoupled = true;
                if let Some(ref mut binding) = self.slots[i].iommu {
                    binding.quiesce_dma();
                    let _ = binding.invalidate_iotlb();
                }
                if let Some(l) = lease {
                    self.available_budget = self
                        .available_budget
                        .checked_add(&l.capability.budget)
                        .unwrap_or(self.total_budget);
                }
                self.slots[i].lease = None;
                self.slots[i].iommu = None;
                self.slots[i].state = BrokerSlotState::Empty;
                reclaimed += 1;
            }
            i += 1;
        }
        reclaimed
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::capability::AccelCoreKind;
    #[cfg(not(loom))]
    use crate::latch::AtomicBrokerSlotLatch;

    fn sample_budget() -> FabricBudget {
        FabricBudget {
            luts: 100_000,
            bram_tiles: 256,
            dsp_slices: 512,
        }
    }

    fn sample_cap(id: u32, epoch: u64, luts: u32) -> CoreCapability {
        CoreCapability {
            core_id: id,
            kind: AccelCoreKind::VideoCodec,
            budget: FabricBudget {
                luts,
                bram_tiles: 32,
                dsp_slices: 64,
            },
            anti_rollback_epoch: epoch,
            digest_tag: [0x5A; 16],
            requires_iommu: true,
        }
    }

    #[test]
    fn lease_reconfigure_commit_preempt_conserves_budget() {
        let mut broker = FpgaBroker::new(BrokerTransportKind::PcieBar, sample_budget());
        let cap = sample_cap(1, 2, 40_000);
        let binding = IommuBinding::new(10, 0x3000_0000, 0x20_0000).unwrap();

        let lease = broker
            .lease_slot(0, 7, 4, cap, Some(binding), 100, 500)
            .unwrap();
        assert_eq!(broker.available_budget().luts, 60_000);
        broker.begin_reconfigure(0, lease.generation).unwrap();
        assert!(broker.slot(0).unwrap().decoupled);
        broker.commit_active(0, lease.generation).unwrap();
        assert!(!broker.slot(0).unwrap().decoupled);
        assert_eq!(broker.slot(0).unwrap().state, BrokerSlotState::Active);

        assert_eq!(
            broker.preempt_slot(0, 4),
            Err(BrokerError::PreemptionDenied)
        );
        broker.preempt_slot(0, 5).unwrap();
        assert_eq!(broker.available_budget(), sample_budget());
        assert_eq!(broker.slot(0).unwrap().epoch_floor, 2);
        assert!(broker.slot(0).unwrap().decoupled);
    }

    #[test]
    fn rejects_budget_overcommit_overlap_and_rollback() {
        let mut broker = FpgaBroker::new(BrokerTransportKind::CxlFlexBus, sample_budget());
        let b0 = IommuBinding::new(1, 0x4000_0000, 0x10_0000).unwrap();
        let b1 = IommuBinding::new(2, 0x4008_0000, 0x10_0000).unwrap();
        let b2 = IommuBinding::new(3, 0x5000_0000, 0x10_0000).unwrap();

        let l0 = broker
            .lease_slot(0, 1, 2, sample_cap(1, 5, 70_000), Some(b0), 0, 1000)
            .unwrap();
        // Overlap rejected.
        assert_eq!(
            broker.lease_slot(1, 2, 2, sample_cap(2, 1, 10_000), Some(b1), 0, 1000),
            Err(BrokerError::InvalidIommu)
        );
        // Budget overcommit rejected.
        assert_eq!(
            broker.lease_slot(1, 2, 2, sample_cap(2, 1, 40_000), Some(b2), 0, 1000),
            Err(BrokerError::InsufficientBudget)
        );
        broker.begin_reconfigure(0, l0.generation).unwrap();
        broker.commit_active(0, l0.generation).unwrap();
        broker.preempt_slot(0, 9).unwrap();

        // Anti-rollback floor preserved at 5.
        assert_eq!(
            broker.lease_slot(0, 3, 2, sample_cap(1, 4, 20_000), Some(b0), 10, 1000),
            Err(BrokerError::AntiRollbackViolation)
        );
    }

    #[test]
    fn fault_rollback_and_expiry_restore_budget() {
        let mut broker = FpgaBroker::new(BrokerTransportKind::UsbJtag, sample_budget());
        let b0 = IommuBinding::new(1, 0x6000_0000, 0x10_0000).unwrap();
        let _l = broker
            .lease_slot(0, 1, 1, sample_cap(3, 2, 25_000), Some(b0), 10, 100)
            .unwrap();
        broker.fault_slot(0).unwrap();
        assert_eq!(broker.slot(0).unwrap().state, BrokerSlotState::Faulted);
        assert!(broker.slot(0).unwrap().decoupled);
        assert_eq!(broker.rollback_slot(0).unwrap(), 0);
        assert_eq!(broker.available_budget(), sample_budget());

        let l2 = broker
            .lease_slot(1, 1, 1, sample_cap(4, 1, 25_000), Some(b0), 10, 100)
            .unwrap();
        broker.begin_reconfigure(1, l2.generation).unwrap();
        broker.commit_active(1, l2.generation).unwrap();
        assert_eq!(broker.reclaim_expired(109), 0);
        assert_eq!(broker.reclaim_expired(110), 1);
        assert_eq!(broker.available_budget(), sample_budget());
    }

    #[cfg(not(loom))]
    #[test]
    fn rejects_poison_iova_and_exercises_latch() {
        assert!(IommuBinding::new(1, 0xFFFF_FFFF, 0x1000).is_none());
        assert!(IommuBinding::new(0, 0x1000_0000, 0x1000).is_none());
        let latch = AtomicBrokerSlotLatch::new();
        let e1 = latch.try_lease().unwrap();
        assert_eq!(e1, 1);
        assert!(latch.try_begin_swap().is_err());
        latch.release(e1).unwrap();
        assert_eq!(latch.try_begin_swap().unwrap(), 1);
        assert_eq!(latch.latch_fault(), 1);
        assert_eq!(latch.rollback().unwrap(), 2);
    }
}
