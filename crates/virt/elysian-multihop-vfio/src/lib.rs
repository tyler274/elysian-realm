//! Pure-safe `#![no_std]` policy and state-machine model for 2-hop
//! `L0 -> L1 Elysia -> L2 Elysia` VFIO/USB/PCIe passthrough, nested AMD-Vi
//! vIOMMU strict DMA-domain revocation, the M28.6 host-storage denylist, and
//! a fail-closed host-restore trap.

#![cfg_attr(not(any(test, loom)), no_std)]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

extern crate alloc;

pub mod denylist;
pub mod latch;
pub mod restore;
pub mod viommu;

#[cfg(kani)]
mod kani_proofs;

#[cfg(all(test, loom))]
mod loom_tests;

pub use denylist::{
    AMD_RAPHAEL_IGPU_DEVICE_ID, AMD_RAPHAEL_IGPU_VENDOR_ID, DenylistViolation, DeviceId, Hop,
    PassthroughCandidate, RTL9210_DEVICE_ID, RTL9210_VENDOR_ID, RTX_4090_AUDIO_DEVICE_ID,
    RTX_4090_DEVICE_ID, RTX_4090_VENDOR_ID, SAMSUNG_980_PRO_DEVICE_ID, SAMSUNG_990_PRO_DEVICE_ID,
    SAMSUNG_VENDOR_ID, is_denied_host_storage_pci, is_opt_in_pci_allowlisted,
    is_protected_boot_mount, is_protected_pool, validate_device_for_hop, validate_multihop_device,
    validate_paired_gpu_audio,
};
pub use latch::{
    AtomicMultihopLatch, LATCH_FAULTED, LATCH_L0_L1_BOUND, LATCH_L1_IOTLB_INV, LATCH_L1_L2_BOUND,
    LATCH_L1_QUIESCED, LATCH_L2_IOTLB_INV, LATCH_L2_QUIESCED, LATCH_RESTORED,
    LATCH_REVOKE_ALL_MASK,
};
pub use restore::{HostRestoreTrap, RestoreError, RestoreFault, RestoreState};
pub use viommu::{
    DmaPerm, IOVA_MAX_ADDR, IOVA_PAGE_SIZE, IovaMapping, MMIO_POISON_32, MMIO_POISON_64,
    NestedViommu, VIOMMU_MAX_MAPPINGS, ViommuError, is_valid_iova_range,
};
