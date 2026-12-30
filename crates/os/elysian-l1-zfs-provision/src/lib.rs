//! Pure-safe `#![no_std]` (`+ alloc`) autonomous L1 encrypted OpenZFS
//! provisioning planner and safety gate (`DAB-1489`, `M30.3`).
//!
//! Composes directly with [`elysian_cutover_gate`] (`M28.6`) to block
//! `144d:a80a`, `144d:a80c`, protected host pools, and unguarded real-device
//! operations.

#![cfg_attr(not(any(test, loom)), no_std)]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

extern crate alloc;

pub mod guard;
pub mod layout;
pub mod state;

#[cfg(kani)]
mod kani_proofs;

#[cfg(all(test, loom))]
mod loom_tests;

pub use elysian_cutover_gate::{
    DENY_SAMSUNG_980_PRO_DEVICE, DENY_SAMSUNG_980_PRO_VENDOR, DENY_SAMSUNG_990_PRO_DEVICE,
    DENY_SAMSUNG_990_PRO_VENDOR, OPTIN_RTL9210_DEVICE, OPTIN_RTL9210_VENDOR, PciBdf, PciId,
    PolicyError, StorageBackingRole, evaluate_host_storage_denylist,
    evaluate_passthrough_candidate,
};
pub use guard::{
    ProvisionError, ProvisionPlan, ProvisionTarget, TargetMode, build_provision_plan,
    validate_real_0bda_9210_target, validate_virtual_nvme_image,
};
pub use layout::{
    DEFAULT_ENCRYPTION_CIPHER, DEFAULT_KEY_FORMAT, DatasetSpec, L1_ASHIFT, L1_CHILD_SPECS,
    L1_POOL_NAME, L1_ROOT_DATASET, MAX_ASHIFT, MAX_VIRTUAL_IMAGE_BYTES, MIN_ASHIFT,
    MIN_VIRTUAL_IMAGE_BYTES, PROVISION_SENTINEL, REQUIRED_CHILD_COUNT, VM_DISK_DIR_PREFIX,
    is_protected_host_pool_name, validate_dataset_name, validate_keylocation, validate_pool_config,
};
pub use state::{AtomicProvisionLatch, LatchError, ProvisionPhase};
