//! Clean-room typed module and derivation IR with policy-enforced deterministic
//! lowering to [`elynix_drv::Derivation`] (`DAB-3292`, Milestone M48.1).

#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod latch;
pub mod lowering;
pub mod types;

#[cfg(kani)]
mod kani_proofs;

#[cfg(all(test, loom))]
mod loom_tests;

pub use latch::{
    AtomicLoweringLatch, LOWERING_COUNT_MASK, LOWERING_EPOCH_MASK, LOWERING_EPOCH_SHIFT,
    LOWERING_FAULT_BIT, pack_lowering_latch, unpack_lowering_latch,
};
pub use lowering::{
    is_caps_allowed, is_lower_hex_64, is_pci_denied, lower_drv, lower_module, validate_store_path,
};
pub use types::{
    DENIED_PCI_SAMSUNG_A80A, DENIED_PCI_SAMSUNG_A80C, InputRef, LicenseTag, LoweringError,
    MAX_ENV_VARS, MAX_INPUT_REFS, MAX_MODULE_DRVS, MAX_OUTPUTS, MAX_PATH_BYTES, PolicyConstraint,
    TargetTriple, TypedDrv, TypedModule,
};
