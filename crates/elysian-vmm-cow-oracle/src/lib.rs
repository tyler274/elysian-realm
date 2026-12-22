//! Pure-safe `#![no_std]` oracle for `elysia-bhyve` CoW checkpoint/resume and
//! AMD SVM PML, RMPOPT, `guest_memfd`, and IOMMU PerfOpt invariants.

#![no_std]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod cow_checkpoint;
pub mod svm_oracle;

#[cfg(kani)]
mod kani_proofs;

#[cfg(all(test, loom))]
mod loom_tests;

pub use cow_checkpoint::{
    CowEpochTable, VcpuRestoreError, VcpuStateSnapshot, verify_checkpoint_restore,
};
pub use svm_oracle::{
    FolioDomain, FolioTransitionError, GuestMemfdFolio, IommuPerfOptConfig, PmlError, PmlRing,
    RmpOptEntry, RmpOptTable, validate_iommu_perfopt,
};
