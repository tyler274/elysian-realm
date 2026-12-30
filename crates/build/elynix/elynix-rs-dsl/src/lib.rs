//! Clean-room typed Rust derivation DSL with `ZeroIfd`/`HasIfd` typestate,
//! compile-time PCI/storage denylist, and deterministic lowering to
//! [`elynix_typed_ir::TypedModule`] and [`elynix_drv::Derivation`] (`DAB-3293`,
//! Milestone M48.2).

#![cfg_attr(feature = "nightly-dsl", feature(adt_const_params, const_trait_impl))]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod drv;
pub mod latch;
pub mod typestate;

#[cfg(feature = "nightly-dsl")]
pub mod nightly;

#[cfg(kani)]
mod kani_proofs;

#[cfg(all(test, loom))]
mod loom_tests;

pub use drv::{
    DENIED_PCI_A80A, DENIED_PCI_A80C, Drv, MAX_DRV_ARGS, assert_pci_allowed, build_module,
    is_pci_allowed, is_storage_path_allowed, lower_module_to_drv, validate_args_count,
};
pub use latch::{
    AtomicDslLatch, DSL_COUNT_MASK, DSL_EPOCH_MASK, DSL_EPOCH_SHIFT, DSL_FAULT_BIT, pack_dsl_latch,
    unpack_dsl_latch,
};
pub use typestate::{
    Aarch64, Apache2, ArchMarker, Bsd2, Bsd3, DslError, Elysia, HasIfd, IfdState, Isc,
    LicenseMarker, Linux, Mit, MitOrApache2, OsMarker, Restricted, X86_64, ZeroIfd, resolve_target,
};
