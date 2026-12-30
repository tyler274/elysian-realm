//! Clean-room formal UEFI 2.10+ and pre-boot machine model
//! (`DAB-3417`, Milestone `M50.5`) for `PhiLia093` and `ElyLD-PE`.
//!
//! Covers:
//! - [`memory`]: page-aligned non-overlapping memory map & monotonic `map_key`.
//! - [`boot`]: `EFI_SYSTEM_TABLE` / `EFI_BOOT_SERVICES` lifecycle & `ExitBootServices`.
//! - [`secureboot`]: `PK`/`KEK`/`db`/`dbx` policy, mode transitions, and SBAT.
//! - [`pe_uki`]: PE32+/COFF and UKI section validation (`x86_64` & `aarch64`).
//! - [`tpm`]: TPM2 PCR `0..=7` SHA-256 extend chains and event-log replay.
//! - [`handover`]: dual-arch `PhiLia093 -> Elysia` handover contract.
//! - [`latch`]: single-word lock-free absorbing [`AtomicUefiLatch`].

#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod boot;
pub mod handover;
pub mod latch;
pub mod memory;
pub mod pe_uki;
pub mod secureboot;
pub mod tpm;

#[cfg(kani)]
mod kani_proofs;

#[cfg(all(test, loom))]
mod loom_tests;

pub use boot::{SystemTableHeader, UefiBootState, UefiError, UefiPhase};
pub use handover::{FramebufferInfo, HandoverContract, UefiArch, validate_handover};
pub use latch::{
    AtomicUefiLatch, UEFI_EXITED_BIT, UEFI_FAULT_BIT, UEFI_MAP_KEY_MASK, pack_uefi_latch,
    unpack_uefi_latch,
};
pub use memory::{
    EFI_PAGE_SIZE, EfiMemoryType, MAX_MEMORY_DESCRIPTORS, MemoryDescriptor, MemoryMap,
};
pub use pe_uki::{
    IMAGE_FILE_MACHINE_ARM64, IMAGE_FILE_MACHINE_X64, PE32_PLUS_MAGIC, PeUkiInfo, UkiSections,
    validate_pe_uki,
};
pub use secureboot::{
    MAX_DB_ENTRIES, SbatComponent, SecureBootMode, SecureBootState, SignatureDb, VerifyDecision,
};
pub use tpm::{MAX_TPM_EVENTS, NUM_PCRS, Tpm2PcrBank, TpmEvent, sha256};
