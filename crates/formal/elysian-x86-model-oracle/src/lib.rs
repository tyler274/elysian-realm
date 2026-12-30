//! Formal x86-64 machine model (`x86-model`) MMIO/PAT/DMA extension and Elysia
//! kernel boot/SVM oracle (`M50.3`, `DAB-3415`).
//!
//! All validators are deterministic, overflow-safe, and free of `unsafe` code.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod latch;
pub mod memory_bus;
pub mod runner;
pub mod svm_paging;

#[cfg(kani)]
mod kani_proofs;
#[cfg(all(test, loom))]
mod loom_tests;

pub use latch::{
    AtomicX86OracleLatch, X86_ORACLE_COUNT_MASK, X86_ORACLE_EPOCH_MASK, X86_ORACLE_EPOCH_SHIFT,
    X86_ORACLE_FAULT_BIT, pack_oracle_latch, unpack_oracle_latch,
};
pub use memory_bus::{
    DENYLISTED_PCI_DEVICES, DmaBusState, DmaDirection, DmaTransaction, MAX_DMA_LEN_BYTES,
    MAX_PHYS_ADDR, MemoryType, MmioAccess, MmioRegion, PAGE_SIZE_4K, PatMsr, PciBar, PciDeviceId,
    effective_memory_type, is_pci_denylisted, regions_disjoint, validate_mmio_access,
    validate_pci_bar,
};
pub use runner::{
    FORBIDDEN_HOST_PREFIXES, MAX_X86_RUN_ARG_BYTES, MAX_X86_RUN_ARGS, MAX_X86_RUN_MEM_MIB,
    MAX_X86_RUN_PATH_BYTES, MAX_X86_RUN_STEPS, MAX_X86_RUN_TIMEOUT_MS, MAX_X86_RUN_VCPUS,
    X86RunConfig, X86RunDecision, build_x86_run_argv, validate_confined_path,
    validate_x86_run_config,
};
pub use svm_paging::{
    CR0_CD, CR0_NW, CR0_PE, CR0_PG, CR0_WP, CR4_LA57, CR4_PAE, CR4_PCIDE, Cr3Switch, EFER_LMA,
    EFER_LME, EFER_NXE, EFER_SVME, MAX_PCID, MAX_SVM_ASID, NPF_INFO_EXECUTE, NPF_INFO_PRESENT,
    NPF_INFO_RESERVED, NPF_INFO_USER, NPF_INFO_WRITE, NptExitClass, PAGE_SIZE_1G, PAGE_SIZE_2M,
    PageMapping, PageSize, VMCB_INTERCEPT_SHUTDOWN, VMCB_INTERCEPT_VMRUN, VmcbState,
    is_canonical_va, validate_cr3_switch, validate_npt_transition, validate_page_mapping,
    validate_vmcb_entry,
};

/// Errors produced by `elysian-x86-model-oracle` validators and state machines.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum X86OracleError {
    /// Path is empty, relative, too long, contains illegal bytes/components, or escapes root.
    InvalidBoxPath,
    /// Path targets a forbidden host root prefix.
    ForbiddenHostPath,
    /// `x86-run` step, memory, timeout, vCPU, or argument limit exceeded or zero.
    RunBoundExceeded,
    /// An `x86-run` argument contains disallowed control bytes or restricted flags.
    InvalidRunArg,
    /// `IA32_PAT` MSR contains a reserved memory-type encoding.
    ReservedPatEncoding,
    /// Effective MTRR+PAT combination is architecturally invalid or unsupported.
    InvalidMemoryTypeCombo,
    /// PCI device vendor/device ID is on the unconditional `M28.6` denylist.
    DenylistedPciDevice,
    /// BAR/MMIO region size, alignment, overlap, or physical address range is invalid.
    InvalidBarOrMmio,
    /// MMIO access width, alignment, bounds, or memory type violates bus safety.
    InvalidMmioAccess,
    /// DMA transition, domain, direction, alignment, or bounds check failed.
    InvalidDmaTransition,
    /// VMCB entry consistency check failed.
    InvalidVmcbState,
    /// Nested-paging transition or `#NPF` fault info failed validation.
    InvalidNptTransition,
    /// CR3 physical address, PCID, or canonical virtual address check failed.
    InvalidCr3Switch,
    /// Page mapping violates alignment, overflow bounds, or W^X policy.
    InvalidPageMapping,
}
