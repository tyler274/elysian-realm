//! Freestanding `no_std` cross-ISA Rattle kernel target specification,
//! low-level ABI/MMIO/privileged-assembly contract checkers, clean-cache
//! `antt-core` verdict binding, deterministic 4-model trace export, and
//! verified pure-safe pilot models (`DAB-3419`, Milestone `M50.6`;
//! extended in `DAB-3458`, Milestone `M56.1`).

#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod cross_isa;
pub mod latch;
pub mod layout;
pub mod pilots;
pub mod target;
pub mod verdict;

#[cfg(kani)]
mod kani_proofs;
#[cfg(all(test, loom))]
mod loom_tests;

pub use cross_isa::{
    CrossIsaTrace, MAX_TRACE_EVENTS, MAX_TRACE_JSON_BYTES, ModelCheckKind, ModelDomain,
    TRACE_SCHEMA_VERSION, TraceEvent, bind_cross_isa_verdict_and_trace, probe_aarch64_stage1,
    probe_riscv64_hwprobe, probe_riscv64_pmp, probe_riscv64_rvv, probe_riscv64_sv39,
    probe_uefi_handover_event, probe_x86_canonical_va,
};

pub use latch::{
    AtomicRattleTargetLatch, MAX_RATTLE_EPOCH, MAX_RATTLE_VERIFIED, RATTLE_EPOCH_MASK,
    RATTLE_EPOCH_SHIFT, RATTLE_FAULT_BIT, RATTLE_VERIFIED_MASK, pack_rattle_latch,
    unpack_rattle_latch,
};
pub use layout::{
    AsmFnContract, FieldLayout, MAX_ASM_CLOBBERS, MAX_ASM_INPUTS, MAX_ENUM_VARIANTS, MAX_FIELDS,
    MAX_STRUCT_BYTES, PackedStructContract, PrivilegeLevel, ReprCEnumContract, ReprCEnumVariant,
    VolatileMmioContract, validate_asm_fn, validate_packed_struct, validate_repr_c_enum,
    validate_volatile_mmio,
};
pub use pilots::{
    MAX_QUARANTINE_DEPTH, MAX_SCRUB_BYTES, MAX_SLAB_CLASS_BYTES, MAX_SLAB_SLOTS,
    MIN_SLAB_CLASS_BYTES, ScrubIsa, ScrubKernelSpec, ScrubPlan, SlabQuarantineState, SlabToken,
    SlotState, scrub_buffer_safe, validate_scrub_kernel,
};
pub use target::{
    MAX_TARGET_CODE_BYTES, PanicStrategy, TargetArch, TargetSpec, aarch64_elysia_target,
    riscv64_elysia_target, validate_target_handover, validate_target_spec, x86_64_elysia_target,
};
pub use verdict::{
    VerdictBinding, VerifiedVerdict, bind_antt_verdict, verify_zero_c_swap_blueprint,
};

/// Errors returned by `elysian-rattle-target` validators and pilot models.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RattleTargetError {
    /// Target triple or freestanding configuration violated policy.
    InvalidTarget(&'static str),
    /// UEFI pre-boot handover check failed.
    HandoverRejected(&'static str),
    /// `repr(packed)` struct layout contract was invalid.
    InvalidPackedStruct(&'static str),
    /// `repr(C)` enum discriminant or exhaustiveness check failed.
    InvalidEnum(&'static str),
    /// Volatile MMIO access or caching attribute violated safety rules.
    InvalidMmio(&'static str),
    /// Privileged kernel `asm fn` contract failed verification.
    InvalidAsmFn(&'static str),
    /// Clean-cache `antt-core` verdict binding failed.
    VerdictRejected(String),
    /// Deterministic cross-ISA model trace validation or export failed.
    TraceRejected(&'static str),
    /// Slab/quarantine allocator invariant, handle, or capacity error.
    SlabError(&'static str),
    /// Memory-scrubber kernel contract or buffer check failed.
    ScrubError(&'static str),
    /// Single-word target latch is permanently faulted or saturated.
    Faulted,
}

impl core::fmt::Display for RattleTargetError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::InvalidTarget(msg) => write!(f, "invalid target spec: {msg}"),
            Self::HandoverRejected(msg) => write!(f, "UEFI handover rejected: {msg}"),
            Self::InvalidPackedStruct(msg) => write!(f, "invalid repr(packed) contract: {msg}"),
            Self::InvalidEnum(msg) => write!(f, "invalid repr(C) enum contract: {msg}"),
            Self::InvalidMmio(msg) => write!(f, "invalid volatile MMIO contract: {msg}"),
            Self::InvalidAsmFn(msg) => write!(f, "invalid privileged asm fn contract: {msg}"),
            Self::VerdictRejected(msg) => write!(f, "verdict rejected: {msg}"),
            Self::TraceRejected(msg) => write!(f, "cross-ISA trace rejected: {msg}"),
            Self::SlabError(msg) => write!(f, "slab/quarantine error: {msg}"),
            Self::ScrubError(msg) => write!(f, "scrub kernel error: {msg}"),
            Self::Faulted => write!(f, "rattle target latch is faulted"),
        }
    }
}

impl std::error::Error for RattleTargetError {}
