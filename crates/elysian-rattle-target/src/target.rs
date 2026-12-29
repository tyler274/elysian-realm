//! Freestanding `no_std` cross-ISA kernel target specification and UEFI
//! handover parity validator (`ElyLD` + `ElyMalloc`, zero `musl`/`mimalloc`).

use elysian_aarch64_model::AAPCS64_SP_ALIGN;
use elysian_riscv64_model::SP_ALIGN_LP64;
use elysian_uefi_model::{
    HandoverContract, Tpm2PcrBank, UefiArch, UefiBootState, validate_handover,
};

use crate::RattleTargetError;

/// Maximum permitted kernel code-section budget for a single verified unit (64 MiB).
pub const MAX_TARGET_CODE_BYTES: u64 = 64 * 1024 * 1024;

/// Supported freestanding kernel target architectures.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum TargetArch {
    /// Freestanding `x86_64` kernel target (`x86_64-elysia-none`).
    X86_64,
    /// Freestanding `aarch64` kernel target (`aarch64-elysia-none`).
    AArch64,
    /// Freestanding `riscv64` kernel target (`riscv64-elysia-none`).
    RiscV64,
}

impl TargetArch {
    /// Maps this target architecture to its corresponding UEFI handover architecture,
    /// or `None` when no upstream UEFI target exists (currently `RiscV64`).
    #[must_use]
    pub const fn try_uefi_arch(self) -> Option<UefiArch> {
        match self {
            Self::X86_64 => Some(UefiArch::X86_64),
            Self::AArch64 => Some(UefiArch::AArch64),
            Self::RiscV64 => None,
        }
    }
}

/// Panic handling strategy for freestanding kernel targets.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum PanicStrategy {
    /// Immediate abort (required for freestanding kernels).
    Abort,
    /// Stack unwinding (rejected for freestanding kernel targets).
    Unwind,
}

/// Freestanding `no_std` kernel target specification validated before codegen.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TargetSpec {
    /// Target triple string.
    pub triple: String,
    /// Target CPU architecture.
    pub arch: TargetArch,
    /// Must be `true` (`no_std` freestanding target).
    pub no_std: bool,
    /// Linker name (must be `"ElyLD"`).
    pub linker: String,
    /// Allocator name (must be `"ElyMalloc"`).
    pub allocator: String,
    /// Panic strategy (must be [`PanicStrategy::Abort`]).
    pub panic_strategy: PanicStrategy,
    /// Must be `true` on `x86_64` kernel targets so IRQs never clobber the red-zone.
    pub red_zone_disabled: bool,
    /// Stack alignment in bytes (at least `16`, power of two).
    pub stack_align: u64,
    /// Maximum allowed code budget in bytes (`1..=MAX_TARGET_CODE_BYTES`).
    pub max_code_bytes: u64,
    /// Whether measured boot handover (TPM2 PCR extension) is mandatory.
    pub requires_measured_handover: bool,
    /// Forbidden legacy runtime components replaced by `ElyLD`/`ElyMalloc`.
    pub active_legacy_deps: Vec<String>,
}

/// Returns the canonical freestanding `x86_64-elysia-none` kernel target spec.
#[must_use]
pub fn x86_64_elysia_target() -> TargetSpec {
    TargetSpec {
        triple: "x86_64-elysia-none".to_string(),
        arch: TargetArch::X86_64,
        no_std: true,
        linker: "ElyLD".to_string(),
        allocator: "ElyMalloc".to_string(),
        panic_strategy: PanicStrategy::Abort,
        red_zone_disabled: true,
        stack_align: 16,
        max_code_bytes: MAX_TARGET_CODE_BYTES,
        requires_measured_handover: true,
        active_legacy_deps: Vec::new(),
    }
}

/// Returns the canonical freestanding `aarch64-elysia-none` kernel target spec.
#[must_use]
pub fn aarch64_elysia_target() -> TargetSpec {
    TargetSpec {
        triple: "aarch64-elysia-none".to_string(),
        arch: TargetArch::AArch64,
        no_std: true,
        linker: "ElyLD".to_string(),
        allocator: "ElyMalloc".to_string(),
        panic_strategy: PanicStrategy::Abort,
        red_zone_disabled: true,
        stack_align: AAPCS64_SP_ALIGN,
        max_code_bytes: MAX_TARGET_CODE_BYTES,
        requires_measured_handover: true,
        active_legacy_deps: Vec::new(),
    }
}

/// Returns the canonical freestanding `riscv64-elysia-none` kernel target spec.
#[must_use]
pub fn riscv64_elysia_target() -> TargetSpec {
    TargetSpec {
        triple: "riscv64-elysia-none".to_string(),
        arch: TargetArch::RiscV64,
        no_std: true,
        linker: "ElyLD".to_string(),
        allocator: "ElyMalloc".to_string(),
        panic_strategy: PanicStrategy::Abort,
        red_zone_disabled: true,
        stack_align: SP_ALIGN_LP64,
        max_code_bytes: MAX_TARGET_CODE_BYTES,
        requires_measured_handover: true,
        active_legacy_deps: Vec::new(),
    }
}

fn is_forbidden_legacy_dep(dep: &str) -> bool {
    let low = dep.to_ascii_lowercase();
    matches!(
        low.as_str(),
        "musl" | "mimalloc" | "glibc" | "libc" | "ld.so" | "bazelisk"
    )
}

/// Validates a freestanding cross-ISA kernel target specification.
pub fn validate_target_spec(spec: &TargetSpec) -> Result<(), RattleTargetError> {
    if !spec.no_std {
        return Err(RattleTargetError::InvalidTarget(
            "kernel target must be freestanding no_std",
        ));
    }
    let expected_triple = match spec.arch {
        TargetArch::X86_64 => "x86_64-elysia-none",
        TargetArch::AArch64 => "aarch64-elysia-none",
        TargetArch::RiscV64 => "riscv64-elysia-none",
    };
    if spec.triple != expected_triple {
        return Err(RattleTargetError::InvalidTarget(
            "triple does not match canonical freestanding target arch",
        ));
    }
    if spec.linker != "ElyLD" {
        return Err(RattleTargetError::InvalidTarget(
            "freestanding kernel target must link with ElyLD",
        ));
    }
    if spec.allocator != "ElyMalloc" {
        return Err(RattleTargetError::InvalidTarget(
            "freestanding kernel target must allocate with ElyMalloc",
        ));
    }
    if spec.panic_strategy != PanicStrategy::Abort {
        return Err(RattleTargetError::InvalidTarget(
            "freestanding kernel target requires panic = abort",
        ));
    }
    if spec.arch == TargetArch::X86_64 && !spec.red_zone_disabled {
        return Err(RattleTargetError::InvalidTarget(
            "x86_64 kernel target must disable the red-zone",
        ));
    }
    let min_align = match spec.arch {
        TargetArch::X86_64 => 16,
        TargetArch::AArch64 => AAPCS64_SP_ALIGN,
        TargetArch::RiscV64 => SP_ALIGN_LP64,
    };
    if spec.stack_align < min_align || !spec.stack_align.is_power_of_two() {
        return Err(RattleTargetError::InvalidTarget(
            "stack alignment must be a power of two >= 16",
        ));
    }
    if spec.max_code_bytes == 0 || spec.max_code_bytes > MAX_TARGET_CODE_BYTES {
        return Err(RattleTargetError::InvalidTarget(
            "max_code_bytes must be within 1..=MAX_TARGET_CODE_BYTES",
        ));
    }
    if spec
        .active_legacy_deps
        .iter()
        .any(|d| is_forbidden_legacy_dep(d))
    {
        return Err(RattleTargetError::InvalidTarget(
            "legacy dependency (musl/mimalloc/glibc/libc/ld.so/bazelisk) forbidden",
        ));
    }
    Ok(())
}

/// Validates target spec parity and delegates pre-boot handover checks to
/// `elysian-uefi-model`.
pub fn validate_target_handover(
    spec: &TargetSpec,
    boot: &UefiBootState,
    pcr_bank: &Tpm2PcrBank,
    contract: HandoverContract,
) -> Result<(), RattleTargetError> {
    validate_target_spec(spec)?;
    let Some(expected_uefi_arch) = spec.arch.try_uefi_arch() else {
        return Err(RattleTargetError::HandoverRejected(
            "UEFI handover is not defined for riscv64-elysia-none",
        ));
    };
    if contract.arch != expected_uefi_arch {
        return Err(RattleTargetError::HandoverRejected(
            "UEFI handover architecture does not match target spec",
        ));
    }
    if spec.requires_measured_handover && !contract.require_measured_boot {
        return Err(RattleTargetError::HandoverRejected(
            "target spec requires measured boot PCR enforcement",
        ));
    }
    validate_handover(boot, pcr_bank, contract)
        .map_err(|_| RattleTargetError::HandoverRejected("elysian-uefi-model rejected handover"))
}
