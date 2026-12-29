//! Validators for `repr(packed)` structs, `repr(C)` enums, volatile MMIO
//! constraints, and privileged kernel `asm fn` contracts.

use elysian_aarch64_model::{
    AccessKind, BarrierOp, INSN_BTI_C, INSN_BTI_J, INSN_BTI_JC, LandingPad, SimdContract,
    barrier_orders, validate_rattle_module,
};
use elysian_riscv64_model::{MAX_PA_BITS as RV64_MAX_PA_BITS, validate_sp_align};
use elysian_x86_model_oracle::{
    MemoryType, MmioAccess, MmioRegion, PatMsr, effective_memory_type, validate_mmio_access,
};

use crate::RattleTargetError;
use crate::target::TargetArch;

/// Maximum fields permitted in one `repr(packed)` contract.
pub const MAX_FIELDS: usize = 64;
/// Maximum variants permitted in one `repr(C)` enum contract.
pub const MAX_ENUM_VARIANTS: usize = 64;
/// Maximum declared byte size of a `repr(packed)` struct contract.
pub const MAX_STRUCT_BYTES: u64 = 16_384;
/// Maximum inputs permitted on a privileged kernel `asm fn` contract.
pub const MAX_ASM_INPUTS: u8 = 16;
/// Maximum clobbers permitted on a privileged kernel `asm fn` contract.
pub const MAX_ASM_CLOBBERS: u8 = 32;

/// Layout description of a single field inside a `repr(packed)` struct.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FieldLayout {
    /// Field identifier.
    pub name: String,
    /// Byte offset from struct base.
    pub offset: u64,
    /// Field byte size (`> 0`).
    pub size: u64,
    /// Field natural alignment (`power of two`).
    pub align: u64,
    /// Whether this field prohibits direct reference creation (must read/write by value).
    pub forbids_direct_ref: bool,
}

/// Contract describing a `repr(packed)` hardware/wire structure.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PackedStructContract {
    /// Struct name.
    pub name: String,
    /// Ordered field layouts.
    pub fields: Vec<FieldLayout>,
    /// Total declared struct byte size.
    pub declared_size: u64,
    /// Total declared struct alignment (must be `1` for `repr(packed)`).
    pub declared_align: u64,
}

/// Validates a `repr(packed)` struct layout contract.
pub fn validate_packed_struct(contract: &PackedStructContract) -> Result<(), RattleTargetError> {
    if contract.name.is_empty() {
        return Err(RattleTargetError::InvalidPackedStruct(
            "struct name must be non-empty",
        ));
    }
    if contract.fields.is_empty() || contract.fields.len() > MAX_FIELDS {
        return Err(RattleTargetError::InvalidPackedStruct(
            "field count must be within 1..=MAX_FIELDS",
        ));
    }
    if contract.declared_align != 1 {
        return Err(RattleTargetError::InvalidPackedStruct(
            "repr(packed) struct alignment must be 1",
        ));
    }
    if contract.declared_size == 0 || contract.declared_size > MAX_STRUCT_BYTES {
        return Err(RattleTargetError::InvalidPackedStruct(
            "declared_size must be within 1..=MAX_STRUCT_BYTES",
        ));
    }

    let mut cursor = 0u64;
    for (idx, field) in contract.fields.iter().enumerate() {
        if field.name.is_empty()
            || contract.fields[..idx]
                .iter()
                .any(|prev| prev.name == field.name)
        {
            return Err(RattleTargetError::InvalidPackedStruct(
                "field names must be non-empty and unique",
            ));
        }
        if field.size == 0 || field.align == 0 || !field.align.is_power_of_two() {
            return Err(RattleTargetError::InvalidPackedStruct(
                "field size must be > 0 and align must be a power of two",
            ));
        }
        if !field.forbids_direct_ref && !field.offset.is_multiple_of(field.align) {
            return Err(RattleTargetError::InvalidPackedStruct(
                "unaligned packed field must forbid direct references",
            ));
        }
        if field.offset < cursor {
            return Err(RattleTargetError::InvalidPackedStruct(
                "packed fields must be strictly monotonic and non-overlapping",
            ));
        }
        let end =
            field
                .offset
                .checked_add(field.size)
                .ok_or(RattleTargetError::InvalidPackedStruct(
                    "field end offset overflow",
                ))?;
        if end > contract.declared_size {
            return Err(RattleTargetError::InvalidPackedStruct(
                "field extends past declared_size",
            ));
        }
        cursor = end;
    }
    Ok(())
}

/// One variant inside a `repr(C)` enum contract.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReprCEnumVariant {
    /// Variant name.
    pub name: String,
    /// Explicit discriminant value.
    pub discriminant: i128,
}

/// Contract describing a C-layout (`repr(C)` or `repr(u8..u64/i8..i64)`) enum.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReprCEnumContract {
    /// Enum name.
    pub name: String,
    /// Backing tag size in bytes (`1`, `2`, `4`, or `8`).
    pub tag_size: u8,
    /// Whether the backing tag is signed.
    pub signed: bool,
    /// Declared variants.
    pub variants: Vec<ReprCEnumVariant>,
    /// Whether downstream matching enforces exhaustiveness (rejecting unknown wire tags).
    pub exhaustive_match: bool,
}

fn discriminant_bounds(tag_size: u8, signed: bool) -> Option<(i128, i128)> {
    match (tag_size, signed) {
        (1, false) => Some((0, i128::from(u8::MAX))),
        (2, false) => Some((0, i128::from(u16::MAX))),
        (4, false) => Some((0, i128::from(u32::MAX))),
        (8, false) => Some((0, i128::from(u64::MAX))),
        (1, true) => Some((i128::from(i8::MIN), i128::from(i8::MAX))),
        (2, true) => Some((i128::from(i16::MIN), i128::from(i16::MAX))),
        (4, true) => Some((i128::from(i32::MIN), i128::from(i32::MAX))),
        (8, true) => Some((i128::from(i64::MIN), i128::from(i64::MAX))),
        _ => None,
    }
}

/// Validates a `repr(C)` enum contract against range, uniqueness, and exhaustiveness.
pub fn validate_repr_c_enum(contract: &ReprCEnumContract) -> Result<(), RattleTargetError> {
    if contract.name.is_empty() {
        return Err(RattleTargetError::InvalidEnum(
            "enum name must be non-empty",
        ));
    }
    if !contract.exhaustive_match {
        return Err(RattleTargetError::InvalidEnum(
            "repr(C) enum contract must enforce exhaustive matching",
        ));
    }
    let Some((min_val, max_val)) = discriminant_bounds(contract.tag_size, contract.signed) else {
        return Err(RattleTargetError::InvalidEnum(
            "tag_size must be 1, 2, 4, or 8 bytes",
        ));
    };
    if contract.variants.is_empty() || contract.variants.len() > MAX_ENUM_VARIANTS {
        return Err(RattleTargetError::InvalidEnum(
            "variant count must be within 1..=MAX_ENUM_VARIANTS",
        ));
    }
    for (idx, variant) in contract.variants.iter().enumerate() {
        if variant.name.is_empty()
            || contract.variants[..idx]
                .iter()
                .any(|prev| prev.name == variant.name)
        {
            return Err(RattleTargetError::InvalidEnum(
                "variant names must be non-empty and unique",
            ));
        }
        if variant.discriminant < min_val || variant.discriminant > max_val {
            return Err(RattleTargetError::InvalidEnum(
                "variant discriminant outside backing tag range",
            ));
        }
        if contract.variants[..idx]
            .iter()
            .any(|prev| prev.discriminant == variant.discriminant)
        {
            return Err(RattleTargetError::InvalidEnum(
                "duplicate enum discriminant",
            ));
        }
    }
    Ok(())
}

/// Contract for a volatile MMIO access checked against architecture memory models.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VolatileMmioContract {
    /// Target architecture.
    pub arch: TargetArch,
    /// Physical MMIO aperture and effective caching type.
    pub region: MmioRegion,
    /// Individual bus read/write access descriptor.
    pub access: MmioAccess,
    /// Optional x86-64 `IA32_PAT` MSR used to verify the effective memory type.
    pub pat_msr: Option<PatMsr>,
    /// Optional x86-64 MTRR memory type combined with `pat_msr`.
    pub mtrr_type: Option<MemoryType>,
    /// Page-level PWT bit for PAT indexing on x86-64.
    pub pwt: bool,
    /// Page-level PCD bit for PAT indexing on x86-64.
    pub pcd: bool,
    /// Page-level PAT bit for PAT indexing on x86-64.
    pub pat_bit: bool,
    /// Must be `true` (non-volatile accesses to MMIO are forbidden).
    pub requires_volatile: bool,
    /// Must be `true` when ordering device writes/reads.
    pub requires_fence: bool,
    /// Optional AArch64 barrier used to enforce device ordering.
    pub aarch64_barrier: Option<BarrierOp>,
}

/// Validates a volatile MMIO contract using `elysian-x86-model-oracle`,
/// `elysian-aarch64-model`, and `elysian-riscv64-model`.
pub fn validate_volatile_mmio(contract: &VolatileMmioContract) -> Result<(), RattleTargetError> {
    if !contract.requires_volatile {
        return Err(RattleTargetError::InvalidMmio(
            "MMIO access must be marked volatile",
        ));
    }
    if !contract.requires_fence {
        return Err(RattleTargetError::InvalidMmio(
            "MMIO access must require an explicit ordering fence",
        ));
    }

    let mut region = contract.region;
    match contract.arch {
        TargetArch::X86_64 => {
            if let (Some(pat), Some(mtrr)) = (contract.pat_msr, contract.mtrr_type) {
                let pat_entry = pat.entry(contract.pwt, contract.pcd, contract.pat_bit);
                let eff = effective_memory_type(mtrr, pat_entry).map_err(|_| {
                    RattleTargetError::InvalidMmio("invalid x86 PAT/MTRR combination")
                })?;
                region.effective_type = eff;
            }
            validate_mmio_access(region, contract.access).map_err(|_| {
                RattleTargetError::InvalidMmio("x86 MMIO region/type/alignment check failed")
            })?;
        }
        TargetArch::AArch64 => {
            let barrier = contract
                .aarch64_barrier
                .ok_or(RattleTargetError::InvalidMmio(
                    "AArch64 MMIO access requires an explicit barrier",
                ))?;
            if !barrier_orders(AccessKind::Store, AccessKind::Store, barrier)
                || !barrier_orders(AccessKind::Load, AccessKind::Load, barrier)
            {
                return Err(RattleTargetError::InvalidMmio(
                    "AArch64 MMIO barrier must order both loads and stores",
                ));
            }
            validate_mmio_access(region, contract.access).map_err(|_| {
                RattleTargetError::InvalidMmio("AArch64 MMIO region/type/alignment check failed")
            })?;
        }
        TargetArch::RiscV64 => {
            let rv64_pa_limit = (1u64 << RV64_MAX_PA_BITS) - 1;
            if region.base > rv64_pa_limit || contract.access.addr > rv64_pa_limit {
                return Err(RattleTargetError::InvalidMmio(
                    "RISC-V MMIO address exceeds 56-bit Sv* physical address width",
                ));
            }
            validate_mmio_access(region, contract.access).map_err(|_| {
                RattleTargetError::InvalidMmio("RISC-V MMIO region/type/alignment check failed")
            })?;
        }
    }
    Ok(())
}

/// CPU privilege level for a kernel `asm fn` contract.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum PrivilegeLevel {
    /// x86-64 Ring 0 supervisor mode.
    Ring0,
    /// AArch64 EL1 OS kernel mode.
    El1,
    /// AArch64 EL2 hypervisor mode.
    El2,
    /// RISC-V S-mode supervisor kernel mode.
    Supervisor,
    /// RISC-V M-mode machine firmware mode.
    Machine,
}

/// Contract extending Rattle `asm fn` with privileged kernel invariants.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AsmFnContract {
    /// Exported symbol name.
    pub symbol: String,
    /// Target architecture.
    pub arch: TargetArch,
    /// Required execution privilege level.
    pub privilege: PrivilegeLevel,
    /// Whether this routine executes privileged instructions (MSR/SYSREG/ERET/CR3).
    pub is_privileged: bool,
    /// Whether interrupts must be masked on entry.
    pub requires_interrupts_masked: bool,
    /// Number of register/memory input operands (`<= MAX_ASM_INPUTS`).
    pub inputs_count: u8,
    /// Number of declared clobbers (`<= MAX_ASM_CLOBBERS`).
    pub clobbers_count: u8,
    /// Whether the routine writes to memory.
    pub touches_memory: bool,
    /// Whether the routine emits an architectural barrier (`MFENCE`/`DSB`/`ISB`).
    pub emits_barrier: bool,
    /// Whether callee-saved ABI registers are preserved.
    pub preserves_callee_saved: bool,
    /// Stack pointer value used for AAPCS64 entry validation on AArch64.
    pub sp_align_sample: u64,
    /// Required AArch64 BTI landing pad on entry.
    pub bti_pad: LandingPad,
    /// AArch64 SIMD/SVE ABI contract.
    pub aarch64_simd: SimdContract,
    /// Optional A64 instruction words verified via `elysian-aarch64-model`.
    pub a64_insns: Vec<u32>,
}

/// Validates a privileged kernel `asm fn` contract across `x86_64`, `aarch64`, and `riscv64`.
pub fn validate_asm_fn(contract: &AsmFnContract) -> Result<(), RattleTargetError> {
    if contract.symbol.is_empty() {
        return Err(RattleTargetError::InvalidAsmFn("symbol must be non-empty"));
    }
    if contract.inputs_count > MAX_ASM_INPUTS {
        return Err(RattleTargetError::InvalidAsmFn(
            "inputs_count exceeds MAX_ASM_INPUTS",
        ));
    }
    if contract.clobbers_count > MAX_ASM_CLOBBERS {
        return Err(RattleTargetError::InvalidAsmFn(
            "clobbers_count exceeds MAX_ASM_CLOBBERS",
        ));
    }
    if !contract.preserves_callee_saved {
        return Err(RattleTargetError::InvalidAsmFn(
            "asm fn must preserve callee-saved registers",
        ));
    }
    if contract.is_privileged && !contract.requires_interrupts_masked {
        return Err(RattleTargetError::InvalidAsmFn(
            "privileged asm fn must require interrupts masked",
        ));
    }
    if contract.touches_memory && contract.is_privileged && !contract.emits_barrier {
        return Err(RattleTargetError::InvalidAsmFn(
            "privileged memory-touching asm fn must emit a barrier",
        ));
    }

    match (contract.arch, contract.privilege) {
        (TargetArch::X86_64, PrivilegeLevel::Ring0) => Ok(()),
        (TargetArch::AArch64, PrivilegeLevel::El1 | PrivilegeLevel::El2) => {
            if !contract.a64_insns.is_empty() {
                let require_bti = !matches!(contract.bti_pad, LandingPad::None);
                validate_rattle_module(
                    &contract.a64_insns,
                    contract.sp_align_sample,
                    require_bti,
                    contract.aarch64_simd,
                )
                .map_err(|_| {
                    RattleTargetError::InvalidAsmFn(
                        "elysian-aarch64-model rejected A64 instruction module",
                    )
                })?;
                if require_bti {
                    let first = contract.a64_insns[0];
                    let expected_ok = match contract.bti_pad {
                        LandingPad::BtiC => first == INSN_BTI_C || first == INSN_BTI_JC,
                        LandingPad::BtiJ => first == INSN_BTI_J || first == INSN_BTI_JC,
                        LandingPad::BtiJc => first == INSN_BTI_JC,
                        LandingPad::None => true,
                    };
                    if !expected_ok {
                        return Err(RattleTargetError::InvalidAsmFn(
                            "entry instruction does not match declared BTI landing pad",
                        ));
                    }
                }
            } else {
                contract.aarch64_simd.validate().map_err(|_| {
                    RattleTargetError::InvalidAsmFn("invalid AArch64 SIMD/SVE contract")
                })?;
            }
            Ok(())
        }
        (TargetArch::RiscV64, PrivilegeLevel::Supervisor | PrivilegeLevel::Machine) => {
            validate_sp_align(contract.sp_align_sample).map_err(|_| {
                RattleTargetError::InvalidAsmFn("RISC-V SP sample violates LP64D 16-byte alignment")
            })?;
            Ok(())
        }
        _ => Err(RattleTargetError::InvalidAsmFn(
            "privilege level does not match target architecture",
        )),
    }
}
