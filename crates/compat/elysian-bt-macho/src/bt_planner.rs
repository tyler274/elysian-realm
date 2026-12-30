//! Bidirectional `x86_64 <-> ARM64` binary translation planner.
//!
//! Covers `PR_SET_MEM_MODEL` TSO ordering policy, `4K <-> 16K` page-alignment
//! emulation, Zen 5 AVX-512 <-> NEON/SVE2 vector-width lowering, and LSE atomic
//! lowering maps.

/// Supported guest/host architectures.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Arch {
    /// 64-bit x86 (AMD Zen 5 / AVX-512 / TSO).
    X86_64,
    /// 64-bit ARM (NEON / SVE2 / LSE / weak memory model with optional TSO).
    Arm64,
}

/// Memory ordering model (`PR_SET_MEM_MODEL`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MemModel {
    /// Total Store Ordering (x86_64 default, Apple Rosetta-style TSO on ARM64).
    Tso,
    /// Weakly ordered (default ARM64 without TSO hardware mode).
    Weak,
}

/// Host or guest virtual memory page size.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HostPageSize {
    /// 4 KiB pages.
    P4K,
    /// 16 KiB pages (Darwin arm64 default).
    P16K,
}

impl HostPageSize {
    /// Returns the page size in bytes.
    #[inline]
    #[must_use]
    pub const fn bytes(self) -> u64 {
        match self {
            Self::P4K => 4096,
            Self::P16K => 16384,
        }
    }
}

/// Vector ISA capability descriptors.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VectorCap {
    /// Zen 5 512-bit AVX-512 (`zmm`).
    Avx512,
    /// 128-bit ARM NEON (`v`).
    Neon128,
    /// Scalable Vector Extension v2 with explicit lane width in bits (`128..=2048`, multiple of 128).
    Sve2 {
        /// SVE2 vector length in bits.
        vl_bits: u16,
    },
}

impl VectorCap {
    /// Returns the effective vector register width in bits.
    #[inline]
    #[must_use]
    pub const fn width_bits(self) -> u16 {
        match self {
            Self::Avx512 => 512,
            Self::Neon128 => 128,
            Self::Sve2 { vl_bits } => vl_bits,
        }
    }
}

/// Abstract atomic instruction class lowered across `x86_64 <-> ARM64`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AtomicOp {
    /// Compare-and-swap.
    Cas,
    /// Atomic fetch-and-add.
    FetchAdd,
    /// Atomic swap/exchange.
    Swap,
    /// Load-acquire.
    LoadAcquire,
    /// Store-release.
    StoreRelease,
}

/// Lowered target atomic instruction mnemonic family.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AtomicLowering {
    /// `x86_64` `LOCK CMPXCHG`.
    X86LockCmpxchg,
    /// `x86_64` `LOCK XADD`.
    X86LockXadd,
    /// `x86_64` `XCHG` (implicitly locked).
    X86Xchg,
    /// `x86_64` plain `MOV` (acquire/release under TSO).
    X86TsoMov,
    /// `arm64` LSE `CASAL`.
    Arm64LseCasal,
    /// `arm64` LSE `LDADDAL`.
    Arm64LseLdaddal,
    /// `arm64` LSE `SWPAL`.
    Arm64LseSwpal,
    /// `arm64` `LDAR`.
    Arm64Ldar,
    /// `arm64` `STLR`.
    Arm64Stlr,
}

/// Page-size emulation strategy between guest and host.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PageEmulationMode {
    /// Identical page sizes (`4K -> 4K` or `16K -> 16K`), zero translation overhead.
    NativeDirect,
    /// `16K` guest on `4K` host: 4 contiguous host pages per guest page.
    Coalesce4xSubpages,
    /// `4K` guest on `16K` host: guard-rounded protection granularity.
    RoundedHostPage,
}

/// Vector lowering plan produced by [`lower_vector`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VectorLowering {
    /// Number of host vector operations needed per single guest vector op (`>= 1`).
    pub slices_per_op: u16,
    /// Whether predication masks are required to trim partial lanes.
    pub needs_predicate_mask: bool,
}

/// Errors returned by the bidirectional translation planner.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BtError {
    /// Guest and host architectures are identical (no binary translation needed).
    SameArchitecture,
    /// SVE2 vector length is zero, exceeds 2048 bits, or is not a multiple of 128 bits.
    InvalidVectorLength,
}

/// Input parameters for [`plan_translation`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TranslationRequest {
    /// Guest binary architecture.
    pub guest_arch: Arch,
    /// Host execution architecture.
    pub host_arch: Arch,
    /// Required guest memory model.
    pub guest_mem_model: MemModel,
    /// Host native memory model (e.g. `Tso` if `PR_SET_MEM_MODEL` is active).
    pub host_mem_model: MemModel,
    /// Guest assumed page size.
    pub guest_page: HostPageSize,
    /// Host physical page size.
    pub host_page: HostPageSize,
    /// Guest vector ISA width.
    pub guest_vec: VectorCap,
    /// Host vector ISA width.
    pub host_vec: VectorCap,
}

/// Complete validated translation plan.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TranslationPlan {
    /// Whether software acquire/release barriers must be inserted for TSO emulation.
    pub insert_tso_barriers: bool,
    /// Page-size emulation strategy.
    pub page_mode: PageEmulationMode,
    /// Vector width lowering plan.
    pub vector_plan: VectorLowering,
    /// Whether `PR_SET_MEM_MODEL` hardware TSO acceleration should be requested.
    pub request_hw_tso: bool,
}

/// Computes page-size emulation mode.
#[inline]
#[must_use]
pub const fn lower_page_size(guest: HostPageSize, host: HostPageSize) -> PageEmulationMode {
    match (guest, host) {
        (HostPageSize::P4K, HostPageSize::P4K) | (HostPageSize::P16K, HostPageSize::P16K) => {
            PageEmulationMode::NativeDirect
        }
        (HostPageSize::P16K, HostPageSize::P4K) => PageEmulationMode::Coalesce4xSubpages,
        (HostPageSize::P4K, HostPageSize::P16K) => PageEmulationMode::RoundedHostPage,
    }
}

/// Validates and lowers vector register width from `guest` to `host`.
pub const fn lower_vector(guest: VectorCap, host: VectorCap) -> Result<VectorLowering, BtError> {
    if let VectorCap::Sve2 { vl_bits } = guest
        && (vl_bits == 0 || vl_bits > 2048 || !vl_bits.is_multiple_of(128))
    {
        return Err(BtError::InvalidVectorLength);
    }
    if let VectorCap::Sve2 { vl_bits } = host
        && (vl_bits == 0 || vl_bits > 2048 || !vl_bits.is_multiple_of(128))
    {
        return Err(BtError::InvalidVectorLength);
    }
    let gw = guest.width_bits();
    let hw = host.width_bits();
    let slices = gw.div_ceil(hw);
    let needs_predicate_mask = !gw.is_multiple_of(hw) || hw > gw;
    Ok(VectorLowering {
        slices_per_op: slices,
        needs_predicate_mask,
    })
}

/// Maps an abstract atomic operation to its target lowering instruction.
#[inline]
#[must_use]
pub const fn lower_atomic(op: AtomicOp, host: Arch) -> AtomicLowering {
    match (host, op) {
        (Arch::X86_64, AtomicOp::Cas) => AtomicLowering::X86LockCmpxchg,
        (Arch::X86_64, AtomicOp::FetchAdd) => AtomicLowering::X86LockXadd,
        (Arch::X86_64, AtomicOp::Swap) => AtomicLowering::X86Xchg,
        (Arch::X86_64, AtomicOp::LoadAcquire | AtomicOp::StoreRelease) => AtomicLowering::X86TsoMov,
        (Arch::Arm64, AtomicOp::Cas) => AtomicLowering::Arm64LseCasal,
        (Arch::Arm64, AtomicOp::FetchAdd) => AtomicLowering::Arm64LseLdaddal,
        (Arch::Arm64, AtomicOp::Swap) => AtomicLowering::Arm64LseSwpal,
        (Arch::Arm64, AtomicOp::LoadAcquire) => AtomicLowering::Arm64Ldar,
        (Arch::Arm64, AtomicOp::StoreRelease) => AtomicLowering::Arm64Stlr,
    }
}

/// Builds a validated bidirectional translation plan for `req`.
pub const fn plan_translation(req: TranslationRequest) -> Result<TranslationPlan, BtError> {
    if matches!(
        (req.guest_arch, req.host_arch),
        (Arch::X86_64, Arch::X86_64) | (Arch::Arm64, Arch::Arm64)
    ) {
        return Err(BtError::SameArchitecture);
    }
    let vector_plan = match lower_vector(req.guest_vec, req.host_vec) {
        Ok(v) => v,
        Err(e) => return Err(e),
    };
    let page_mode = lower_page_size(req.guest_page, req.host_page);
    let needs_tso = matches!(req.guest_mem_model, MemModel::Tso)
        && matches!(req.host_mem_model, MemModel::Weak);
    let request_hw_tso =
        matches!(req.host_arch, Arch::Arm64) && matches!(req.guest_mem_model, MemModel::Tso);
    Ok(TranslationPlan {
        insert_tso_barriers: needs_tso,
        page_mode,
        vector_plan,
        request_hw_tso,
    })
}
