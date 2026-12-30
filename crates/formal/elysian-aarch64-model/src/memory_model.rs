//! ARMv8-A relaxed memory ordering, barrier predicates (`DMB`/`DSB`/`ISB`),
//! `LDAR`/`STLR` RCsc ordering, and `LDXR`/`STXR` exclusive pair contracts.

/// ARMv8-A barrier instruction variants.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum BarrierOp {
    /// `DMB ISH`: inner-shareable full load/store barrier.
    DmbIsh,
    /// `DMB ISHLD`: inner-shareable load-before-load/store barrier.
    DmbIshld,
    /// `DMB ISHST`: inner-shareable store-before-store barrier.
    DmbIshst,
    /// `DMB SY`: full-system load/store barrier.
    DmbSy,
    /// `DSB ISH`: inner-shareable data synchronization barrier.
    DsbIsh,
    /// `DSB SY`: full-system data synchronization barrier.
    DsbSy,
    /// `ISB`: instruction synchronization barrier.
    Isb,
}

/// Memory access classification for ordering verification.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum AccessKind {
    /// Plain load (`LDR`).
    Load,
    /// Plain store (`STR`).
    Store,
    /// Load-Acquire (`LDAR`).
    LoadAcquire,
    /// Store-Release (`STLR`).
    StoreRelease,
}

impl AccessKind {
    /// Returns `true` for load operations (`LDR`, `LDAR`).
    pub const fn is_load(self) -> bool {
        matches!(self, Self::Load | Self::LoadAcquire)
    }

    /// Returns `true` for store operations (`STR`, `STLR`).
    pub const fn is_store(self) -> bool {
        matches!(self, Self::Store | Self::StoreRelease)
    }
}

/// Context-changing system registers requiring `ISB` for subsequent fetch/exec.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum SysReg {
    /// `TTBR0_EL1`.
    Ttbr0El1,
    /// `TTBR1_EL1`.
    Ttbr1El1,
    /// `VTTBR_EL2`.
    VttbrEl2,
    /// `SCTLR_EL1`.
    SctlrEl1,
    /// `VBAR_EL1`.
    VbarEl1,
    /// `HCR_EL2`.
    HcrEl2,
    /// `SCR_EL3`.
    ScrEl3,
    /// General non-context-synchronizing register (for example `TPIDR_EL0`).
    TpidrEl0,
}

/// Returns `true` when `barrier` enforces program-order visibility from `first` to `second`.
pub const fn barrier_orders(first: AccessKind, second: AccessKind, barrier: BarrierOp) -> bool {
    match barrier {
        BarrierOp::DmbIsh | BarrierOp::DmbSy | BarrierOp::DsbIsh | BarrierOp::DsbSy => true,
        BarrierOp::DmbIshld => first.is_load(),
        BarrierOp::DmbIshst => first.is_store() && second.is_store(),
        BarrierOp::Isb => false,
    }
}

/// Returns `true` when `first` followed by `second` is intrinsically ordered by
/// ARMv8-A RCsc acquire/release semantics without an extra barrier.
pub const fn is_rcsc_ordered(first: AccessKind, second: AccessKind) -> bool {
    matches!(
        (first, second),
        (AccessKind::LoadAcquire, _)
            | (_, AccessKind::StoreRelease)
            | (AccessKind::StoreRelease, AccessKind::LoadAcquire)
    )
}

/// Returns `true` when writing `reg` requires an `ISB` before relying on the new state.
pub const fn requires_isb_after(reg: SysReg) -> bool {
    !matches!(reg, SysReg::TpidrEl0)
}

/// Validates an `LDXR`/`STXR` exclusive monitor access pair.
pub const fn validate_exclusive_pair(
    ldxr_addr: u64,
    stxr_addr: u64,
    size_bytes: u8,
    monitor_valid: bool,
) -> bool {
    if !monitor_valid || ldxr_addr != stxr_addr {
        return false;
    }
    if !matches!(size_bytes, 1 | 2 | 4 | 8 | 16) {
        return false;
    }
    (ldxr_addr & ((size_bytes as u64) - 1)) == 0
}
