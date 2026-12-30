//! Bidirectional TSO-to-ARM64 memory-ordering barrier equivalence table
//! (`DAB-285`).
//!
//! Maps guest memory operations under [`MemModel::Tso`] or [`MemModel::Weak`]
//! to minimal sufficient host `LDAR` / `STLR` / `DMB ISH*` / LSE instructions
//! or `x86_64` `LOCK` / fence instructions.

use crate::bt_planner::MemModel;

/// Abstract guest memory operation class.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GuestMemOp {
    /// Ordinary load.
    PlainLoad,
    /// Ordinary store.
    PlainStore,
    /// Load-acquire (`LDAR` / atomic acquire).
    LoadAcquire,
    /// Store-release (`STLR` / atomic release).
    StoreRelease,
    /// Compare-and-swap RMW.
    Cas,
    /// Fetch-and-add RMW.
    FetchAdd,
    /// Atomic swap/exchange RMW.
    Swap,
    /// Full memory fence (`MFENCE` / `DMB ISH`).
    Mfence,
    /// Store-store fence (`SFENCE` / `DMB ISHST`).
    Sfence,
    /// Load-load fence (`LFENCE` / `DMB ISHLD`).
    Lfence,
    /// Non-temporal streaming store (`MOVNTI`).
    NonTemporalStore,
}

/// Host ARM64 barrier / ordering instruction lowering.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Arm64Barrier {
    /// No barrier required (hardware TSO active or plain weak op).
    None,
    /// `LDAR` (acquire load).
    Ldar,
    /// `STLR` (release store).
    Stlr,
    /// `DMB ISH` (full inner-shareable barrier).
    DmbIsh,
    /// `DMB ISHLD` (load-acquire barrier).
    DmbIshLd,
    /// `DMB ISHST` (store-release barrier).
    DmbIshSt,
    /// LSE `CASAL`.
    LseCasal,
    /// LSE `LDADDAL`.
    LseLdaddal,
    /// LSE `SWPAL`.
    LseSwpal,
}

/// Host `x86_64` barrier / ordering instruction lowering.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum X86Barrier {
    /// No barrier required (TSO already guarantees ordering).
    None,
    /// `MFENCE`.
    Mfence,
    /// `SFENCE`.
    Sfence,
    /// `LFENCE`.
    Lfence,
    /// `LOCK CMPXCHG`.
    LockCmpxchg,
    /// `LOCK XADD`.
    LockXadd,
    /// `XCHG` (implicitly locked).
    Xchg,
}

/// Complete equivalence summary emitted by the lowering table.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BarrierPlan<B> {
    /// Emitted host barrier / ordering mnemonic family.
    pub host_op: B,
    /// Ordering requires acquire semantics.
    pub needs_acquire: bool,
    /// Ordering requires release semantics.
    pub needs_release: bool,
    /// Ordering requires a full store-load fence.
    pub needs_full_fence: bool,
}

/// Lowers a guest memory operation to its minimal sufficient ARM64 barrier.
#[inline]
#[must_use]
pub const fn lower_mem_op_to_arm64(
    op: GuestMemOp,
    guest_model: MemModel,
    host_model: MemModel,
) -> BarrierPlan<Arm64Barrier> {
    let tso_on_weak = matches!(guest_model, MemModel::Tso) && matches!(host_model, MemModel::Weak);
    match op {
        GuestMemOp::PlainLoad => {
            if tso_on_weak {
                BarrierPlan {
                    host_op: Arm64Barrier::Ldar,
                    needs_acquire: true,
                    needs_release: false,
                    needs_full_fence: false,
                }
            } else {
                BarrierPlan {
                    host_op: Arm64Barrier::None,
                    needs_acquire: false,
                    needs_release: false,
                    needs_full_fence: false,
                }
            }
        }
        GuestMemOp::PlainStore => {
            if tso_on_weak {
                BarrierPlan {
                    host_op: Arm64Barrier::Stlr,
                    needs_acquire: false,
                    needs_release: true,
                    needs_full_fence: false,
                }
            } else {
                BarrierPlan {
                    host_op: Arm64Barrier::None,
                    needs_acquire: false,
                    needs_release: false,
                    needs_full_fence: false,
                }
            }
        }
        GuestMemOp::LoadAcquire => BarrierPlan {
            host_op: Arm64Barrier::Ldar,
            needs_acquire: true,
            needs_release: false,
            needs_full_fence: false,
        },
        GuestMemOp::StoreRelease => BarrierPlan {
            host_op: Arm64Barrier::Stlr,
            needs_acquire: false,
            needs_release: true,
            needs_full_fence: false,
        },
        GuestMemOp::Cas => BarrierPlan {
            host_op: Arm64Barrier::LseCasal,
            needs_acquire: true,
            needs_release: true,
            needs_full_fence: true,
        },
        GuestMemOp::FetchAdd => BarrierPlan {
            host_op: Arm64Barrier::LseLdaddal,
            needs_acquire: true,
            needs_release: true,
            needs_full_fence: true,
        },
        GuestMemOp::Swap => BarrierPlan {
            host_op: Arm64Barrier::LseSwpal,
            needs_acquire: true,
            needs_release: true,
            needs_full_fence: true,
        },
        GuestMemOp::Mfence => BarrierPlan {
            host_op: Arm64Barrier::DmbIsh,
            needs_acquire: true,
            needs_release: true,
            needs_full_fence: true,
        },
        GuestMemOp::Sfence | GuestMemOp::NonTemporalStore => BarrierPlan {
            host_op: Arm64Barrier::DmbIshSt,
            needs_acquire: false,
            needs_release: true,
            needs_full_fence: false,
        },
        GuestMemOp::Lfence => BarrierPlan {
            host_op: Arm64Barrier::DmbIshLd,
            needs_acquire: true,
            needs_release: false,
            needs_full_fence: false,
        },
    }
}

/// Lowers a guest memory operation to its minimal sufficient `x86_64` barrier.
#[inline]
#[must_use]
pub const fn lower_mem_op_to_x86(op: GuestMemOp) -> BarrierPlan<X86Barrier> {
    match op {
        GuestMemOp::PlainLoad
        | GuestMemOp::PlainStore
        | GuestMemOp::LoadAcquire
        | GuestMemOp::StoreRelease => BarrierPlan {
            host_op: X86Barrier::None,
            needs_acquire: matches!(op, GuestMemOp::LoadAcquire),
            needs_release: matches!(op, GuestMemOp::StoreRelease),
            needs_full_fence: false,
        },
        GuestMemOp::Cas => BarrierPlan {
            host_op: X86Barrier::LockCmpxchg,
            needs_acquire: true,
            needs_release: true,
            needs_full_fence: true,
        },
        GuestMemOp::FetchAdd => BarrierPlan {
            host_op: X86Barrier::LockXadd,
            needs_acquire: true,
            needs_release: true,
            needs_full_fence: true,
        },
        GuestMemOp::Swap => BarrierPlan {
            host_op: X86Barrier::Xchg,
            needs_acquire: true,
            needs_release: true,
            needs_full_fence: true,
        },
        GuestMemOp::Mfence => BarrierPlan {
            host_op: X86Barrier::Mfence,
            needs_acquire: true,
            needs_release: true,
            needs_full_fence: true,
        },
        GuestMemOp::Sfence | GuestMemOp::NonTemporalStore => BarrierPlan {
            host_op: X86Barrier::Sfence,
            needs_acquire: false,
            needs_release: true,
            needs_full_fence: false,
        },
        GuestMemOp::Lfence => BarrierPlan {
            host_op: X86Barrier::Lfence,
            needs_acquire: true,
            needs_release: false,
            needs_full_fence: false,
        },
    }
}

#[cfg(all(test, not(loom)))]
mod tests {
    use super::*;

    #[test]
    fn tso_on_weak_arm64_inserts_ldar_stlr_and_dmb() {
        let ld = lower_mem_op_to_arm64(GuestMemOp::PlainLoad, MemModel::Tso, MemModel::Weak);
        assert_eq!(ld.host_op, Arm64Barrier::Ldar);
        assert!(ld.needs_acquire);

        let st = lower_mem_op_to_arm64(GuestMemOp::PlainStore, MemModel::Tso, MemModel::Weak);
        assert_eq!(st.host_op, Arm64Barrier::Stlr);
        assert!(st.needs_release);

        let hw_ld = lower_mem_op_to_arm64(GuestMemOp::PlainLoad, MemModel::Tso, MemModel::Tso);
        assert_eq!(hw_ld.host_op, Arm64Barrier::None);

        assert_eq!(
            lower_mem_op_to_arm64(GuestMemOp::Mfence, MemModel::Tso, MemModel::Weak).host_op,
            Arm64Barrier::DmbIsh
        );
        assert_eq!(
            lower_mem_op_to_arm64(GuestMemOp::Sfence, MemModel::Tso, MemModel::Weak).host_op,
            Arm64Barrier::DmbIshSt
        );
        assert_eq!(
            lower_mem_op_to_arm64(GuestMemOp::Lfence, MemModel::Tso, MemModel::Weak).host_op,
            Arm64Barrier::DmbIshLd
        );
        assert_eq!(
            lower_mem_op_to_arm64(GuestMemOp::Cas, MemModel::Weak, MemModel::Weak).host_op,
            Arm64Barrier::LseCasal
        );
    }

    #[test]
    fn arm64_to_x86_elides_plain_and_acq_rel_barriers() {
        assert_eq!(
            lower_mem_op_to_x86(GuestMemOp::LoadAcquire).host_op,
            X86Barrier::None
        );
        assert_eq!(
            lower_mem_op_to_x86(GuestMemOp::StoreRelease).host_op,
            X86Barrier::None
        );
        assert_eq!(
            lower_mem_op_to_x86(GuestMemOp::Mfence).host_op,
            X86Barrier::Mfence
        );
        assert_eq!(
            lower_mem_op_to_x86(GuestMemOp::FetchAdd).host_op,
            X86Barrier::LockXadd
        );
    }
}
