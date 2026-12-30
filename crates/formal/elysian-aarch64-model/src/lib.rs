//! Clean-room pure-safe formal AArch64 machine model (`EL0`-`EL3`, Stage-1/2
//! MMU, GICv3, PAC/BTI/MTE, ARMv8-A relaxed memory ordering) and Rattle
//! AArch64 proving/backend specification (`DAB-3416`, Milestone M50.4).

#![cfg_attr(not(any(test, loom)), no_std)]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod error;
pub mod exception;
pub mod gicv3;
pub mod latch;
pub mod memory_model;
pub mod mmu;
pub mod rattle_backend;
pub mod security;

#[cfg(kani)]
mod kani_proofs;
#[cfg(all(test, loom))]
mod loom_tests;

pub use error::ModelError;
pub use exception::{
    EC_BTI, EC_DABT_LOWER, EC_DABT_SAME, EC_FPAC, EC_HVC_A64, EC_IABT_LOWER, EC_IABT_SAME,
    EC_SMC_A64, EC_SVC_A64, EC_UNKNOWN, EsrElx, ExceptionFrame, ExceptionKind, ExceptionLevel,
    RoutingConfig, SPSR_DAIF_MASK, SpsrElx, eret, take_exception,
};
pub use gicv3::{
    Gicv3State, IntIdClass, IrqGroup, MAX_PE_COUNT, PPI_MAX, PPI_MIN, SGI_MAX, SPI_MAX, SPI_MIN,
    SPURIOUS_INTID, classify_intid, validate_affinity,
};
pub use latch::{AARCH64_EPOCH_STEP, AARCH64_FAULT_BIT, AARCH64_READY_BIT, AtomicAArch64Latch};
pub use memory_model::{
    AccessKind, BarrierOp, SysReg, barrier_orders, is_rcsc_ordered, requires_isb_after,
    validate_exclusive_pair,
};
pub use mmu::{
    Granule, MAX_ASID, MAX_PA_BITS, MAX_TSZ, MAX_VMID, MIN_PA_BITS, MIN_TSZ, MemAccess, Stage1Pte,
    Stage2Pte, TranslationConfig, VaBank, fits_bits, translate_stage1, translate_stage2,
    translate_two_stage,
};
pub use rattle_backend::{
    A64InsnClass, A64Reg, AAPCS64_SP_ALIGN, INSN_BTI_C, INSN_BTI_J, INSN_BTI_JC, INSN_DMB_ISH,
    INSN_DSB_ISH, INSN_ERET, INSN_ISB, INSN_NOP, MAX_RATTLE_INSNS, SVE_MAX_VL_BYTES,
    SVE_MIN_VL_BYTES, SimdContract, classify_a64_insn, encode_add_imm64, encode_bti, encode_hvc,
    encode_movz64, encode_ret, encode_smc, encode_svc, validate_rattle_module,
};
pub use security::{
    BtypeState, LandingPad, MTE_GRANULE_BYTES, MTE_MAX_TAG, MTE_TAG_BITS, PacKeyKind, auth_pointer,
    check_bti, check_mte_access, compute_model_pac_tag, pac_tag_mask, sign_pointer,
};
