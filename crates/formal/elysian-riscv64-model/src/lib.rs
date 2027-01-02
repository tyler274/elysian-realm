//! Clean-room pure-safe formal RISC-V 64 machine model (`RV64GC`, `RVV 1.0`,
//! `Sv39`/`Sv48`/`Sv57`, `PMP`, S-mode trap delegation, `SBI v2.0`, and
//! `riscv_hwprobe`) for Elysia (`DAB-3442`, Milestone M51.4).

#![cfg_attr(not(any(test, loom)), no_std)]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod error;
pub mod hwprobe;
pub mod isa;
pub mod latch;
pub mod mafd;
pub mod mmu;
pub mod pmp;
pub mod rvv;
pub mod sbi;
pub mod trap;

#[cfg(kani)]
mod kani_proofs;
#[cfg(all(test, loom))]
mod loom_tests;

pub use error::ModelError;
pub use hwprobe::{
    HWPROBE_BASE_BEHAVIOR_IMA, HWPROBE_EXT_ZBA, HWPROBE_EXT_ZBB, HWPROBE_EXT_ZBC, HWPROBE_EXT_ZBKB,
    HWPROBE_EXT_ZBS, HWPROBE_EXT_ZICBOZ, HWPROBE_FLAG_WHICH_CPUS, HWPROBE_IMA_C, HWPROBE_IMA_FD,
    HWPROBE_IMA_V, HWPROBE_KEY_BASE_BEHAVIOR, HWPROBE_KEY_CPUPERF_0, HWPROBE_KEY_IMA_EXT_0,
    HWPROBE_KEY_MARCHID, HWPROBE_KEY_MIMPID, HWPROBE_KEY_MVENDORID, HWPROBE_KEY_ZICBOZ_BLOCK_SIZE,
    HwprobePair, HwprobeProfile, MAX_HWPROBE_PAIRS, evaluate_hwprobe_pair, evaluate_hwprobe_slice,
};
pub use isa::{
    DecodedInsn, INSN_ALIGN_C, INSN_ALIGN_STD, INSN_EBREAK, INSN_ECALL, INSN_FENCE_RW_RW,
    INSN_MRET, INSN_NOP, INSN_SFENCE_VMA, INSN_SRET, INSN_WFI, MAX_EXEC_STEPS, RV64_NUM_GPRS,
    Rv64InsnClass, Rv64Reg, Rv64State, SP_ALIGN_LP64, StepOutcome, classify_rv64_insn, encode_add,
    encode_addi, encode_lui, encode_sub, run_steps, step_rv64, validate_sp_align,
};
pub use latch::{AtomicRiscv64Latch, RISCV64_EPOCH_STEP, RISCV64_FAULT_BIT, RISCV64_READY_BIT};
pub use mafd::{
    AmoOp, AmoWidth, CANONICAL_QNAN_F32, CANONICAL_QNAN_F64, DecodedRv64A, DecodedRv64M,
    FUNCT7_MULDIV, FpuState, MafdClass, MulDivOp, MulDivWOp, NAN_BOX_F32_MASK, OPCODE_AMO,
    OPCODE_OP, OPCODE_OP_32, OPCODE_OP_FP, ReservationSlot, box_f32, canonicalize_f32,
    canonicalize_f64, classify_mafd_insn, decode_rv64a, decode_rv64m, encode_rv64a, encode_rv64m,
    encode_rv64m_w, exec_amo_rmw, exec_amo_rmw_w, exec_rv64m, exec_rv64m_w, fclass_d, fclass_s,
    is_nan_f32, is_nan_f64, unbox_f32, validate_amo_align, validate_frm,
};
pub use mmu::{
    MAX_ASID, MAX_PA_BITS, MAX_PPN_BITS, MemAccess, PAGE_SIZE, PTE_A, PTE_D, PTE_G, PTE_R, PTE_U,
    PTE_V, PTE_W, PTE_X, PageSize, Satp, SatpMode, SvPte, TranslationContext, is_canonical_va,
    translate_sv_leaf,
};
pub use pmp::{
    MAX_PMP_ENTRIES, PMP_L, PMP_R, PMP_W, PMP_X, PmpAddrMode, PmpCfg, PmpEntry, PmpRange,
    check_pmp_access, pmp_entry_range,
};
pub use rvv::{
    Lmul, RVV_MAX_ELEN_BITS, RVV_MAX_SEW_BITS, RVV_MAX_VLEN_BITS, RVV_MIN_VLEN_BITS, RVV_NUM_REGS,
    RvvConfig, RvvContext, Sew, VsState, Vtype, compute_vlmax, decode_vtype, encode_vtype,
    validate_rvv_context_switch, validate_vlen_elen, vsetvl,
};
pub use sbi::{
    EID_BASE, EID_CPPC, EID_DBCN, EID_HSM, EID_IPI, EID_PMU, EID_RFENCE, EID_SRST, EID_STA,
    EID_SUSP, EID_TIME, HsmHartState, MAX_SBI_HARTS, SBI_ERR_ALREADY_AVAILABLE,
    SBI_ERR_ALREADY_STARTED, SBI_ERR_ALREADY_STOPPED, SBI_ERR_DENIED, SBI_ERR_FAILED,
    SBI_ERR_INVALID_ADDRESS, SBI_ERR_INVALID_PARAM, SBI_ERR_NO_SHMEM, SBI_ERR_NOT_SUPPORTED,
    SBI_SPEC_VERSION_2_0, SBI_SUCCESS, SbiCall, SbiModelState, SbiRet, dispatch_sbi,
};
pub use trap::{
    DelegationConfig, EXC_BREAKPOINT, EXC_ECALL_M, EXC_ECALL_S, EXC_ECALL_U, EXC_ILLEGAL_INST,
    EXC_INST_MISALIGNED, EXC_INST_PAGE_FAULT, EXC_LOAD_PAGE_FAULT, EXC_STORE_PAGE_FAULT, IRQ_S_EXT,
    IRQ_S_SOFT, IRQ_S_TIMER, PrivilegeMode, TrapCause, TrapFrame, route_trap, validate_mret,
    validate_sret,
};
