//! Assume-free Kani bounded model-checking proofs for `elysian-riscv64-model`.

use crate::error::ModelError;
use crate::hwprobe::{HwprobeProfile, evaluate_hwprobe_pair};
use crate::isa::{DecodedInsn, Rv64Reg, Rv64State, step_rv64};
use crate::mmu::{
    MemAccess, PTE_A, PTE_D, PTE_R, PTE_U, PTE_V, PTE_W, PTE_X, PageSize, SatpMode, SvPte,
    TranslationContext, translate_sv_leaf,
};
use crate::pmp::{PmpCfg, PmpEntry, check_pmp_access};
use crate::rvv::{Lmul, RvvConfig, Sew, compute_vlmax, vsetvl};
use crate::trap::{DelegationConfig, PrivilegeMode, TrapCause, route_trap, validate_sret};

#[kani::proof]
fn kani_x0_stays_zero_after_step() {
    let imm: i16 = kani::any();
    let x0 = Rv64Reg::new(0).unwrap();
    let mut state = Rv64State::new(0x8000_0000, PrivilegeMode::Supervisor).unwrap();
    let _ = step_rv64(
        &mut state,
        DecodedInsn::Addi {
            rd: x0,
            rs1: x0,
            imm,
        },
    );
    assert_eq!(state.read_reg(x0), 0);
}

#[kani::proof]
fn kani_trap_never_delegates_from_mmode() {
    let medeleg: u64 = kani::any();
    let mideleg: u64 = kani::any();
    let is_irq: bool = kani::any();
    let code: u64 = kani::any();
    let deleg = DelegationConfig { medeleg, mideleg };
    let cause = TrapCause {
        is_interrupt: is_irq,
        code,
    };
    assert_eq!(
        route_trap(deleg, PrivilegeMode::Machine, cause),
        PrivilegeMode::Machine
    );
}

#[kani::proof]
fn kani_sret_never_escalates_to_mmode() {
    let spp_bits: u8 = kani::any();
    let spie: bool = kani::any();
    let sepc: u64 = kani::any();
    if let Ok(spp) = PrivilegeMode::from_bits(spp_bits) {
        let res = validate_sret(PrivilegeMode::Supervisor, spp, spie, sepc);
        if spp == PrivilegeMode::Machine {
            assert_eq!(res, Err(ModelError::TrapDelegationDenied));
        }
    }
}

#[kani::proof]
fn kani_sv_wxn_rejects_writable_executable() {
    let ppn: u64 = kani::any();
    let raw = PTE_V | PTE_R | PTE_W | PTE_X | PTE_A | PTE_D | ((ppn & 0x0fff) << 10);
    let ctx = TranslationContext {
        mode: SatpMode::Sv39,
        priv_mode: PrivilegeMode::Supervisor,
        sum: false,
        mxr: false,
        wxn_policy: true,
    };
    let res = translate_sv_leaf(
        ctx,
        0x1000,
        SvPte::new(raw),
        PageSize::Size4K,
        MemAccess::Exec,
    );
    assert_eq!(res, Err(ModelError::WwxViolation));
}

#[kani::proof]
fn kani_sv_user_page_blocked_for_smode_exec() {
    let ppn: u64 = kani::any();
    let sum: bool = kani::any();
    let raw = PTE_V | PTE_R | PTE_X | PTE_U | PTE_A | ((ppn & 0x0fff) << 10);
    let ctx = TranslationContext {
        mode: SatpMode::Sv48,
        priv_mode: PrivilegeMode::Supervisor,
        sum,
        mxr: false,
        wxn_policy: true,
    };
    let res = translate_sv_leaf(
        ctx,
        0x2000,
        SvPte::new(raw),
        PageSize::Size4K,
        MemAccess::Exec,
    );
    assert_eq!(res, Err(ModelError::PermissionDenied));
}

#[kani::proof]
fn kani_pmp_empty_denies_smode_allows_mmode() {
    let pa: u64 = kani::any();
    let empty: [PmpEntry; 0] = [];
    if pa < u64::MAX - 8 {
        assert_eq!(
            check_pmp_access(&empty, pa, 4, MemAccess::Read, PrivilegeMode::Supervisor),
            Err(ModelError::PmpDenied)
        );
        assert_eq!(
            check_pmp_access(&empty, pa, 4, MemAccess::Read, PrivilegeMode::Machine),
            Ok(())
        );
    }
}

#[kani::proof]
fn kani_pmp_cfg_rejects_write_without_read() {
    let raw: u8 = kani::any();
    let has_w = (raw & 0x02) != 0;
    let has_r = (raw & 0x01) != 0;
    if has_w && !has_r {
        assert_eq!(PmpCfg::decode(raw), Err(ModelError::InvalidPmpConfig));
    }
}

#[kani::proof]
fn kani_rvv_vsetvl_never_exceeds_vlmax() {
    let avl: u64 = kani::any();
    let cfg = RvvConfig {
        vlen_bits: 128,
        elen_bits: 64,
    };
    // SEW=32 (2 << 3 = 16), LMUL=M2 (1) -> vtype_raw = 17.
    let (vl, vt) = vsetvl(cfg, avl, (2u64 << 3) | 1);
    let vlmax = compute_vlmax(cfg, Sew::E32, Lmul::M2).unwrap();
    assert!(!vt.vill);
    assert!(vl <= vlmax as u64);
}

#[kani::proof]
fn kani_hwprobe_unknown_key_fails_closed() {
    let key: i64 = kani::any();
    if !(0..=6).contains(&key) {
        let pair = evaluate_hwprobe_pair(HwprobeProfile::baseline_rv64gcv(), key);
        assert_eq!(pair.key, -1);
        assert_eq!(pair.value, 0);
    }
}

#[kani::proof]
fn kani_rv64m_encode_decode_roundtrip() {
    use crate::mafd::{
        DecodedRv64M, MafdClass, MulDivOp, MulDivWOp, classify_mafd_insn, decode_rv64m,
        encode_rv64m, encode_rv64m_w,
    };

    let op_idx: u8 = kani::any();
    let rd = Rv64Reg::new(kani::any::<u8>() & 0x1f).unwrap();
    let rs1 = Rv64Reg::new(kani::any::<u8>() & 0x1f).unwrap();
    let rs2 = Rv64Reg::new(kani::any::<u8>() & 0x1f).unwrap();
    let wide: bool = kani::any();
    if wide {
        let op = match op_idx & 0x7 {
            0 => MulDivOp::Mul,
            1 => MulDivOp::Mulh,
            2 => MulDivOp::Mulhsu,
            3 => MulDivOp::Mulhu,
            4 => MulDivOp::Div,
            5 => MulDivOp::Divu,
            6 => MulDivOp::Rem,
            _ => MulDivOp::Remu,
        };
        let insn = encode_rv64m(op, rd, rs1, rs2);
        assert_eq!(classify_mafd_insn(insn), MafdClass::Rv64M);
        assert_eq!(
            decode_rv64m(insn),
            Ok(DecodedRv64M::Wide { op, rd, rs1, rs2 })
        );
    } else {
        let op = match op_idx % 5 {
            0 => MulDivWOp::Mulw,
            1 => MulDivWOp::Divw,
            2 => MulDivWOp::Divuw,
            3 => MulDivWOp::Remw,
            _ => MulDivWOp::Remuw,
        };
        let insn = encode_rv64m_w(op, rd, rs1, rs2);
        assert_eq!(classify_mafd_insn(insn), MafdClass::Rv64M);
        assert_eq!(
            decode_rv64m(insn),
            Ok(DecodedRv64M::Word { op, rd, rs1, rs2 })
        );
    }
}

#[kani::proof]
fn kani_rv64m_w_sign_extended_and_div_edges() {
    use crate::mafd::{MulDivWOp, exec_rv64m_w};

    let op_idx: u8 = kani::any();
    let op = match op_idx % 5 {
        0 => MulDivWOp::Mulw,
        1 => MulDivWOp::Divw,
        2 => MulDivWOp::Divuw,
        3 => MulDivWOp::Remw,
        _ => MulDivWOp::Remuw,
    };
    let hi_l: u32 = kani::any();
    let hi_r: u32 = kani::any();
    let lo_l: u32 = kani::any();
    let lo_r: u32 = kani::any();
    let lhs = (u64::from(hi_l) << 32) | u64::from(lo_l);
    let rhs = (u64::from(hi_r) << 32) | u64::from(lo_r);
    let res = exec_rv64m_w(op, lhs, rhs);
    let expected_sext = (res as u32 as i32) as i64 as u64;
    assert_eq!(res, expected_sext);
    // Upper 32 bits of operands never affect OP-32 results.
    assert_eq!(res, exec_rv64m_w(op, u64::from(lo_l), u64::from(lo_r)));
    if lo_r == 0 {
        match op {
            MulDivWOp::Divw | MulDivWOp::Divuw => assert_eq!(res, u64::MAX),
            MulDivWOp::Remw | MulDivWOp::Remuw => {
                assert_eq!(res, (lo_l as i32) as i64 as u64);
            }
            MulDivWOp::Mulw => assert_eq!(res, 0),
        }
    }
}

#[kani::proof]
fn kani_rv64a_encode_decode_roundtrip() {
    use crate::mafd::{
        AmoOp, AmoWidth, DecodedRv64A, MafdClass, classify_mafd_insn, decode_rv64a, encode_rv64a,
    };

    let op_idx: u8 = kani::any();
    let op = match op_idx % 11 {
        0 => AmoOp::Lr,
        1 => AmoOp::Sc,
        2 => AmoOp::Swap,
        3 => AmoOp::Add,
        4 => AmoOp::Xor,
        5 => AmoOp::And,
        6 => AmoOp::Or,
        7 => AmoOp::Min,
        8 => AmoOp::Max,
        9 => AmoOp::Minu,
        _ => AmoOp::Maxu,
    };
    let width = if kani::any::<bool>() {
        AmoWidth::Word
    } else {
        AmoWidth::Double
    };
    let decoded = DecodedRv64A {
        op,
        width,
        aq: kani::any(),
        rl: kani::any(),
        rd: Rv64Reg::new(kani::any::<u8>() & 0x1f).unwrap(),
        rs1: Rv64Reg::new(kani::any::<u8>() & 0x1f).unwrap(),
        rs2: Rv64Reg::new(kani::any::<u8>() & 0x1f).unwrap(),
    };
    match encode_rv64a(decoded) {
        Ok(insn) => {
            assert!(!matches!(op, AmoOp::Lr) || decoded.rs2.index() == 0);
            assert_eq!(classify_mafd_insn(insn), MafdClass::Rv64A);
            assert_eq!(decode_rv64a(insn), Ok(decoded));
        }
        Err(ModelError::InvalidEncoding) => {
            assert!(matches!(op, AmoOp::Lr) && decoded.rs2.index() != 0);
        }
        Err(_) => unreachable!(),
    }
}

#[kani::proof]
fn kani_rv64a_lr_sc_single_use_and_align() {
    use crate::mafd::{AmoWidth, ReservationSlot};

    let lr_addr: u64 = kani::any();
    let sc_addr: u64 = kani::any();
    let lr_width = if kani::any::<bool>() {
        AmoWidth::Word
    } else {
        AmoWidth::Double
    };
    let sc_width = if kani::any::<bool>() {
        AmoWidth::Word
    } else {
        AmoWidth::Double
    };
    let mut slot = ReservationSlot::new();
    let lr_res = slot.load_reserve(lr_addr, lr_width);
    let sc_res = slot.store_conditional(sc_addr, sc_width);
    if let Ok(sc_val) = sc_res {
        let should_succeed =
            lr_res.is_ok() && lr_addr == sc_addr && (lr_width as u8) == (sc_width as u8);
        assert_eq!(sc_val, if should_succeed { 0 } else { 1 });
        // Second SC must always fail once the reservation is consumed.
        assert_eq!(slot.store_conditional(sc_addr, sc_width), Ok(1));
    }
}

#[kani::proof]
fn kani_rv64fd_nan_boxing_and_canonical_qnan() {
    use crate::mafd::{
        CANONICAL_QNAN_F32, CANONICAL_QNAN_F64, NAN_BOX_F32_MASK, box_f32, canonicalize_f32,
        canonicalize_f64, is_nan_f32, is_nan_f64, unbox_f32,
    };

    let bits32: u32 = kani::any();
    assert_eq!(unbox_f32(box_f32(bits32)), bits32);
    let raw64: u64 = kani::any();
    if (raw64 & NAN_BOX_F32_MASK) != NAN_BOX_F32_MASK {
        assert_eq!(unbox_f32(raw64), CANONICAL_QNAN_F32);
    }
    let c32 = canonicalize_f32(bits32);
    assert_eq!(canonicalize_f32(c32), c32);
    if is_nan_f32(bits32) {
        assert_eq!(c32, CANONICAL_QNAN_F32);
    } else {
        assert_eq!(c32, bits32);
    }
    let c64 = canonicalize_f64(raw64);
    assert_eq!(canonicalize_f64(c64), c64);
    if is_nan_f64(raw64) {
        assert_eq!(c64, CANONICAL_QNAN_F64);
    } else {
        assert_eq!(c64, raw64);
    }
}
