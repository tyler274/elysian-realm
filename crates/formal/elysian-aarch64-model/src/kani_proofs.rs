//! Assume-free Kani bounded model-checking harnesses for `elysian-aarch64-model`.

use crate::error::ModelError;
use crate::exception::{
    ExceptionKind, ExceptionLevel, RoutingConfig, SpsrElx, eret, take_exception,
};
use crate::gicv3::{Gicv3State, IntIdClass, IrqGroup, classify_intid, validate_affinity};
use crate::latch::AtomicAArch64Latch;
use crate::memory_model::{
    AccessKind, BarrierOp, barrier_orders, is_rcsc_ordered, validate_exclusive_pair,
};
use crate::mmu::{
    Granule, MemAccess, Stage1Pte, Stage2Pte, TranslationConfig, translate_stage1, translate_stage2,
};
use crate::rattle_backend::{
    A64InsnClass, A64Reg, SimdContract, classify_a64_insn, encode_add_imm64, encode_bti,
    encode_movz64, encode_ret, encode_svc,
};
use crate::security::{
    BtypeState, LandingPad, auth_pointer, check_bti, check_mte_access, sign_pointer,
};

#[kani::proof]
fn kani_exception_never_downgrades_and_eret_never_escalates() {
    let from_raw: u8 = kani::any();
    let Some(from_el) = ExceptionLevel::from_u8(from_raw) else {
        return;
    };
    let spsr = SpsrElx::encode(from_el, false, 0, 0, false);
    let elr: u64 = kani::any();
    let routing = RoutingConfig {
        hcr_el2_tge: kani::any(),
        scr_el3_smd: kani::any(),
        vbar_elx: 0x0000_0000_0000_2000,
    };
    if let Ok(frame) = take_exception(from_el, ExceptionKind::Svc, elr, spsr, 0, routing) {
        assert!((frame.target_el as u8) >= (from_el as u8));
        assert_eq!(elr & 3, 0);
    }

    let tgt_raw: u8 = kani::any();
    let Some(tgt_el) = ExceptionLevel::from_u8(tgt_raw) else {
        return;
    };
    let saved = SpsrElx::encode(tgt_el, false, 0, 0, false);
    if let Ok((ret_el, ret_pc)) = eret(from_el, saved, elr) {
        assert!((ret_el as u8) <= (from_el as u8));
        assert_eq!(ret_pc & 3, 0);
    }
}

#[kani::proof]
fn kani_stage1_wxn_and_uxn_pxn_enforced() {
    let cfg = TranslationConfig {
        granule: Granule::G4K,
        t0sz: 16,
        t1sz: 16,
        pa_bits: 48,
        wxn: true,
        pan: true,
        asid: 1,
        vmid: 1,
        ttbr0_el1: 0x1000,
        ttbr1_el1: 0x2000,
        vttbr_el2: 0x3000,
    };
    let pte = Stage1Pte {
        valid: kani::any(),
        af: kani::any(),
        writable: kani::any(),
        user: kani::any(),
        uxn: kani::any(),
        pxn: kani::any(),
        attr_idx: 0,
        output_addr: 0x4000,
    };
    let va: u64 = 0x0000_0000_0001_0000;
    if translate_stage1(&cfg, va, ExceptionLevel::El0, MemAccess::Execute, &pte).is_ok() {
        assert!(pte.valid && pte.af && pte.user && !pte.writable && !pte.uxn);
    }
    if translate_stage1(&cfg, va, ExceptionLevel::El1, MemAccess::Execute, &pte).is_ok() {
        assert!(pte.valid && pte.af && !pte.writable && !pte.pxn);
    }
}

#[kani::proof]
fn kani_stage2_enforces_s2ap_and_xn() {
    let cfg = TranslationConfig {
        granule: Granule::G64K,
        t0sz: 16,
        t1sz: 16,
        pa_bits: 48,
        wxn: true,
        pan: false,
        asid: 0,
        vmid: 7,
        ttbr0_el1: 0x1_0000,
        ttbr1_el1: 0x2_0000,
        vttbr_el2: 0x3_0000,
    };
    let pte = Stage2Pte {
        valid: kani::any(),
        af: kani::any(),
        readable: kani::any(),
        writable: kani::any(),
        xn: kani::any(),
        pa_base: 0x4_0000,
    };
    let ipa: u64 = 0x8_0020;
    if translate_stage2(&cfg, ipa, MemAccess::Write, &pte).is_ok() {
        assert!(pte.valid && pte.af && pte.writable);
    }
    if translate_stage2(&cfg, ipa, MemAccess::Execute, &pte).is_ok() {
        assert!(pte.valid && pte.af && !pte.xn);
    }
}

#[kani::proof]
fn kani_gicv3_spurious_never_signaled_and_affinity_bounded() {
    let mut gic = Gicv3State::new();
    gic.dist_enable_g1ns = true;
    gic.icc_pmr = kani::any();
    let intid: u32 = kani::any();
    let prio: u8 = kani::any();
    if gic.can_signal(intid, IrqGroup::NonSecureGroup1, prio, false) {
        assert!(!matches!(
            classify_intid(intid),
            IntIdClass::Reserved | IntIdClass::Spurious
        ));
        assert!(prio < gic.icc_pmr && prio < gic.running_priority);
    }
    let aff0: u8 = kani::any();
    let pe_count: u32 = kani::any();
    if let Ok(id) = validate_affinity(aff0, 0, 0, 0, pe_count) {
        assert!(id < pe_count && pe_count <= 256);
    }
}

#[kani::proof]
fn kani_pac_bti_mte_fail_closed() {
    let va: u64 = 0x0000_0000_1234_5000;
    let modifier: u64 = 0xABCD;
    let key: u64 = 0x51A7_C0DE_1337_BEEF;
    let signed = sign_pointer(va, 48, modifier, key).unwrap();
    assert_eq!(auth_pointer(signed, 48, modifier, key), Ok(va));
    let flip_bit: u32 = kani::any();
    if flip_bit < 8 {
        let tampered = signed ^ (1u64 << (48 + flip_bit));
        assert_eq!(
            auth_pointer(tampered, 48, modifier, key),
            Err(ModelError::PacAuthFault)
        );
    }

    assert_eq!(
        check_bti(BtypeState::C, LandingPad::None),
        Err(ModelError::BtiFault)
    );
    assert_eq!(
        check_bti(BtypeState::J, LandingPad::BtiC),
        Err(ModelError::BtiFault)
    );
    assert_eq!(
        check_bti(BtypeState::C, LandingPad::BtiJ),
        Err(ModelError::BtiFault)
    );
    assert_eq!(check_bti(BtypeState::Jc, LandingPad::BtiJc), Ok(()));

    let t1: u8 = kani::any();
    let t2: u8 = kani::any();
    if t1 <= 15 && t2 <= 15 && t1 != t2 {
        assert_eq!(
            check_mte_access(t1, t2, false),
            Err(ModelError::MteTagFault)
        );
        assert_eq!(check_mte_access(t1, t2, true), Ok(()));
    }
}

#[kani::proof]
fn kani_memory_barriers_and_exclusive_pair_sound() {
    assert!(barrier_orders(
        AccessKind::Load,
        AccessKind::Store,
        BarrierOp::DmbIshld
    ));
    assert!(!barrier_orders(
        AccessKind::Store,
        AccessKind::Store,
        BarrierOp::DmbIshld
    ));
    assert!(barrier_orders(
        AccessKind::Store,
        AccessKind::Store,
        BarrierOp::DmbIshst
    ));
    assert!(!barrier_orders(
        AccessKind::Load,
        AccessKind::Load,
        BarrierOp::DmbIshst
    ));
    assert!(is_rcsc_ordered(
        AccessKind::StoreRelease,
        AccessKind::LoadAcquire
    ));
    assert!(!is_rcsc_ordered(AccessKind::Store, AccessKind::Load));

    let addr: u64 = kani::any();
    if validate_exclusive_pair(addr, addr, 8, true) {
        assert_eq!(addr & 7, 0);
    }
    assert!(!validate_exclusive_pair(addr, addr, 8, false));
}

#[kani::proof]
fn kani_a64_encoder_and_simd_contract_roundtrip() {
    let rd = A64Reg::new(0).unwrap();
    let rn = A64Reg::new(30).unwrap();
    let imm12: u16 = kani::any();
    if let Ok(w) = encode_add_imm64(rd, rn, imm12) {
        assert!(imm12 <= 0x0FFF);
        assert_eq!(classify_a64_insn(w), Ok(A64InsnClass::AddImm64));
    }
    let imm16: u16 = kani::any();
    let hw: u8 = kani::any();
    if let Ok(w) = encode_movz64(rd, imm16, hw) {
        assert!(hw <= 3);
        assert_eq!(classify_a64_insn(w), Ok(A64InsnClass::Movz64));
    }
    assert_eq!(classify_a64_insn(encode_ret(rn)), Ok(A64InsnClass::Ret));
    assert_eq!(
        classify_a64_insn(encode_svc(imm16)),
        Ok(A64InsnClass::ExceptionGen)
    );
    assert_eq!(
        classify_a64_insn(encode_bti(LandingPad::BtiJc)),
        Ok(A64InsnClass::Bti)
    );

    let vl: u16 = kani::any();
    let simd = SimdContract::Sve {
        vl_bytes: vl,
        declares_predicates: true,
    };
    if let Ok(pred_bytes) = simd.validate() {
        assert!(vl >= 16 && vl <= 256 && (vl % 16) == 0);
        assert_eq!(pred_bytes, vl / 8);
    }
}

#[kani::proof]
#[kani::unwind(2)]
fn kani_aarch64_latch_fault_absorbs() {
    let latch = AtomicAArch64Latch::new();
    let ready_first: bool = kani::any();
    if ready_first {
        assert!(latch.mark_ready().is_ok());
    }
    assert!(latch.fault() >= 1);
    assert!(latch.is_faulted());
    assert!(!latch.is_ready());
    assert_eq!(latch.mark_ready(), Err(ModelError::Faulted));
}
