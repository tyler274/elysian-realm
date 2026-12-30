//! Unit and adversarial tests for `elysian-aarch64-model` (`DAB-3416`, M50.4).

use elysian_aarch64_model::{
    A64InsnClass, A64Reg, AAPCS64_SP_ALIGN, AccessKind, AtomicAArch64Latch, BarrierOp, BtypeState,
    EC_BTI, EC_DABT_LOWER, EC_FPAC, EC_HVC_A64, EC_SMC_A64, EC_SVC_A64, EsrElx, ExceptionKind,
    ExceptionLevel, Gicv3State, Granule, INSN_DMB_ISH, INSN_DSB_ISH, INSN_ERET, INSN_ISB, INSN_NOP,
    IntIdClass, IrqGroup, LandingPad, MemAccess, ModelError, RoutingConfig, SPURIOUS_INTID,
    SimdContract, SpsrElx, Stage1Pte, Stage2Pte, SysReg, TranslationConfig, VaBank, auth_pointer,
    barrier_orders, check_bti, check_mte_access, classify_a64_insn, classify_intid,
    encode_add_imm64, encode_bti, encode_hvc, encode_movz64, encode_ret, encode_smc, encode_svc,
    eret, is_rcsc_ordered, requires_isb_after, sign_pointer, take_exception, translate_stage1,
    translate_stage2, translate_two_stage, validate_affinity, validate_exclusive_pair,
    validate_rattle_module,
};

#[test]
fn exception_routing_and_non_escalating_eret() {
    let routing = RoutingConfig {
        hcr_el2_tge: false,
        scr_el3_smd: false,
        vbar_elx: 0x2000,
    };
    let el0_spsr = SpsrElx::encode(ExceptionLevel::El0, false, 0, 0, false);
    let f = take_exception(
        ExceptionLevel::El0,
        ExceptionKind::Svc,
        0x4000,
        el0_spsr,
        0,
        routing,
    )
    .unwrap();
    assert_eq!(f.target_el, ExceptionLevel::El1);
    assert_eq!(f.esr.ec(), EC_SVC_A64);
    assert_eq!(f.vector_pc, 0x2400);

    // HCR_EL2.TGE redirects EL0 SVC to EL2.
    let mut tge = routing;
    tge.hcr_el2_tge = true;
    let f2 = take_exception(
        ExceptionLevel::El0,
        ExceptionKind::Svc,
        0x4000,
        el0_spsr,
        0,
        tge,
    )
    .unwrap();
    assert_eq!(f2.target_el, ExceptionLevel::El2);

    // HVC/SMC from EL0 fail closed.
    assert_eq!(
        take_exception(
            ExceptionLevel::El0,
            ExceptionKind::Hvc,
            0x4000,
            el0_spsr,
            0,
            routing
        ),
        Err(ModelError::InvalidTransition)
    );
    assert_eq!(
        take_exception(
            ExceptionLevel::El0,
            ExceptionKind::Smc,
            0x4000,
            el0_spsr,
            0,
            routing
        ),
        Err(ModelError::InvalidTransition)
    );

    // HVC from EL1 -> EL2; SMC from EL1 -> EL3 unless SCR_EL3.SMD == 1.
    let el1_spsr = SpsrElx::encode(ExceptionLevel::El1, true, 0xF, 0, false);
    let fh = take_exception(
        ExceptionLevel::El1,
        ExceptionKind::Hvc,
        0x5000,
        el1_spsr,
        1,
        routing,
    )
    .unwrap();
    assert_eq!(fh.target_el, ExceptionLevel::El2);
    assert_eq!(fh.esr.ec(), EC_HVC_A64);
    let fs = take_exception(
        ExceptionLevel::El1,
        ExceptionKind::Smc,
        0x5000,
        el1_spsr,
        2,
        routing,
    )
    .unwrap();
    assert_eq!(fs.target_el, ExceptionLevel::El3);
    assert_eq!(fs.esr.ec(), EC_SMC_A64);

    let mut smd = routing;
    smd.scr_el3_smd = true;
    assert_eq!(
        take_exception(
            ExceptionLevel::El1,
            ExceptionKind::Smc,
            0x5000,
            el1_spsr,
            0,
            smd
        ),
        Err(ModelError::PermissionDenied)
    );

    // Fault classes map to expected EC codes.
    let fb = take_exception(
        ExceptionLevel::El0,
        ExceptionKind::BtiFault,
        0x4000,
        el0_spsr,
        0,
        routing,
    )
    .unwrap();
    assert_eq!(fb.esr.ec(), EC_BTI);
    let fp = take_exception(
        ExceptionLevel::El0,
        ExceptionKind::PacFault,
        0x4000,
        el0_spsr,
        0,
        routing,
    )
    .unwrap();
    assert_eq!(fp.esr.ec(), EC_FPAC);
    let fd = take_exception(
        ExceptionLevel::El0,
        ExceptionKind::MteTagFault,
        0x4000,
        el0_spsr,
        0,
        routing,
    )
    .unwrap();
    assert_eq!(fd.esr.ec(), EC_DABT_LOWER);

    // Unaligned ELR/VBAR and reserved EL0h rejected.
    assert_eq!(
        take_exception(
            ExceptionLevel::El0,
            ExceptionKind::Svc,
            0x4002,
            el0_spsr,
            0,
            routing
        ),
        Err(ModelError::UnalignedAddress)
    );
    assert_eq!(SpsrElx(0x01).validate(), Err(ModelError::InvalidConfig));
    assert_eq!(EsrElx::encode(EC_SVC_A64, true, 0x42).iss(), 0x42);

    // ERET forbids privilege escalation and unaligned ELR.
    assert_eq!(
        eret(ExceptionLevel::El1, el0_spsr, 0x4000),
        Ok((ExceptionLevel::El0, 0x4000))
    );
    assert_eq!(
        eret(
            ExceptionLevel::El1,
            SpsrElx::encode(ExceptionLevel::El2, true, 0, 0, false),
            0x4000
        ),
        Err(ModelError::InvalidTransition)
    );
    assert_eq!(
        eret(ExceptionLevel::El0, el0_spsr, 0x4000),
        Err(ModelError::InvalidTransition)
    );
    assert_eq!(
        eret(ExceptionLevel::El1, el0_spsr, 0x4001),
        Err(ModelError::UnalignedAddress)
    );
}

#[test]
fn stage1_and_stage2_mmu_enforcement() {
    for granule in [Granule::G4K, Granule::G16K, Granule::G64K] {
        let base = granule.page_size();
        let cfg = TranslationConfig {
            granule,
            t0sz: 16,
            t1sz: 16,
            pa_bits: 48,
            wxn: true,
            pan: true,
            asid: 42,
            vmid: 9,
            ttbr0_el1: base,
            ttbr1_el1: base * 2,
            vttbr_el2: base * 3,
        };
        assert_eq!(cfg.select_va_bank(0x0000_0000_0001_0000), Ok(VaBank::Ttbr0));
        assert_eq!(cfg.select_va_bank(0xFFFF_8000_0000_0000), Ok(VaBank::Ttbr1));
        assert_eq!(
            cfg.select_va_bank(0x0010_0000_0000_0000),
            Err(ModelError::TranslationFault)
        );

        let s1_rx = Stage1Pte {
            valid: true,
            af: true,
            writable: false,
            user: true,
            uxn: false,
            pxn: true,
            attr_idx: 0,
            output_addr: base * 4,
        };
        let s2_rx = Stage2Pte {
            valid: true,
            af: true,
            readable: true,
            writable: false,
            xn: false,
            pa_base: base * 8,
        };
        let pa = translate_two_stage(
            &cfg,
            base + 0x123,
            ExceptionLevel::El0,
            MemAccess::Execute,
            &s1_rx,
            &s2_rx,
        )
        .unwrap();
        assert_eq!(pa, base * 8 + 0x123);

        // WXN blocks RWX execution; PXN blocks EL1 fetch; PAN blocks EL1 data access to EL0 page.
        let s1_rwx = Stage1Pte {
            writable: true,
            ..s1_rx
        };
        assert_eq!(
            translate_stage1(&cfg, base, ExceptionLevel::El0, MemAccess::Execute, &s1_rwx),
            Err(ModelError::AccessFault)
        );
        assert_eq!(
            translate_stage1(&cfg, base, ExceptionLevel::El1, MemAccess::Execute, &s1_rx),
            Err(ModelError::AccessFault)
        );
        assert_eq!(
            translate_stage1(&cfg, base, ExceptionLevel::El1, MemAccess::Read, &s1_rx),
            Err(ModelError::AccessFault)
        );
        // Stage-2 XN blocks guest execution.
        let s2_nx = Stage2Pte { xn: true, ..s2_rx };
        assert_eq!(
            translate_stage2(&cfg, base * 4, MemAccess::Execute, &s2_nx),
            Err(ModelError::AccessFault)
        );
    }
}

#[test]
fn gicv3_lifecycle_and_affinity() {
    assert_eq!(classify_intid(0), IntIdClass::Sgi);
    assert_eq!(classify_intid(27), IntIdClass::Ppi);
    assert_eq!(classify_intid(33), IntIdClass::Spi);
    assert_eq!(classify_intid(SPURIOUS_INTID), IntIdClass::Spurious);
    assert_eq!(classify_intid(1020), IntIdClass::Reserved);

    let mut gic = Gicv3State::new();
    gic.dist_enable_g1ns = true;
    gic.icc_pmr = 0x80;
    assert!(!gic.can_signal(33, IrqGroup::NonSecureGroup1, 0x90, false));
    assert!(!gic.can_signal(SPURIOUS_INTID, IrqGroup::NonSecureGroup1, 0x10, false));
    assert_eq!(
        gic.acknowledge_iar(33, IrqGroup::NonSecureGroup1, 0x40, false),
        Ok(33)
    );
    assert_eq!(
        gic.acknowledge_iar(34, IrqGroup::NonSecureGroup1, 0x20, false),
        Err(ModelError::InvalidTransition)
    );
    assert_eq!(gic.end_of_interrupt(34), Err(ModelError::InvalidInterrupt));
    assert_eq!(gic.end_of_interrupt(33), Ok(()));

    assert_eq!(validate_affinity(7, 0, 0, 0, 16), Ok(7));
    assert_eq!(
        validate_affinity(16, 0, 0, 0, 16),
        Err(ModelError::InvalidInterrupt)
    );
    assert_eq!(
        validate_affinity(0, 0, 1, 0, 16),
        Err(ModelError::InvalidInterrupt)
    );
    assert_eq!(
        validate_affinity(0, 0, 0, 0, 0),
        Err(ModelError::InvalidConfig)
    );
}

#[test]
fn pac_bti_mte_and_memory_model() {
    let signed = sign_pointer(0x0000_0000_1234_5678, 48, 0xABCD, 0x1337_BEEF).unwrap();
    assert_eq!(
        auth_pointer(signed, 48, 0xABCD, 0x1337_BEEF),
        Ok(0x0000_0000_1234_5678)
    );
    assert_eq!(
        auth_pointer(signed, 48, 0xABCE, 0x1337_BEEF),
        Err(ModelError::PacAuthFault)
    );

    assert_eq!(check_bti(BtypeState::C, LandingPad::BtiC), Ok(()));
    assert_eq!(
        check_bti(BtypeState::C, LandingPad::BtiJ),
        Err(ModelError::BtiFault)
    );
    assert_eq!(check_bti(BtypeState::J, LandingPad::BtiJ), Ok(()));
    assert_eq!(check_bti(BtypeState::Jc, LandingPad::BtiJc), Ok(()));
    assert_eq!(check_bti(BtypeState::None, LandingPad::None), Ok(()));

    assert_eq!(check_mte_access(5, 5, false), Ok(()));
    assert_eq!(check_mte_access(5, 6, false), Err(ModelError::MteTagFault));
    assert_eq!(check_mte_access(5, 6, true), Ok(()));
    assert_eq!(
        check_mte_access(16, 0, false),
        Err(ModelError::InvalidConfig)
    );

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
    assert!(is_rcsc_ordered(
        AccessKind::StoreRelease,
        AccessKind::LoadAcquire
    ));
    assert!(requires_isb_after(SysReg::Ttbr0El1));
    assert!(!requires_isb_after(SysReg::TpidrEl0));
    assert!(validate_exclusive_pair(0x1008, 0x1008, 8, true));
    assert!(!validate_exclusive_pair(0x1004, 0x1004, 8, true));
}

#[test]
fn rattle_a64_backend_and_latch() {
    let x0 = A64Reg::new(0).unwrap();
    let x1 = A64Reg::new(1).unwrap();
    let x30 = A64Reg::new(30).unwrap();
    assert!(x0.is_arg());
    assert!(A64Reg::new(19).unwrap().is_callee_saved());
    assert_eq!(A64Reg::new(32), Err(ModelError::InvalidEncoding));

    let prog = [
        encode_bti(LandingPad::BtiC),
        encode_movz64(x0, 42, 0).unwrap(),
        encode_add_imm64(x0, x1, 8).unwrap(),
        INSN_DMB_ISH,
        INSN_DSB_ISH,
        INSN_ISB,
        INSN_NOP,
        encode_svc(0),
        encode_hvc(1),
        encode_smc(2),
        INSN_ERET,
        encode_ret(x30),
    ];
    assert_eq!(
        validate_rattle_module(
            &prog,
            AAPCS64_SP_ALIGN * 4,
            true,
            SimdContract::Sve {
                vl_bytes: 32,
                declares_predicates: true,
            }
        ),
        Ok(())
    );
    assert_eq!(
        classify_a64_insn(0xFFFF_FFFF),
        Err(ModelError::InvalidEncoding)
    );
    assert_eq!(
        validate_rattle_module(&prog, AAPCS64_SP_ALIGN + 8, true, SimdContract::None),
        Err(ModelError::UnalignedAddress)
    );
    assert_eq!(
        validate_rattle_module(&[INSN_NOP], AAPCS64_SP_ALIGN, true, SimdContract::None),
        Err(ModelError::BtiFault)
    );
    assert_eq!(
        SimdContract::Sve {
            vl_bytes: 24,
            declares_predicates: true
        }
        .validate(),
        Err(ModelError::InvalidSimdContract)
    );
    assert_eq!(classify_a64_insn(encode_ret(x30)), Ok(A64InsnClass::Ret));

    let latch = AtomicAArch64Latch::new();
    assert_eq!(latch.mark_ready(), Ok(1));
    assert!(latch.is_ready());
    assert!(latch.fault() >= 2);
    assert!(latch.is_faulted());
    assert!(!latch.is_ready());
    assert_eq!(latch.mark_ready(), Err(ModelError::Faulted));
}
