//! Integration tests for `elysian-riscv64-model`.

use elysian_riscv64_model::{
    AtomicRiscv64Latch, DecodedInsn, DelegationConfig, EID_BASE, EID_HSM, EID_IPI, EID_SRST,
    EID_TIME, EXC_ECALL_M, EXC_ECALL_U, EXC_LOAD_PAGE_FAULT, HWPROBE_BASE_BEHAVIOR_IMA,
    HWPROBE_FLAG_WHICH_CPUS, HWPROBE_IMA_C, HWPROBE_IMA_FD, HWPROBE_IMA_V,
    HWPROBE_KEY_BASE_BEHAVIOR, HWPROBE_KEY_IMA_EXT_0, HWPROBE_KEY_ZICBOZ_BLOCK_SIZE, HsmHartState,
    HwprobePair, HwprobeProfile, INSN_ECALL, INSN_FENCE_RW_RW, INSN_NOP, INSN_SFENCE_VMA,
    INSN_SRET, IRQ_S_TIMER, Lmul, MemAccess, ModelError, PTE_A, PTE_D, PTE_R, PTE_U, PTE_V, PTE_W,
    PTE_X, PageSize, PmpAddrMode, PmpCfg, PmpEntry, PrivilegeMode, Rv64InsnClass, Rv64Reg,
    Rv64State, RvvContext, SBI_ERR_ALREADY_AVAILABLE, SBI_ERR_INVALID_ADDRESS,
    SBI_ERR_INVALID_PARAM, SBI_ERR_NOT_SUPPORTED, SBI_SPEC_VERSION_2_0, SBI_SUCCESS, Satp,
    SatpMode, SbiCall, SbiModelState, Sew, StepOutcome, SvPte, TranslationContext, TrapCause,
    VsState, Vtype, check_pmp_access, classify_rv64_insn, compute_vlmax, decode_vtype,
    dispatch_sbi, encode_add, encode_addi, encode_lui, encode_sub, encode_vtype,
    evaluate_hwprobe_slice, is_canonical_va, pmp_entry_range, route_trap, run_steps, step_rv64,
    translate_sv_leaf, validate_mret, validate_rvv_context_switch, validate_sp_align,
    validate_sret, validate_vlen_elen, vsetvl,
};

#[test]
fn rv64_isa_encode_classify_and_step() {
    let x0 = Rv64Reg::new(0).unwrap();
    let x1 = Rv64Reg::new(1).unwrap();
    let x2 = Rv64Reg::new(2).unwrap();
    let x3 = Rv64Reg::new(3).unwrap();
    assert_eq!(Rv64Reg::new(32), Err(ModelError::InvalidEncoding));

    assert_eq!(classify_rv64_insn(INSN_NOP), Rv64InsnClass::Alu);
    assert_eq!(classify_rv64_insn(INSN_ECALL), Rv64InsnClass::Ecall);
    assert_eq!(classify_rv64_insn(INSN_SRET), Rv64InsnClass::PrivReturn);
    assert_eq!(classify_rv64_insn(INSN_FENCE_RW_RW), Rv64InsnClass::Barrier);
    assert_eq!(classify_rv64_insn(INSN_SFENCE_VMA), Rv64InsnClass::Barrier);

    assert_eq!(encode_addi(x1, x0, 42).unwrap(), 0x02a0_0093);
    assert_eq!(encode_addi(x1, x0, 2048), Err(ModelError::InvalidEncoding));
    assert_eq!(encode_lui(x1, 0x1_0000).unwrap(), 0x1000_00b7);
    assert_eq!(encode_lui(x1, 1 << 20), Err(ModelError::InvalidEncoding));
    assert_eq!(encode_add(x3, x1, x2), 0x0020_81b3);
    assert_eq!(encode_sub(x3, x1, x2), 0x4020_81b3);
    assert_eq!(validate_sp_align(0x8000_1000), Ok(()));
    assert_eq!(
        validate_sp_align(0x8000_1008),
        Err(ModelError::InvalidAlignment)
    );

    let mut st = Rv64State::new(0x1000, PrivilegeMode::User).unwrap();
    let prog = [
        DecodedInsn::Addi {
            rd: x0,
            rs1: x0,
            imm: 99,
        },
        DecodedInsn::Addi {
            rd: x1,
            rs1: x0,
            imm: 10,
        },
        DecodedInsn::Addi {
            rd: x2,
            rs1: x0,
            imm: 32,
        },
        DecodedInsn::Add {
            rd: x3,
            rs1: x1,
            rs2: x2,
        },
        DecodedInsn::Ecall,
    ];
    let n = run_steps(&mut st, &prog).unwrap();
    assert_eq!(n, 5);
    assert_eq!(st.read_reg(x0), 0);
    assert_eq!(st.read_reg(x3), 42);
    assert_eq!(
        step_rv64(&mut st, DecodedInsn::SfenceVma),
        Err(ModelError::InvalidPrivilege)
    );
    assert_eq!(
        step_rv64(&mut st, DecodedInsn::Ecall),
        Ok(StepOutcome::Ecall(PrivilegeMode::User))
    );
}

#[test]
fn rvv_vsetvl_and_context_switch() {
    let cfg = validate_vlen_elen(128, 64).unwrap();
    assert_eq!(
        validate_vlen_elen(129, 64),
        Err(ModelError::InvalidRvvConfig)
    );
    assert_eq!(
        validate_vlen_elen(128, 256),
        Err(ModelError::InvalidRvvConfig)
    );
    assert_eq!(compute_vlmax(cfg, Sew::E32, Lmul::M1).unwrap(), 4);
    assert_eq!(compute_vlmax(cfg, Sew::E16, Lmul::M4).unwrap(), 32);
    assert_eq!(
        compute_vlmax(cfg, Sew::E64, Lmul::Mf8),
        Err(ModelError::InvalidRvvConfig)
    );

    let vt = Vtype {
        vill: false,
        vma: true,
        vta: true,
        sew: Sew::E32,
        lmul: Lmul::M2,
    };
    let raw = encode_vtype(vt);
    assert_eq!(decode_vtype(raw), vt);
    let (vl, got) = vsetvl(cfg, 100, raw);
    assert!(!got.vill);
    assert_eq!(vl, 8);

    let (bad_vl, bad_vt) = vsetvl(cfg, 4, 0x04); // reserved LMUL = 0b100.
    assert_eq!(bad_vl, 0);
    assert!(bad_vt.vill);

    let ctx = RvvContext {
        vs: VsState::Dirty,
        vtype: vt,
        vl: 8,
        vstart: 3,
        vxsat: 0,
        vxrm: 2,
    };
    assert!(ctx.vs.needs_save());
    assert_eq!(validate_rvv_context_switch(cfg, ctx), Ok(()));
    let mut bad = ctx;
    bad.vstart = 8;
    assert_eq!(
        validate_rvv_context_switch(cfg, bad),
        Err(ModelError::InvalidRvvConfig)
    );
}

#[test]
fn sv39_sv48_sv57_mmu_rules() {
    let satp = Satp {
        mode: SatpMode::Sv48,
        asid: 0x1234,
        root_ppn: 0x8_0001,
    };
    let raw = satp.encode().unwrap();
    assert_eq!(Satp::decode(raw).unwrap(), satp);

    assert!(is_canonical_va(SatpMode::Sv39, 0xffff_ffc0_0000_0000));
    assert!(!is_canonical_va(SatpMode::Sv39, 0x0000_0040_0000_0000));
    assert!(is_canonical_va(SatpMode::Sv48, 0xffff_8000_0000_1000));
    assert!(!is_canonical_va(SatpMode::Sv48, 0x0001_0000_0000_1000));
    assert!(is_canonical_va(SatpMode::Sv57, 0xff00_0000_0000_1000));
    assert!(!is_canonical_va(SatpMode::Sv57, 0x0100_0000_0000_1000));

    let ctx = TranslationContext {
        mode: SatpMode::Sv39,
        priv_mode: PrivilegeMode::Supervisor,
        sum: false,
        mxr: true,
        wxn_policy: true,
    };
    // Valid 2 MiB megapage executable leaf (PPN aligned to 9 low zero bits).
    let pte = SvPte::new(PTE_V | PTE_X | PTE_A | (0x200u64 << 10));
    let pa = translate_sv_leaf(ctx, 0x1234, pte, PageSize::Size2M, MemAccess::Read).unwrap();
    assert_eq!(pa, (0x200u64 << 12) | 0x1234);

    // Unaligned megapage fails closed.
    let bad_align = SvPte::new(PTE_V | PTE_R | PTE_A | (0x201u64 << 10));
    assert_eq!(
        translate_sv_leaf(ctx, 0, bad_align, PageSize::Size2M, MemAccess::Read),
        Err(ModelError::InvalidPte)
    );

    // Reserved high bits (54..=63) fail closed in baseline Sv*.
    let res_b54 = SvPte::new(PTE_V | PTE_R | PTE_A | (0x10u64 << 10) | (1u64 << 54));
    assert_eq!(
        translate_sv_leaf(ctx, 0, res_b54, PageSize::Size4K, MemAccess::Read),
        Err(ModelError::InvalidPte)
    );
    let res_b63 = SvPte::new(PTE_V | PTE_R | PTE_A | (0x10u64 << 10) | (1u64 << 63));
    assert_eq!(
        translate_sv_leaf(ctx, 0, res_b63, PageSize::Size4K, MemAccess::Read),
        Err(ModelError::InvalidPte)
    );

    // W && !R is reserved/invalid.
    let w_only = SvPte::new(PTE_V | PTE_W | PTE_A | PTE_D | (0x10u64 << 10));
    assert_eq!(
        translate_sv_leaf(ctx, 0, w_only, PageSize::Size4K, MemAccess::Write),
        Err(ModelError::InvalidPte)
    );

    // W && X rejected under W^X policy.
    let wx = SvPte::new(PTE_V | PTE_R | PTE_W | PTE_X | PTE_A | PTE_D | (0x10u64 << 10));
    assert_eq!(
        translate_sv_leaf(ctx, 0, wx, PageSize::Size4K, MemAccess::Exec),
        Err(ModelError::WwxViolation)
    );

    // User page denied to S-mode without SUM.
    let u_rw = SvPte::new(PTE_V | PTE_R | PTE_W | PTE_U | PTE_A | PTE_D | (0x10u64 << 10));
    assert_eq!(
        translate_sv_leaf(ctx, 0, u_rw, PageSize::Size4K, MemAccess::Read),
        Err(ModelError::PermissionDenied)
    );
    let mut ctx_sum = ctx;
    ctx_sum.sum = true;
    assert_eq!(
        translate_sv_leaf(ctx_sum, 0x80, u_rw, PageSize::Size4K, MemAccess::Write),
        Ok(0x10080)
    );
}

#[test]
fn pmp_tor_na4_napot_and_lock() {
    let tor_cfg = PmpCfg {
        r: true,
        w: true,
        x: false,
        mode: PmpAddrMode::Tor,
        locked: true,
    };
    let encoded = tor_cfg.encode().unwrap();
    assert_eq!(PmpCfg::decode(encoded).unwrap(), tor_cfg);
    assert_eq!(PmpCfg::decode(0x02), Err(ModelError::InvalidPmpConfig)); // W && !R.

    let entries = [
        PmpEntry {
            cfg: PmpCfg {
                r: false,
                w: false,
                x: false,
                mode: PmpAddrMode::Off,
                locked: false,
            },
            pmpaddr: 0x8000_0000 >> 2,
        },
        PmpEntry {
            cfg: tor_cfg,
            pmpaddr: 0x8000_1000 >> 2,
        },
        PmpEntry {
            cfg: PmpCfg {
                r: true,
                w: false,
                x: true,
                mode: PmpAddrMode::Napot,
                locked: false,
            },
            // NAPOT 4 KiB region at 0x9000_0000: (base >> 2) | ((4096 >> 3) - 1)
            pmpaddr: (0x9000_0000u64 >> 2) | 0x1ff,
        },
    ];
    let r1 = pmp_entry_range(&entries, 1).unwrap().unwrap();
    assert_eq!(r1.start, 0x8000_0000);
    assert_eq!(r1.end_exclusive, Some(0x8000_1000));
    let r2 = pmp_entry_range(&entries, 2).unwrap().unwrap();
    assert_eq!(r2.start, 0x9000_0000);
    assert_eq!(r2.end_exclusive, Some(0x9000_1000));

    // Locked TOR denies exec even in M-mode.
    assert_eq!(
        check_pmp_access(
            &entries,
            0x8000_0000,
            4,
            MemAccess::Exec,
            PrivilegeMode::Machine
        ),
        Err(ModelError::PmpDenied)
    );
    // Partial overlap fails closed.
    assert_eq!(
        check_pmp_access(
            &entries,
            0x8000_0ffe,
            4,
            MemAccess::Read,
            PrivilegeMode::Supervisor
        ),
        Err(ModelError::PmpDenied)
    );
    // Unmatched region denied to S-mode, allowed to M-mode.
    assert_eq!(
        check_pmp_access(
            &entries,
            0xa000_0000,
            4,
            MemAccess::Read,
            PrivilegeMode::Supervisor
        ),
        Err(ModelError::PmpDenied)
    );
    assert_eq!(
        check_pmp_access(
            &entries,
            0xa000_0000,
            4,
            MemAccess::Read,
            PrivilegeMode::Machine
        ),
        Ok(())
    );
}

#[test]
fn trap_delegation_and_returns() {
    let deleg = DelegationConfig::default_smode();
    assert_eq!(
        route_trap(
            deleg,
            PrivilegeMode::User,
            TrapCause::exception(EXC_ECALL_U)
        ),
        PrivilegeMode::Supervisor
    );
    assert_eq!(
        route_trap(
            deleg,
            PrivilegeMode::Supervisor,
            TrapCause::exception(EXC_LOAD_PAGE_FAULT)
        ),
        PrivilegeMode::Supervisor
    );
    assert_eq!(
        route_trap(
            deleg,
            PrivilegeMode::Supervisor,
            TrapCause::exception(EXC_ECALL_M)
        ),
        PrivilegeMode::Machine
    );
    assert_eq!(
        route_trap(
            deleg,
            PrivilegeMode::Machine,
            TrapCause::interrupt(IRQ_S_TIMER)
        ),
        PrivilegeMode::Machine
    );
    assert_eq!(
        route_trap(
            deleg,
            PrivilegeMode::User,
            TrapCause::interrupt(IRQ_S_TIMER)
        ),
        PrivilegeMode::Supervisor
    );

    let cause = TrapCause::interrupt(IRQ_S_TIMER);
    assert_eq!(TrapCause::decode(cause.encode().unwrap()), cause);
    assert_eq!(
        validate_sret(PrivilegeMode::Supervisor, PrivilegeMode::User, true, 0x1002),
        Ok((PrivilegeMode::User, true, 0x1002))
    );
    assert_eq!(
        validate_sret(
            PrivilegeMode::Supervisor,
            PrivilegeMode::Machine,
            true,
            0x1000
        ),
        Err(ModelError::TrapDelegationDenied)
    );
    assert_eq!(
        validate_sret(PrivilegeMode::User, PrivilegeMode::User, true, 0x1000),
        Err(ModelError::InvalidPrivilege)
    );
    assert_eq!(
        validate_mret(
            PrivilegeMode::Machine,
            PrivilegeMode::Supervisor,
            false,
            0x8000_0000
        ),
        Ok((PrivilegeMode::Supervisor, false, 0x8000_0000))
    );
}

#[test]
fn sbi_v2_dispatch_and_hwprobe() {
    let mut sbi = SbiModelState::new(4).unwrap();
    let ver = dispatch_sbi(
        &mut sbi,
        0,
        SbiCall {
            eid: EID_BASE,
            fid: 0,
            args: [0; 6],
        },
    )
    .unwrap();
    assert_eq!(ver.error, SBI_SUCCESS);
    assert_eq!(ver.value, SBI_SPEC_VERSION_2_0);

    let probe = dispatch_sbi(
        &mut sbi,
        0,
        SbiCall {
            eid: EID_BASE,
            fid: 3,
            args: [EID_HSM, 0, 0, 0, 0, 0],
        },
    )
    .unwrap();
    assert_eq!(probe.value, 1);

    let start = dispatch_sbi(
        &mut sbi,
        0,
        SbiCall {
            eid: EID_HSM,
            fid: 0,
            args: [1, 0x8020_0000, 0, 0, 0, 0],
        },
    )
    .unwrap();
    assert_eq!(start.error, SBI_SUCCESS);
    assert_eq!(sbi.hart_states[1], HsmHartState::Started);
    assert_eq!(
        dispatch_sbi(
            &mut sbi,
            0,
            SbiCall {
                eid: EID_HSM,
                fid: 0,
                args: [1, 0x8020_0000, 0, 0, 0, 0],
            },
        )
        .unwrap()
        .error,
        SBI_ERR_ALREADY_AVAILABLE
    );
    assert_eq!(
        dispatch_sbi(
            &mut sbi,
            0,
            SbiCall {
                eid: EID_HSM,
                fid: 0,
                args: [2, 0x8020_0001, 0, 0, 0, 0],
            },
        )
        .unwrap()
        .error,
        SBI_ERR_INVALID_ADDRESS
    );

    dispatch_sbi(
        &mut sbi,
        1,
        SbiCall {
            eid: EID_TIME,
            fid: 0,
            args: [12345, 0, 0, 0, 0, 0],
        },
    )
    .unwrap();
    assert_eq!(sbi.timers[1], 12345);

    dispatch_sbi(
        &mut sbi,
        0,
        SbiCall {
            eid: EID_IPI,
            fid: 0,
            args: [0b1010, 0, 0, 0, 0, 0],
        },
    )
    .unwrap();
    assert!(sbi.pending_ipi[1] && sbi.pending_ipi[3] && !sbi.pending_ipi[2]);

    assert_eq!(
        dispatch_sbi(
            &mut sbi,
            0,
            SbiCall {
                eid: EID_SRST,
                fid: 0,
                args: [9, 0, 0, 0, 0, 0],
            },
        )
        .unwrap()
        .error,
        SBI_ERR_INVALID_PARAM
    );
    assert_eq!(
        dispatch_sbi(
            &mut sbi,
            0,
            SbiCall {
                eid: 0xdead,
                fid: 0,
                args: [0; 6],
            },
        )
        .unwrap()
        .error,
        SBI_ERR_NOT_SUPPORTED
    );

    let profile = HwprobeProfile::baseline_rv64gcv();
    let mut pairs = [
        HwprobePair {
            key: HWPROBE_KEY_BASE_BEHAVIOR,
            value: 0,
        },
        HwprobePair {
            key: HWPROBE_KEY_IMA_EXT_0,
            value: 0,
        },
        HwprobePair {
            key: HWPROBE_KEY_ZICBOZ_BLOCK_SIZE,
            value: 0,
        },
        HwprobePair {
            key: 999,
            value: 77,
        },
    ];
    evaluate_hwprobe_slice(profile, &mut pairs, HWPROBE_FLAG_WHICH_CPUS).unwrap();
    assert_eq!(pairs[0].value, HWPROBE_BASE_BEHAVIOR_IMA);
    assert_ne!(
        pairs[1].value & (HWPROBE_IMA_FD | HWPROBE_IMA_C | HWPROBE_IMA_V),
        0
    );
    assert_eq!(pairs[2].value, 64);
    assert_eq!(pairs[3], HwprobePair { key: -1, value: 0 });
    assert_eq!(
        evaluate_hwprobe_slice(profile, &mut pairs, 0x80),
        Err(ModelError::InvalidHwprobeRequest)
    );
}

#[test]
fn absorbing_latch_semantics() {
    let latch = AtomicRiscv64Latch::new();
    assert!(!latch.is_ready());
    assert!(!latch.is_faulted());
    let e1 = latch.mark_ready().unwrap();
    assert_eq!(e1, 1);
    assert!(latch.is_ready());
    let e2 = latch.fault();
    assert_eq!(e2, 2);
    assert!(latch.is_faulted());
    assert!(!latch.is_ready());
    assert_eq!(latch.mark_ready(), Err(ModelError::Faulted));
}

#[test]
fn rv64_mafd_execution_classification_and_nan_boxing() {
    use elysian_riscv64_model::{
        AmoOp, AmoWidth, CANONICAL_QNAN_F32, CANONICAL_QNAN_F64, FpuState, MafdClass, MulDivOp,
        ReservationSlot, box_f32, classify_mafd_insn, encode_rv64m, exec_amo_rmw, exec_rv64m,
        fclass_d, fclass_s, unbox_f32, validate_amo_align, validate_frm,
    };

    let r1 = Rv64Reg::new(1).unwrap();
    let r2 = Rv64Reg::new(2).unwrap();
    let r3 = Rv64Reg::new(3).unwrap();
    assert_eq!(
        classify_mafd_insn(encode_rv64m(MulDivOp::Mul, r3, r1, r2)),
        MafdClass::Rv64M
    );
    assert_eq!(classify_mafd_insn(0x0000_202f), MafdClass::Rv64A);
    assert_eq!(classify_mafd_insn(0x0000_0053), MafdClass::Rv64F);
    assert_eq!(classify_mafd_insn(0x0200_0053), MafdClass::Rv64D);
    assert_eq!(classify_mafd_insn(INSN_NOP), MafdClass::Other);

    // M extension edge cases (divide by zero, signed overflow).
    assert_eq!(exec_rv64m(MulDivOp::Mul, 6, 7), 42);
    assert_eq!(exec_rv64m(MulDivOp::Mulhu, u64::MAX, 2), 1);
    assert_eq!(exec_rv64m(MulDivOp::Div, 9, 0), u64::MAX);
    assert_eq!(exec_rv64m(MulDivOp::Divu, 9, 0), u64::MAX);
    assert_eq!(exec_rv64m(MulDivOp::Rem, 9, 0), 9);
    assert_eq!(exec_rv64m(MulDivOp::Remu, 9, 0), 9);
    assert_eq!(
        exec_rv64m(MulDivOp::Div, i64::MIN as u64, (-1i64) as u64),
        i64::MIN as u64
    );
    assert_eq!(
        exec_rv64m(MulDivOp::Rem, i64::MIN as u64, (-1i64) as u64),
        0
    );

    // A extension alignment, AMO RMW, and LR/SC reservation lifecycle.
    assert_eq!(validate_amo_align(0x1004, AmoWidth::Word), Ok(()));
    assert_eq!(
        validate_amo_align(0x1004, AmoWidth::Double),
        Err(ModelError::InvalidAlignment)
    );
    assert_eq!(exec_amo_rmw(AmoOp::Add, 10, 5), 15);
    assert_eq!(exec_amo_rmw(AmoOp::Min, (-5i64) as u64, 3), (-5i64) as u64);
    assert_eq!(exec_amo_rmw(AmoOp::Maxu, 3, u64::MAX), u64::MAX);

    let mut res = ReservationSlot::new();
    assert_eq!(res.store_conditional(0x2000, AmoWidth::Double), Ok(1));
    res.load_reserve(0x2000, AmoWidth::Double).unwrap();
    assert_eq!(res.store_conditional(0x2000, AmoWidth::Double), Ok(0));
    assert_eq!(res.store_conditional(0x2000, AmoWidth::Double), Ok(1));
    res.load_reserve(0x2000, AmoWidth::Word).unwrap();
    res.invalidate();
    assert_eq!(res.store_conditional(0x2000, AmoWidth::Word), Ok(1));

    // F/D NaN-boxing, fclass masks, and frm validation.
    let f1 = 1.0f32.to_bits();
    assert_eq!(unbox_f32(box_f32(f1)), f1);
    assert_eq!(unbox_f32(f1 as u64), CANONICAL_QNAN_F32);
    assert_eq!(fclass_s(0x8000_0000), 1 << 3);
    assert_eq!(fclass_s(CANONICAL_QNAN_F32), 1 << 9);
    assert_eq!(fclass_d(0x7ff0_0000_0000_0000), 1 << 7);
    assert_eq!(fclass_d(CANONICAL_QNAN_F64), 1 << 9);
    assert_eq!(validate_frm(0), Ok(()));
    assert_eq!(validate_frm(7), Ok(()));
    assert_eq!(validate_frm(5), Err(ModelError::InvalidEncoding));
    assert_eq!(validate_frm(6), Err(ModelError::InvalidEncoding));

    let mut fpu = FpuState::new();
    fpu.write_f32(r1, f1);
    assert_eq!(fpu.read_f32(r1), f1);
    fpu.write_f64(r2, 2.5f64.to_bits());
    assert_eq!(fpu.read_f64(r2), 2.5f64.to_bits());
    fpu.set_frm(2).unwrap();
    fpu.or_fflags(0x03);
    assert_eq!(fpu.fcsr(), (2 << 5) | 0x03);
    assert_eq!(fpu.frm(), 2);
    assert_eq!(fpu.fflags(), 0x03);
    fpu.clear_fflags();
    assert_eq!(fpu.frm(), 2);
    assert_eq!(fpu.fflags(), 0);
    fpu.reset_fcsr();
    assert_eq!(fpu.fcsr(), 0);
}

#[test]
fn rv64_mafd_word_ops_codecs_and_canonical_nans() {
    use elysian_riscv64_model::{
        AmoOp, AmoWidth, CANONICAL_QNAN_F32, CANONICAL_QNAN_F64, DecodedRv64A, DecodedRv64M,
        MafdClass, MulDivOp, MulDivWOp, OPCODE_OP_32, canonicalize_f32, canonicalize_f64,
        classify_mafd_insn, decode_rv64a, decode_rv64m, encode_rv64a, encode_rv64m, encode_rv64m_w,
        exec_amo_rmw_w, exec_rv64m_w, is_nan_f32, is_nan_f64,
    };

    let r1 = Rv64Reg::new(1).unwrap();
    let r2 = Rv64Reg::new(2).unwrap();
    let r3 = Rv64Reg::new(3).unwrap();
    let x0 = Rv64Reg::new(0).unwrap();

    // RV64M wide & *W encode/decode roundtrips and reserved OP-32 rejection.
    let mul = encode_rv64m(MulDivOp::Mulhsu, r3, r1, r2);
    assert_eq!(
        decode_rv64m(mul),
        Ok(DecodedRv64M::Wide {
            op: MulDivOp::Mulhsu,
            rd: r3,
            rs1: r1,
            rs2: r2,
        })
    );
    for op in [
        MulDivWOp::Mulw,
        MulDivWOp::Divw,
        MulDivWOp::Divuw,
        MulDivWOp::Remw,
        MulDivWOp::Remuw,
    ] {
        let word = encode_rv64m_w(op, r3, r1, r2);
        assert_eq!(classify_mafd_insn(word), MafdClass::Rv64M);
        assert_eq!(
            decode_rv64m(word),
            Ok(DecodedRv64M::Word {
                op,
                rd: r3,
                rs1: r1,
                rs2: r2,
            })
        );
    }
    // funct3 = 1 on OP-32 with funct7 = 0x01 is reserved.
    assert_eq!(
        decode_rv64m((0x01 << 25) | (1 << 12) | OPCODE_OP_32),
        Err(ModelError::InvalidEncoding)
    );
    assert_eq!(decode_rv64m(INSN_NOP), Err(ModelError::InvalidEncoding));

    // RV64M *W execution edge cases (sign extension, div-by-zero, i32::MIN / -1).
    let junk = 0xdead_beef_0000_0000u64;
    assert_eq!(
        exec_rv64m_w(MulDivWOp::Mulw, junk | 0xffff_ffff, 2),
        (-2i64) as u64
    );
    assert_eq!(exec_rv64m_w(MulDivWOp::Divw, 7, 0), u64::MAX);
    assert_eq!(exec_rv64m_w(MulDivWOp::Divuw, 7, 0), u64::MAX);
    assert_eq!(
        exec_rv64m_w(MulDivWOp::Remw, junk | 0xffff_fffd, 0),
        (-3i64) as u64
    );
    assert_eq!(
        exec_rv64m_w(MulDivWOp::Remuw, 0x8000_0001, 0),
        0xffff_ffff_8000_0001
    );
    assert_eq!(
        exec_rv64m_w(
            MulDivWOp::Divw,
            i32::MIN as u32 as u64,
            (-1i32) as u32 as u64
        ),
        0xffff_ffff_8000_0000
    );
    assert_eq!(
        exec_rv64m_w(
            MulDivWOp::Remw,
            i32::MIN as u32 as u64,
            (-1i32) as u32 as u64
        ),
        0
    );
    assert_eq!(
        exec_rv64m_w(MulDivWOp::Divuw, 0x8000_0000, 1),
        0xffff_ffff_8000_0000
    );

    // RV64A encode/decode roundtrips, aq/rl bits, LR rs2==x0 rule, and AMO*.W sign extension.
    let lr = DecodedRv64A {
        op: AmoOp::Lr,
        width: AmoWidth::Double,
        aq: true,
        rl: false,
        rd: r3,
        rs1: r1,
        rs2: x0,
    };
    let lr_insn = encode_rv64a(lr).unwrap();
    assert_eq!(classify_mafd_insn(lr_insn), MafdClass::Rv64A);
    assert_eq!(decode_rv64a(lr_insn), Ok(lr));

    let bad_lr = DecodedRv64A { rs2: r2, ..lr };
    assert_eq!(encode_rv64a(bad_lr), Err(ModelError::InvalidEncoding));
    assert_eq!(
        decode_rv64a(lr_insn | (1 << 20)),
        Err(ModelError::InvalidEncoding)
    );
    assert_eq!(decode_rv64a(0x0000_102f), Err(ModelError::InvalidEncoding));
    assert_eq!(decode_rv64a(0xf800_202f), Err(ModelError::InvalidEncoding));

    for op in [
        AmoOp::Sc,
        AmoOp::Swap,
        AmoOp::Add,
        AmoOp::Xor,
        AmoOp::And,
        AmoOp::Or,
        AmoOp::Min,
        AmoOp::Max,
        AmoOp::Minu,
        AmoOp::Maxu,
    ] {
        let d = DecodedRv64A {
            op,
            width: AmoWidth::Word,
            aq: true,
            rl: true,
            rd: r3,
            rs1: r1,
            rs2: r2,
        };
        let insn = encode_rv64a(d).unwrap();
        assert_eq!(decode_rv64a(insn), Ok(d));
    }
    assert_eq!(
        exec_amo_rmw_w(AmoOp::Add, 0xffff_fffe, 5),
        (3, 0xffff_ffff_ffff_fffe)
    );
    assert_eq!(
        exec_amo_rmw_w(AmoOp::Min, 0xffff_fffb, 3),
        (0xffff_fffb, 0xffff_ffff_ffff_fffb)
    );
    assert_eq!(
        exec_amo_rmw_w(AmoOp::Maxu, 0x8000_0000, 1),
        (0x8000_0000, 0xffff_ffff_8000_0000)
    );

    // RV64 F/D NaN canonicalization.
    let snan32 = 0x7f80_0001u32;
    let snan64 = 0x7ff0_0000_0000_0001u64;
    assert!(is_nan_f32(snan32));
    assert!(!is_nan_f32(0x7f80_0000));
    assert_eq!(canonicalize_f32(snan32), CANONICAL_QNAN_F32);
    assert_eq!(canonicalize_f32(0x8000_0000), 0x8000_0000);
    assert!(is_nan_f64(snan64));
    assert!(!is_nan_f64(0x7ff0_0000_0000_0000));
    assert_eq!(canonicalize_f64(snan64), CANONICAL_QNAN_F64);
    assert_eq!(
        canonicalize_f64(0xfff0_0000_0000_0000),
        0xfff0_0000_0000_0000
    );
}
