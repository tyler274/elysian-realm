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
