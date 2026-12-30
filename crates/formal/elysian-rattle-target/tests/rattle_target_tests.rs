//! Integration tests for `elysian-rattle-target`.

use elysian_aarch64_model::{
    BarrierOp, ExceptionLevel, Granule, INSN_BTI_C, INSN_DSB_ISH, INSN_NOP, LandingPad,
    MemAccess as AArch64MemAccess, SimdContract, Stage1Pte, TranslationConfig,
};
use elysian_antt_bridge::{CacheConfig, default_antt_swap_blueprint};
use elysian_rattle_target::{
    AsmFnContract, AtomicRattleTargetLatch, CrossIsaTrace, FieldLayout, MAX_TRACE_EVENTS,
    ModelCheckKind, ModelDomain, PackedStructContract, PanicStrategy, PrivilegeLevel,
    ReprCEnumContract, ReprCEnumVariant, ScrubIsa, ScrubKernelSpec, SlabQuarantineState,
    TRACE_SCHEMA_VERSION, TargetArch, TraceEvent, VerdictBinding, VolatileMmioContract,
    aarch64_elysia_target, bind_antt_verdict, bind_cross_isa_verdict_and_trace, pack_rattle_latch,
    probe_aarch64_stage1, probe_riscv64_hwprobe, probe_riscv64_pmp, probe_riscv64_rvv,
    probe_riscv64_sv39, probe_uefi_handover_event, probe_x86_canonical_va, riscv64_elysia_target,
    scrub_buffer_safe, unpack_rattle_latch, validate_asm_fn, validate_packed_struct,
    validate_repr_c_enum, validate_scrub_kernel, validate_target_handover, validate_target_spec,
    validate_volatile_mmio, verify_zero_c_swap_blueprint, x86_64_elysia_target,
};
use elysian_riscv64_model::{
    HWPROBE_KEY_IMA_EXT_0, HwprobeProfile, Lmul, MemAccess as Rv64MemAccess, PTE_A, PTE_D, PTE_R,
    PTE_V, PTE_W, PageSize as Rv64PageSize, PmpAddrMode, PmpCfg, PmpEntry, PrivilegeMode, SatpMode,
    Sew, TranslationContext,
};
use elysian_uefi_model::{
    EFI_PAGE_SIZE, EfiMemoryType, FramebufferInfo, HandoverContract, MemoryDescriptor,
    SystemTableHeader, Tpm2PcrBank, UefiArch, UefiBootState, sha256,
};
use elysian_x86_model_oracle::{
    DmaDirection, MemoryType, MmioAccess, MmioRegion, PAGE_SIZE_4K, PatMsr,
};

fn ready_boot_and_pcr() -> (UefiBootState, Tpm2PcrBank, u64) {
    let mut boot = UefiBootState::new(SystemTableHeader::new_uefi_2_10()).unwrap();
    boot.insert_region(MemoryDescriptor {
        phys_start: 0x10_0000,
        num_pages: 512,
        mem_type: EfiMemoryType::Conventional,
        attribute: 0,
    })
    .unwrap();
    let map_key = boot.get_memory_map().unwrap();
    boot.exit_boot_services(map_key).unwrap();
    let mut pcr = Tpm2PcrBank::new();
    pcr.extend_pcr(7, sha256(b"philia093-measured-kernel"))
        .unwrap();
    (boot, pcr, map_key)
}

#[test]
fn canonical_dual_arch_targets_and_rejections() {
    let x86 = x86_64_elysia_target();
    let a64 = aarch64_elysia_target();
    assert!(validate_target_spec(&x86).is_ok());
    assert!(validate_target_spec(&a64).is_ok());

    let mut bad = x86.clone();
    bad.no_std = false;
    assert!(validate_target_spec(&bad).is_err());

    let mut bad = x86.clone();
    bad.linker = "lld".to_string();
    assert!(validate_target_spec(&bad).is_err());

    let mut bad = x86.clone();
    bad.allocator = "mimalloc".to_string();
    assert!(validate_target_spec(&bad).is_err());

    let mut bad = x86.clone();
    bad.panic_strategy = PanicStrategy::Unwind;
    assert!(validate_target_spec(&bad).is_err());

    let mut bad = x86.clone();
    bad.red_zone_disabled = false;
    assert!(validate_target_spec(&bad).is_err());

    let mut bad = a64.clone();
    bad.stack_align = 8;
    assert!(validate_target_spec(&bad).is_err());

    let mut bad = x86.clone();
    bad.active_legacy_deps.push("musl".to_string());
    assert!(validate_target_spec(&bad).is_err());

    let mut bad = a64;
    bad.active_legacy_deps.push("bazelisk".to_string());
    assert!(validate_target_spec(&bad).is_err());
}

#[test]
fn uefi_handover_parity_validation() {
    let (boot, pcr, map_key) = ready_boot_and_pcr();
    let x86 = x86_64_elysia_target();
    let contract = HandoverContract {
        arch: UefiArch::X86_64,
        map_key,
        acpi_rsdp: 0x8000_0000,
        dtb_addr: 0,
        kernel_heap_base: 0x2000_0000,
        kernel_heap_size: EFI_PAGE_SIZE * 64,
        framebuffer: Some(FramebufferInfo {
            base: 0xF000_0000,
            width: 1280,
            height: 720,
            stride_bytes: 1280 * 4,
        }),
        require_measured_boot: true,
    };
    assert!(validate_target_handover(&x86, &boot, &pcr, contract).is_ok());

    let mut mismatch = contract;
    mismatch.arch = UefiArch::AArch64;
    assert!(validate_target_handover(&x86, &boot, &pcr, mismatch).is_err());

    let mut unmeasured = contract;
    unmeasured.require_measured_boot = false;
    assert!(validate_target_handover(&x86, &boot, &pcr, unmeasured).is_err());
}

#[test]
fn packed_struct_and_repr_c_enum_validation() {
    let packed = PackedStructContract {
        name: "NvmeDoorbell".to_string(),
        fields: vec![
            FieldLayout {
                name: "magic".to_string(),
                offset: 0,
                size: 1,
                align: 1,
                forbids_direct_ref: true,
            },
            FieldLayout {
                name: "tail".to_string(),
                offset: 1,
                size: 4,
                align: 4,
                forbids_direct_ref: true,
            },
        ],
        declared_size: 5,
        declared_align: 1,
    };
    assert!(validate_packed_struct(&packed).is_ok());

    let mut allow_unaligned_ref = packed.clone();
    allow_unaligned_ref.fields[1].forbids_direct_ref = false;
    assert!(validate_packed_struct(&allow_unaligned_ref).is_err());

    let mut overlap = packed.clone();
    overlap.fields[1].offset = 0;
    assert!(validate_packed_struct(&overlap).is_err());

    let mut bad_align = packed;
    bad_align.declared_align = 4;
    assert!(validate_packed_struct(&bad_align).is_err());

    let en = ReprCEnumContract {
        name: "CapKind".to_string(),
        tag_size: 1,
        signed: false,
        variants: vec![
            ReprCEnumVariant {
                name: "None".to_string(),
                discriminant: 0,
            },
            ReprCEnumVariant {
                name: "Mmio".to_string(),
                discriminant: 1,
            },
        ],
        exhaustive_match: true,
    };
    assert!(validate_repr_c_enum(&en).is_ok());

    let mut dup = en.clone();
    dup.variants[1].discriminant = 0;
    assert!(validate_repr_c_enum(&dup).is_err());

    let mut oob = en.clone();
    oob.variants[1].discriminant = 256;
    assert!(validate_repr_c_enum(&oob).is_err());

    let mut non_exh = en;
    non_exh.exhaustive_match = false;
    assert!(validate_repr_c_enum(&non_exh).is_err());
}

#[test]
fn volatile_mmio_and_privileged_asm_contracts() {
    let default_pat = PatMsr::decode(0x0007_0406_0007_0406).unwrap();
    let mmio_uc = VolatileMmioContract {
        arch: TargetArch::X86_64,
        region: MmioRegion {
            base: 0xFED0_0000,
            size: PAGE_SIZE_4K,
            effective_type: MemoryType::Uc,
            prefetchable: false,
        },
        access: MmioAccess {
            addr: 0xFED0_0010,
            width: 4,
            is_write: true,
        },
        pat_msr: Some(default_pat),
        mtrr_type: Some(MemoryType::Uc),
        pwt: false,
        pcd: false,
        pat_bit: false,
        requires_volatile: true,
        requires_fence: true,
        aarch64_barrier: None,
    };
    assert!(validate_volatile_mmio(&mmio_uc).is_ok());

    let mut wb_mmio = mmio_uc.clone();
    wb_mmio.mtrr_type = Some(MemoryType::Wb);
    assert!(validate_volatile_mmio(&wb_mmio).is_err());

    let mut non_volatile = mmio_uc;
    non_volatile.requires_volatile = false;
    assert!(validate_volatile_mmio(&non_volatile).is_err());

    let a64_mmio = VolatileMmioContract {
        arch: TargetArch::AArch64,
        region: MmioRegion {
            base: 0x0800_0000,
            size: PAGE_SIZE_4K,
            effective_type: MemoryType::Uc,
            prefetchable: false,
        },
        access: MmioAccess {
            addr: 0x0800_0008,
            width: 8,
            is_write: true,
        },
        pat_msr: None,
        mtrr_type: None,
        pwt: false,
        pcd: false,
        pat_bit: false,
        requires_volatile: true,
        requires_fence: true,
        aarch64_barrier: Some(BarrierOp::DsbIsh),
    };
    assert!(validate_volatile_mmio(&a64_mmio).is_ok());

    let mut weak_barrier = a64_mmio;
    weak_barrier.aarch64_barrier = Some(BarrierOp::Isb);
    assert!(validate_volatile_mmio(&weak_barrier).is_err());

    let asm_a64 = AsmFnContract {
        symbol: "elysia_scrub_barrier".to_string(),
        arch: TargetArch::AArch64,
        privilege: PrivilegeLevel::El1,
        is_privileged: true,
        requires_interrupts_masked: true,
        inputs_count: 2,
        clobbers_count: 4,
        touches_memory: true,
        emits_barrier: true,
        preserves_callee_saved: true,
        sp_align_sample: 0xFFFF_0000_0000_1000,
        bti_pad: LandingPad::BtiC,
        aarch64_simd: SimdContract::Neon128,
        a64_insns: vec![INSN_BTI_C, INSN_DSB_ISH, INSN_NOP],
    };
    assert!(validate_asm_fn(&asm_a64).is_ok());

    let mut bad_bti = asm_a64.clone();
    bad_bti.a64_insns = vec![INSN_NOP, INSN_DSB_ISH];
    assert!(validate_asm_fn(&bad_bti).is_err());

    let mut wrong_priv = asm_a64;
    wrong_priv.privilege = PrivilegeLevel::Ring0;
    assert!(validate_asm_fn(&wrong_priv).is_err());
}

#[test]
fn antt_clean_cache_verdict_binding() {
    let spec = x86_64_elysia_target();
    let cache_config = CacheConfig {
        cache_dir: "/var/cache/elysian-antt".to_string(),
        max_cache_bytes: 1024 * 1024 * 1024,
        max_jobs: 4,
        offline_only: true,
    };
    let show_ok = "\
module: Elysia.SlabPilot
axiom: propext
axiom: Quot.sound
verified: 12
errors: 0
";
    let binding = VerdictBinding {
        target_triple: spec.triple.clone(),
        cache_config: cache_config.clone(),
        show_text: show_ok.to_string(),
        expected_module: "Elysia.SlabPilot".to_string(),
        min_verified_decls: 10,
        artifact_digest: [0xAB; 32],
        latch_epoch: 1,
    };
    let verdict = bind_antt_verdict(&spec, &binding).unwrap();
    assert_eq!(verdict.module, "Elysia.SlabPilot");
    assert_eq!(verdict.verified_decls, 12);

    let mut with_sorry = binding.clone();
    with_sorry.show_text =
        "module: Elysia.SlabPilot\naxiom: sorry\nverified: 12\nerrors: 0\n".to_string();
    assert!(bind_antt_verdict(&spec, &with_sorry).is_err());

    let mut tmp_cache = binding.clone();
    tmp_cache.cache_config = CacheConfig {
        cache_dir: "/tmp/antt".to_string(),
        ..cache_config.clone()
    };
    assert!(bind_antt_verdict(&spec, &tmp_cache).is_err());

    let mut online = binding.clone();
    online.cache_config = CacheConfig {
        offline_only: false,
        ..cache_config
    };
    assert!(bind_antt_verdict(&spec, &online).is_err());

    let mut zero_digest = binding;
    zero_digest.artifact_digest = [0u8; 32];
    assert!(bind_antt_verdict(&spec, &zero_digest).is_err());

    let blueprint = default_antt_swap_blueprint();
    assert!(verify_zero_c_swap_blueprint(&blueprint).is_ok());
}

#[test]
fn slab_quarantine_and_scrubber_pilots() {
    let mut slab = SlabQuarantineState::new(64, 4, 2).unwrap();
    assert!(slab.invariants_hold());

    let t1 = slab.alloc().unwrap();
    let t2 = slab.alloc().unwrap();
    let t3 = slab.alloc().unwrap();
    let t4 = slab.alloc().unwrap();
    assert!(slab.alloc().is_err());
    assert!(slab.invariants_hold());

    slab.free(t1).unwrap();
    assert!(slab.free(t1).is_err()); // double-free
    slab.free(t2).unwrap();
    slab.free(t3).unwrap(); // evicts t1 -> Free with bumped gen
    assert!(slab.free(t1).is_err()); // stale token
    assert_eq!(slab.free_count(), 1);
    assert_eq!(slab.quarantined_count(), 2);
    assert_eq!(slab.allocated_count(), 1);
    assert!(slab.invariants_hold());

    let t_reuse = slab.alloc().unwrap();
    assert_eq!(t_reuse.slot, t1.slot);
    assert!(t_reuse.generation > t1.generation);
    assert_eq!(slab.flush_quarantine().unwrap(), 2);
    slab.free(t4).unwrap();
    slab.free(t_reuse).unwrap();
    assert!(slab.invariants_hold());

    let avx_spec = ScrubKernelSpec {
        arch: TargetArch::X86_64,
        isa: ScrubIsa::Avx512,
        base_addr: 0x10_0000,
        len_bytes: 256,
        vector_bytes: 64,
        requires_fence: true,
        dma_direction: Some(DmaDirection::DeviceToHost),
        aarch64_sp_sample: 0,
        aarch64_mte: None,
        declares_sve_predicates: false,
    };
    let mut buf = vec![0xAAu8; 256];
    let plan = scrub_buffer_safe(&avx_spec, &mut buf).unwrap();
    assert_eq!(plan.vector_iters, 4);
    assert!(buf.iter().all(|&b| b == 0));

    let mut bad_dma = avx_spec;
    bad_dma.dma_direction = Some(DmaDirection::HostToDevice);
    assert!(validate_scrub_kernel(&bad_dma).is_err());

    let neon_spec = ScrubKernelSpec {
        arch: TargetArch::AArch64,
        isa: ScrubIsa::Neon,
        base_addr: 0x20_0000,
        len_bytes: 64,
        vector_bytes: 16,
        requires_fence: true,
        dma_direction: None,
        aarch64_sp_sample: 0x4000_0000,
        aarch64_mte: Some((5, 5, false)),
        declares_sve_predicates: false,
    };
    assert!(validate_scrub_kernel(&neon_spec).is_ok());

    let mut mte_mismatch = neon_spec;
    mte_mismatch.aarch64_mte = Some((5, 6, false));
    assert!(validate_scrub_kernel(&mte_mismatch).is_err());
}

#[test]
fn latch_pack_and_absorbing_fault() {
    let raw = pack_rattle_latch(true, 42, 99);
    assert_eq!(unpack_rattle_latch(raw), (true, 42, 99));

    let latch = AtomicRattleTargetLatch::new();
    assert_eq!(latch.begin_epoch().unwrap(), 1);
    assert_eq!(latch.record_verdict().unwrap(), 1);
    latch.fault();
    assert!(latch.is_faulted());
    assert!(latch.begin_epoch().is_err());
    assert!(latch.record_verdict().is_err());
    assert_eq!(latch.snapshot(), (true, 1, 1));
}

#[test]
fn riscv64_target_mmio_asm_and_rvv_scrub_contracts() {
    let rv64 = riscv64_elysia_target();
    assert!(validate_target_spec(&rv64).is_ok());
    assert_eq!(rv64.triple, "riscv64-elysia-none");
    assert!(rv64.arch.try_uefi_arch().is_none());

    let mut bad_align = rv64.clone();
    bad_align.stack_align = 8;
    assert!(validate_target_spec(&bad_align).is_err());

    let mut bad_triple = rv64.clone();
    bad_triple.triple = "x86_64-elysia-none".to_string();
    assert!(validate_target_spec(&bad_triple).is_err());

    // UEFI handover fails closed on RISC-V.
    let (boot, pcr, map_key) = ready_boot_and_pcr();
    let contract = HandoverContract {
        arch: UefiArch::X86_64,
        map_key,
        acpi_rsdp: 0x8000_0000,
        dtb_addr: 0,
        kernel_heap_base: 0x2000_0000,
        kernel_heap_size: EFI_PAGE_SIZE * 64,
        framebuffer: None,
        require_measured_boot: true,
    };
    assert!(validate_target_handover(&rv64, &boot, &pcr, contract).is_err());

    // RV64 MMIO within 56-bit PA space passes; beyond 56 bits fails closed.
    let rv64_mmio = VolatileMmioContract {
        arch: TargetArch::RiscV64,
        region: MmioRegion {
            base: 0x1000_0000,
            size: PAGE_SIZE_4K,
            effective_type: MemoryType::Uc,
            prefetchable: false,
        },
        access: MmioAccess {
            addr: 0x1000_0004,
            width: 4,
            is_write: true,
        },
        pat_msr: None,
        mtrr_type: None,
        pwt: false,
        pcd: false,
        pat_bit: false,
        requires_volatile: true,
        requires_fence: true,
        aarch64_barrier: None,
    };
    assert!(validate_volatile_mmio(&rv64_mmio).is_ok());

    let mut oob_pa = rv64_mmio;
    oob_pa.region.base = 1u64 << 56;
    oob_pa.access.addr = 1u64 << 56;
    assert!(validate_volatile_mmio(&oob_pa).is_err());

    // RV64 S-mode and M-mode asm contracts enforce LP64D 16-byte SP alignment.
    let rv64_asm = AsmFnContract {
        symbol: "elysia_rv64_sfence".to_string(),
        arch: TargetArch::RiscV64,
        privilege: PrivilegeLevel::Supervisor,
        is_privileged: true,
        requires_interrupts_masked: true,
        inputs_count: 1,
        clobbers_count: 1,
        touches_memory: true,
        emits_barrier: true,
        preserves_callee_saved: true,
        sp_align_sample: 0xFFFF_FFC0_0001_0000,
        bti_pad: LandingPad::None,
        aarch64_simd: SimdContract::None,
        a64_insns: Vec::new(),
    };
    assert!(validate_asm_fn(&rv64_asm).is_ok());

    let mut rv64_m = rv64_asm.clone();
    rv64_m.privilege = PrivilegeLevel::Machine;
    assert!(validate_asm_fn(&rv64_m).is_ok());

    let mut bad_sp = rv64_asm.clone();
    bad_sp.sp_align_sample = 0xFFFF_FFC0_0001_0008;
    assert!(validate_asm_fn(&bad_sp).is_err());

    let mut wrong_priv = rv64_asm;
    wrong_priv.privilege = PrivilegeLevel::El1;
    assert!(validate_asm_fn(&wrong_priv).is_err());

    // RVV 1.0 scrubber contract.
    let rvv_spec = ScrubKernelSpec {
        arch: TargetArch::RiscV64,
        isa: ScrubIsa::Rvv,
        base_addr: 0x8020_0000,
        len_bytes: 128,
        vector_bytes: 32,
        requires_fence: true,
        dma_direction: Some(DmaDirection::DeviceToHost),
        aarch64_sp_sample: 0,
        aarch64_mte: None,
        declares_sve_predicates: false,
    };
    let mut buf = vec![0x5Au8; 128];
    let plan = scrub_buffer_safe(&rvv_spec, &mut buf).unwrap();
    assert_eq!(plan.vector_iters, 4);
    assert!(buf.iter().all(|&b| b == 0));

    let mut bad_rvv = rvv_spec;
    bad_rvv.vector_bytes = 24;
    assert!(validate_scrub_kernel(&bad_rvv).is_err());
}

#[test]
fn cross_isa_all_four_models_and_deterministic_trace_export() {
    // 1. x86_64 canonical VA probe (LA48 vs LA57).
    let x86_ok = probe_x86_canonical_va(0, 0xFFFF_8000_0000_1000, false);
    assert!(x86_ok.ok);
    let x86_bad = probe_x86_canonical_va(1, 0x0080_0000_0000_0000, false);
    assert!(!x86_bad.ok);
    let mut x86_trace = CrossIsaTrace::new(ModelDomain::X86_64, "x86_64-elysia-none").unwrap();
    x86_trace.record_event(x86_ok).unwrap();
    x86_trace.record_event(x86_bad).unwrap();
    let x86_json_a = x86_trace.to_deterministic_json().unwrap();
    let x86_json_b = x86_trace.to_deterministic_json().unwrap();
    assert_eq!(x86_json_a, x86_json_b);
    assert!(x86_json_a.contains("\"domain\":\"x86_64\""));
    assert!(x86_json_a.contains(&format!("\"schema_version\":{TRACE_SCHEMA_VERSION}")));

    // 2. AArch64 Stage-1 translation probe.
    let a64_cfg = TranslationConfig {
        granule: Granule::G4K,
        t0sz: 16,
        t1sz: 16,
        pa_bits: 48,
        wxn: true,
        pan: true,
        asid: 1,
        vmid: 0,
        ttbr0_el1: 0x1000,
        ttbr1_el1: 0x2000,
        vttbr_el2: 0x3000,
    };
    let a64_pte = Stage1Pte {
        valid: true,
        af: true,
        writable: true,
        user: false,
        uxn: true,
        pxn: true,
        attr_idx: 0,
        output_addr: 0x4000_0000,
    };
    let a64_ev = probe_aarch64_stage1(
        0,
        &a64_cfg,
        0x0000_0000_0000_1234,
        ExceptionLevel::El1,
        AArch64MemAccess::Write,
        &a64_pte,
    );
    assert!(a64_ev.ok);
    assert_eq!(a64_ev.output, 0x4000_0234);
    let mut a64_trace = CrossIsaTrace::new(ModelDomain::AArch64, "aarch64-elysia-none").unwrap();
    a64_trace.record_event(a64_ev).unwrap();
    assert!(
        a64_trace
            .to_deterministic_json()
            .unwrap()
            .contains("\"simpipe_arch\":\"aarch64\"")
    );

    // 3. RISC-V 64 Sv39 + PMP + RVV + hwprobe.
    let rv_ctx = TranslationContext {
        mode: SatpMode::Sv39,
        priv_mode: PrivilegeMode::Supervisor,
        sum: false,
        mxr: false,
        wxn_policy: true,
    };
    let ppn = 0x8020_0000u64 >> 12;
    let leaf_raw = (ppn << 10) | PTE_V | PTE_R | PTE_W | PTE_A | PTE_D;
    let rv_sv39 = probe_riscv64_sv39(
        0,
        rv_ctx,
        0x0000_0000_0040_0010,
        leaf_raw,
        Rv64PageSize::Size4K,
        Rv64MemAccess::Write,
    );
    assert!(rv_sv39.ok);
    assert_eq!(rv_sv39.output, 0x8020_0010);

    let pmp_entries = [PmpEntry {
        cfg: PmpCfg {
            r: true,
            w: true,
            x: false,
            mode: PmpAddrMode::Napot,
            locked: false,
        },
        pmpaddr: 0x1FFF_FFFF,
    }];
    let rv_pmp = probe_riscv64_pmp(
        1,
        &pmp_entries,
        0x0000_0000,
        8,
        Rv64MemAccess::Read,
        PrivilegeMode::Supervisor,
    );
    assert!(rv_pmp.ok);
    let rv_rvv = probe_riscv64_rvv(2, 256, 64, 16, Sew::E64, Lmul::M1);
    assert!(rv_rvv.ok);
    assert_eq!(rv_rvv.output, 4);
    let rv_hw = probe_riscv64_hwprobe(3, HwprobeProfile::baseline_rv64gcv(), HWPROBE_KEY_IMA_EXT_0);
    assert!(rv_hw.ok);
    assert_ne!(rv_hw.output, 0);

    let rv64_spec = riscv64_elysia_target();
    let cache_config = CacheConfig {
        cache_dir: "/var/cache/elysian-antt".to_string(),
        max_cache_bytes: 1024 * 1024 * 1024,
        max_jobs: 4,
        offline_only: true,
    };
    let binding = VerdictBinding {
        target_triple: rv64_spec.triple.clone(),
        cache_config,
        show_text: "module: Elysia.Rv64Pilot\naxiom: propext\nverified: 8\nerrors: 0\n".to_string(),
        expected_module: "Elysia.Rv64Pilot".to_string(),
        min_verified_decls: 8,
        artifact_digest: [0xCD; 32],
        latch_epoch: 2,
    };
    let (verdict, rv_trace) = bind_cross_isa_verdict_and_trace(
        ModelDomain::RiscV64,
        &rv64_spec,
        &binding,
        vec![rv_sv39, rv_pmp, rv_rvv, rv_hw],
    )
    .unwrap();
    assert_eq!(verdict.target_triple, "riscv64-elysia-none");
    let rv_json = rv_trace.to_deterministic_json().unwrap();
    assert!(rv_json.contains("\"domain\":\"riscv64\""));
    assert!(rv_json.contains("\"sv39_translate\""));
    assert!(rv_json.contains("\"pmp_check\""));
    assert!(rv_json.contains("\"rvv_config\""));
    assert!(rv_json.contains("\"hwprobe\""));

    // Checksum sensitivity: mutating one bit changes checksum.
    let mut mutated = rv_trace;
    mutated.events[0].output ^= 1;
    assert_ne!(mutated.trace_checksum(), rv_json_checksum(&rv_json));

    // Cross-domain spoofing, non-contiguous sequence, and overflow cap must fail closed.
    let spoof = TraceEvent {
        seq: 0,
        domain: ModelDomain::X86_64,
        kind: ModelCheckKind::CanonicalVa,
        input: 0,
        output: 1,
        ok: true,
        detail: "spoof".to_string(),
    };
    assert!(
        bind_cross_isa_verdict_and_trace(ModelDomain::RiscV64, &rv64_spec, &binding, vec![spoof])
            .is_err()
    );
    assert!(
        bind_cross_isa_verdict_and_trace(ModelDomain::X86_64, &rv64_spec, &binding, Vec::new(),)
            .is_err()
    );

    let mut seq_gap = CrossIsaTrace::new(ModelDomain::X86_64, "x86_64-elysia-none").unwrap();
    assert!(
        seq_gap
            .record_event(probe_x86_canonical_va(1, 0, false))
            .is_err()
    );

    let mut full = CrossIsaTrace::new(ModelDomain::X86_64, "x86_64-elysia-none").unwrap();
    for i in 0..MAX_TRACE_EVENTS {
        full.record_event(probe_x86_canonical_va(i as u32, 0x1000, false))
            .unwrap();
    }
    assert!(
        full.record_event(probe_x86_canonical_va(
            MAX_TRACE_EVENTS as u32,
            0x1000,
            false
        ))
        .is_err()
    );

    // 4. UEFI measured handover probe.
    let (boot, pcr, map_key) = ready_boot_and_pcr();
    let uefi_contract = HandoverContract {
        arch: UefiArch::X86_64,
        map_key,
        acpi_rsdp: 0x8000_0000,
        dtb_addr: 0,
        kernel_heap_base: 0x2000_0000,
        kernel_heap_size: EFI_PAGE_SIZE * 64,
        framebuffer: None,
        require_measured_boot: true,
    };
    let uefi_ev = probe_uefi_handover_event(0, &boot, &pcr, uefi_contract);
    assert!(uefi_ev.ok);
    let mut uefi_trace = CrossIsaTrace::new(ModelDomain::Uefi, "x86_64-elysia-none").unwrap();
    uefi_trace.record_event(uefi_ev).unwrap();
    assert!(
        uefi_trace
            .to_deterministic_json()
            .unwrap()
            .contains("\"simpipe_arch\":\"uefi_handover\"")
    );
}

fn rv_json_checksum(json: &str) -> u64 {
    let marker = "\"checksum\":\"";
    let start = json.find(marker).unwrap() + marker.len();
    u64::from_str_radix(&json[start..start + 16], 16).unwrap()
}
