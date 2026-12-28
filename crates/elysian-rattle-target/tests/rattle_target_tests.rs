//! Integration tests for `elysian-rattle-target`.

use elysian_aarch64_model::{
    BarrierOp, INSN_BTI_C, INSN_DSB_ISH, INSN_NOP, LandingPad, SimdContract,
};
use elysian_antt_bridge::{CacheConfig, default_antt_swap_blueprint};
use elysian_rattle_target::{
    AsmFnContract, AtomicRattleTargetLatch, FieldLayout, PackedStructContract, PanicStrategy,
    PrivilegeLevel, ReprCEnumContract, ReprCEnumVariant, ScrubIsa, ScrubKernelSpec,
    SlabQuarantineState, TargetArch, VerdictBinding, VolatileMmioContract, aarch64_elysia_target,
    bind_antt_verdict, pack_rattle_latch, scrub_buffer_safe, unpack_rattle_latch, validate_asm_fn,
    validate_packed_struct, validate_repr_c_enum, validate_scrub_kernel, validate_target_handover,
    validate_target_spec, validate_volatile_mmio, verify_zero_c_swap_blueprint,
    x86_64_elysia_target,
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
