//! Integration tests for `elysian-bt-macho`.

use elysian_bt_macho::{
    ARM64_COMMPAGE_BASE, Arch, AtomicLowering, AtomicOp, BtError, COMMPAGE_SIZE, CPU_TYPE_ARM64,
    CPU_TYPE_X86_64, CommpageLayout, DYLD_MAGIC_PREFIX, FAT_MAGIC, HostPageSize, LC_CODE_SIGNATURE,
    LC_MAIN, LC_SEGMENT_64, MH_MAGIC_64, MachoError, MemModel, PageEmulationMode,
    TranslationRequest, VectorCap, X86_64_COMMPAGE_BASE, lower_atomic, lower_vector,
    parse_dyld_header, parse_fat_slices, plan_translation, select_fat_slice,
    validate_commpage_layout, validate_load_commands,
};

fn build_macho64(cputype: u32) -> [u8; 160] {
    let mut buf = [0u8; 160];
    buf[0..4].copy_from_slice(&MH_MAGIC_64.to_le_bytes());
    buf[4..8].copy_from_slice(&cputype.to_le_bytes());
    buf[16..20].copy_from_slice(&3u32.to_le_bytes()); // ncmds = 3
    buf[20..24].copy_from_slice(&112u32.to_le_bytes()); // 72 + 24 + 16 = 112

    // Cmd 1: LC_SEGMENT_64 (72 bytes)
    let p1 = 32;
    buf[p1..p1 + 4].copy_from_slice(&LC_SEGMENT_64.to_le_bytes());
    buf[p1 + 4..p1 + 8].copy_from_slice(&72u32.to_le_bytes());
    buf[p1 + 24..p1 + 32].copy_from_slice(&0x1_0000_0000u64.to_le_bytes()); // vmaddr
    buf[p1 + 32..p1 + 40].copy_from_slice(&0x4000u64.to_le_bytes()); // vmsize
    buf[p1 + 40..p1 + 48].copy_from_slice(&0u64.to_le_bytes()); // fileoff
    buf[p1 + 48..p1 + 56].copy_from_slice(&160u64.to_le_bytes()); // filesize

    // Cmd 2: LC_MAIN (24 bytes)
    let p2 = p1 + 72;
    buf[p2..p2 + 4].copy_from_slice(&LC_MAIN.to_le_bytes());
    buf[p2 + 4..p2 + 8].copy_from_slice(&24u32.to_le_bytes());
    buf[p2 + 8..p2 + 16].copy_from_slice(&0x1234u64.to_le_bytes());

    // Cmd 3: LC_CODE_SIGNATURE (16 bytes)
    let p3 = p2 + 24;
    buf[p3..p3 + 4].copy_from_slice(&LC_CODE_SIGNATURE.to_le_bytes());
    buf[p3 + 4..p3 + 8].copy_from_slice(&16u32.to_le_bytes());
    buf
}

#[test]
fn universal_fat_and_macho64_parse_and_overlap_reject() {
    let x86 = build_macho64(CPU_TYPE_X86_64);
    let arm = build_macho64(CPU_TYPE_ARM64);
    let mut fat = [0u8; 400];
    fat[0..4].copy_from_slice(&FAT_MAGIC.to_be_bytes());
    fat[4..8].copy_from_slice(&2u32.to_be_bytes());
    // Slice 0: x86_64 at 64..224
    fat[8..12].copy_from_slice(&CPU_TYPE_X86_64.to_be_bytes());
    fat[16..20].copy_from_slice(&64u32.to_be_bytes());
    fat[20..24].copy_from_slice(&160u32.to_be_bytes());
    fat[64..224].copy_from_slice(&x86);
    // Slice 1: arm64 at 224..384
    fat[28..32].copy_from_slice(&CPU_TYPE_ARM64.to_be_bytes());
    fat[36..40].copy_from_slice(&224u32.to_be_bytes());
    fat[40..44].copy_from_slice(&160u32.to_be_bytes());
    fat[224..384].copy_from_slice(&arm);

    let (_, count) = parse_fat_slices(&fat).unwrap();
    assert_eq!(count, 2);
    let sel = select_fat_slice(&fat, CPU_TYPE_ARM64).unwrap();
    let summary = validate_load_commands(sel).unwrap();
    assert_eq!(summary.segments, 1);
    assert_eq!(summary.entry_offset, Some(0x1234));
    assert!(summary.has_code_signature);

    // Overlapping slice MUST fail.
    fat[36..40].copy_from_slice(&100u32.to_be_bytes());
    assert_eq!(parse_fat_slices(&fat), Err(MachoError::SliceOverlap));
}

#[test]
fn dyld_header_and_commpage_validation() {
    let mut cache = [0u8; 128];
    cache[0..8].copy_from_slice(DYLD_MAGIC_PREFIX);
    cache[16..20].copy_from_slice(&32u32.to_le_bytes()); // mapping_offset
    cache[20..24].copy_from_slice(&1u32.to_le_bytes()); // mapping_count
    cache[24..28].copy_from_slice(&64u32.to_le_bytes()); // images_offset
    cache[28..32].copy_from_slice(&1u32.to_le_bytes()); // images_count
    let hdr = parse_dyld_header(&cache).unwrap();
    assert_eq!(hdr.mapping_count, 1);

    let xcp = CommpageLayout {
        arch: Arch::X86_64,
        base: X86_64_COMMPAGE_BASE,
        size: COMMPAGE_SIZE,
        version: 13,
    };
    assert!(validate_commpage_layout(xcp, 0x1000, 0x7FFF_0000_0000).is_ok());
    assert!(
        validate_commpage_layout(xcp, X86_64_COMMPAGE_BASE, X86_64_COMMPAGE_BASE + 16).is_err()
    );

    let acp = CommpageLayout {
        arch: Arch::Arm64,
        base: ARM64_COMMPAGE_BASE,
        size: COMMPAGE_SIZE,
        version: 13,
    };
    assert!(validate_commpage_layout(acp, 0x1000, 0x1_0000_0000).is_ok());
}

#[test]
fn bidirectional_translation_planner_and_lowering() {
    // x86_64 Zen 5 AVX-512 (4K, TSO) -> ARM64 (16K, weak, NEON)
    let x2a = plan_translation(TranslationRequest {
        guest_arch: Arch::X86_64,
        host_arch: Arch::Arm64,
        guest_mem_model: MemModel::Tso,
        host_mem_model: MemModel::Weak,
        guest_page: HostPageSize::P4K,
        host_page: HostPageSize::P16K,
        guest_vec: VectorCap::Avx512,
        host_vec: VectorCap::Neon128,
    })
    .unwrap();
    assert!(x2a.insert_tso_barriers);
    assert!(x2a.request_hw_tso);
    assert_eq!(x2a.page_mode, PageEmulationMode::RoundedHostPage);
    assert_eq!(x2a.vector_plan.slices_per_op, 4);
    assert_eq!(
        lower_atomic(AtomicOp::Cas, Arch::Arm64),
        AtomicLowering::Arm64LseCasal
    );

    // ARM64 (16K, weak, NEON) -> x86_64 Zen 5 AVX-512 (4K, TSO)
    let a2x = plan_translation(TranslationRequest {
        guest_arch: Arch::Arm64,
        host_arch: Arch::X86_64,
        guest_mem_model: MemModel::Weak,
        host_mem_model: MemModel::Tso,
        guest_page: HostPageSize::P16K,
        host_page: HostPageSize::P4K,
        guest_vec: VectorCap::Neon128,
        host_vec: VectorCap::Avx512,
    })
    .unwrap();
    assert!(!a2x.insert_tso_barriers);
    assert!(!a2x.request_hw_tso);
    assert_eq!(a2x.page_mode, PageEmulationMode::Coalesce4xSubpages);
    assert_eq!(a2x.vector_plan.slices_per_op, 1);
    assert!(a2x.vector_plan.needs_predicate_mask);
    assert_eq!(
        lower_atomic(AtomicOp::FetchAdd, Arch::X86_64),
        AtomicLowering::X86LockXadd
    );

    // Invalid SVE2 width rejected.
    assert_eq!(
        lower_vector(VectorCap::Sve2 { vl_bits: 100 }, VectorCap::Neon128),
        Err(BtError::InvalidVectorLength)
    );
}
