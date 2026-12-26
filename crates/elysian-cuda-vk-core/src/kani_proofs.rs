//! Zero-`kani::assume` bounded model-checking proofs for `elysian-cuda-vk-core`.

use crate::ptx::align_param_offset;
use crate::spirv::{is_valid_cfg_terminators, is_valid_spirv_framing};
use crate::state::{align_up_checked, ranges_overlap};

/// Proves `align_up_checked` rejects non-power-of-two alignments, never
/// overflows, and always returns an aligned value `>= value`.
#[kani::proof]
fn kani_align_up_checked_bounds() {
    let val: u64 = kani::any();
    let align: u64 = kani::any();
    if let Some(aligned) = align_up_checked(val, align) {
        assert!(align > 0 && align.is_power_of_two());
        assert!(aligned >= val);
        assert!(aligned % align == 0);
    } else if align > 0 && align.is_power_of_two() {
        assert!(val.checked_add(align - 1).is_none());
    }
}

/// Proves `align_param_offset` is overflow-free and keeps aligned offsets
/// monotonic.
#[kani::proof]
fn kani_param_layout_alignment_overflow_free() {
    let cur: u32 = kani::any();
    let size: u32 = kani::any();
    let align: u32 = kani::any();
    if let Some((offset, next)) = align_param_offset(cur, size, align) {
        assert!(align > 0 && align.is_power_of_two());
        assert!(offset >= cur);
        assert!(offset % align == 0);
        assert!(offset.checked_add(size) == Some(next));
    }
}

/// Proves `ranges_overlap` is symmetric and treats overflow conservatively as
/// overlapping (fail-closed).
#[kani::proof]
fn kani_ranges_overlap_symmetric_and_safe() {
    let a: u64 = kani::any();
    let al: u64 = kani::any();
    let b: u64 = kani::any();
    let bl: u64 = kani::any();
    assert!(ranges_overlap(a, al, b, bl) == ranges_overlap(b, bl, a, al));
    if al == 0 || bl == 0 {
        assert!(!ranges_overlap(a, al, b, bl));
    } else if a.checked_add(al).is_none() || b.checked_add(bl).is_none() {
        assert!(ranges_overlap(a, al, b, bl));
    }
}

/// Proves two consecutive aligned allocations produced by the `AddressTable`
/// bump rule are strictly non-overlapping and offset bounds never overflow.
#[kani::proof]
fn kani_address_table_non_overlap_and_offset_bounds() {
    use crate::state::{DEFAULT_ALLOC_ALIGN, DEFAULT_DEVICE_VA_BASE};

    let s1: u32 = kani::any();
    let s2: u32 = kani::any();
    let off: u32 = kani::any();
    let len: u32 = kani::any();
    if s1 == 0 || s2 == 0 {
        return;
    }
    let size1 = u64::from(s1);
    let size2 = u64::from(s2);
    if let (Some(base1), Some(end1)) = (
        align_up_checked(DEFAULT_DEVICE_VA_BASE, DEFAULT_ALLOC_ALIGN),
        DEFAULT_DEVICE_VA_BASE.checked_add(size1),
    ) && let (Some(base2), Some(_end2)) = (
        align_up_checked(end1, DEFAULT_ALLOC_ALIGN),
        align_up_checked(end1, DEFAULT_ALLOC_ALIGN).and_then(|b| b.checked_add(size2)),
    ) {
        assert!(!ranges_overlap(base1, size1, base2, size2));
        assert!(base2 >= base1 + size1);
        if u64::from(off) < size1 {
            let remaining = size1 - u64::from(off);
            if u64::from(len) <= remaining {
                assert!(u64::from(off) + u64::from(len) <= size1);
            }
        }
    }
}

/// Proves `is_valid_spirv_framing` never panics on arbitrary 8-word inputs and
/// rejects zero bound, unsupported version, or invalid magic.
#[kani::proof]
#[kani::unwind(6)]
fn kani_spirv_validator_bounds_safe() {
    let words: [u32; 8] = kani::any();
    if is_valid_spirv_framing(&words) {
        assert!(words[0] == crate::spirv::SPIRV_MAGIC);
        assert!(words[3] > 0);
        assert!((words[1] >> 16) == 1);
    }
}

/// Non-vacuous proof that `is_valid_cfg_terminators` accepts well-formed
/// functions, rejects missing terminators before the next `OpLabel` or
/// `OpFunctionEnd`, and never panics on bounded symbolic bodies.
#[kani::proof]
#[kani::unwind(10)]
fn kani_cfg_terminator_validator_sound_and_rejects_missing() {
    use crate::spirv::{SPIRV_MAGIC, SPIRV_VERSION_1_5};

    // Well-formed witness: OpFunction(5w), OpLabel(2w), OpReturn(1w), OpFunctionEnd(1w).
    let good: [u32; 14] = [
        SPIRV_MAGIC,
        SPIRV_VERSION_1_5,
        0,
        10,
        0,
        (5 << 16) | 54,
        1,
        2,
        0,
        3,
        (2 << 16) | 248,
        4,
        (1 << 16) | 253,
        (1 << 16) | 56,
    ];
    assert!(is_valid_cfg_terminators(&good));

    // Negative witness 1: missing terminator before OpLabel.
    let missing_branch: [u32; 15] = [
        SPIRV_MAGIC,
        SPIRV_VERSION_1_5,
        0,
        10,
        0,
        (5 << 16) | 54,
        1,
        2,
        0,
        3,
        (2 << 16) | 248,
        4,
        (2 << 16) | 248,
        5,
        (1 << 16) | 56,
    ];
    assert!(!is_valid_cfg_terminators(&missing_branch));

    // Symbolic opcode between OpLabel and OpFunctionEnd: accepted iff terminator.
    let mid_op: u16 = kani::any();
    let sym: [u32; 14] = [
        SPIRV_MAGIC,
        SPIRV_VERSION_1_5,
        0,
        10,
        0,
        (5 << 16) | 54,
        1,
        2,
        0,
        3,
        (2 << 16) | 248,
        4,
        (1 << 16) | u32::from(mid_op),
        (1 << 16) | 56,
    ];
    let ok = is_valid_cfg_terminators(&sym);
    if matches!(mid_op, 249..=255 | 4416) {
        assert!(ok);
    } else if mid_op != 56 && mid_op != 54 {
        assert!(!ok);
    }
}

/// Non-vacuous proof covering 3 consecutive aligned `CUdeviceptr` allocations:
/// pairwise non-overlap, alignment, total-capacity conservation, and negative
/// overlap rejection.
#[kani::proof]
fn kani_address_table_capacity_and_non_overlap_3alloc() {
    use crate::state::{DEFAULT_ALLOC_ALIGN, DEFAULT_DEVICE_VA_BASE};

    let s1: u16 = kani::any();
    let s2: u16 = kani::any();
    let s3: u16 = kani::any();
    if s1 == 0 || s2 == 0 || s3 == 0 {
        return;
    }
    let (z1, z2, z3) = (u64::from(s1), u64::from(s2), u64::from(s3));
    let b1 = DEFAULT_DEVICE_VA_BASE;
    let b2 = align_up_checked(b1 + z1, DEFAULT_ALLOC_ALIGN).unwrap();
    let b3 = align_up_checked(b2 + z2, DEFAULT_ALLOC_ALIGN).unwrap();
    let end = b3 + z3;

    // Pairwise non-overlap + alignment.
    assert!(b1 % DEFAULT_ALLOC_ALIGN == 0);
    assert!(b2 % DEFAULT_ALLOC_ALIGN == 0);
    assert!(b3 % DEFAULT_ALLOC_ALIGN == 0);
    assert!(!ranges_overlap(b1, z1, b2, z2));
    assert!(!ranges_overlap(b1, z1, b3, z3));
    assert!(!ranges_overlap(b2, z2, b3, z3));

    // Capacity conservation: total used <= span.
    let used = z1 + z2 + z3;
    let span = end - b1;
    assert!(used <= span);

    // Negative overlap check: shifting b2 back inside [b1, b1 + z1) must collide.
    assert!(ranges_overlap(b1, z1, b1 + (z1 - 1), z2));
}

/// Zero-assume proof for non-ReBAR `DeviceLocalStaged` selection and exact chunk coverage.
/// Unbounded `nat` version is proved in `formal/verus/gpu_compute_rt_invariants.rs`.
#[kani::proof]
fn kani_staged_transfer_non_rebar_and_chunks() {
    use crate::state::{MemoryPlacement, plan_staged_transfer};

    let req: u8 = kani::any();
    let chunk: u8 = kani::any();
    let rebar: bool = kani::any();
    let dev_local: u8 = kani::any();
    let host_vis: u8 = kani::any();

    if let Ok(plan) = plan_staged_transfer(
        u64::from(req),
        u64::from(chunk),
        rebar,
        u64::from(dev_local),
        u64::from(host_vis),
    ) {
        assert!(req > 0 && chunk > 0);
        assert!(plan.chunk_count >= 1);
        assert!(plan.staging_bytes >= 1);
        if !rebar && dev_local > 0 && req <= dev_local {
            assert_eq!(plan.placement, MemoryPlacement::DeviceLocalStaged);
        }
        if plan.placement == MemoryPlacement::DeviceLocalStaged {
            assert!(plan.staging_bytes <= u64::from(chunk) && plan.staging_bytes <= u64::from(req));
            let covered = plan.chunk_count * plan.staging_bytes;
            assert!(covered >= u64::from(req));
            assert!(covered - plan.staging_bytes < u64::from(req));
        }
    }
}

/// Zero-assume proof for BF16 widening/narrowing roundtrip and NaN safety.
#[kani::proof]
fn kani_bf16_roundtrip_and_nan_safety() {
    use crate::ptx::{BF16_CANONICAL_QNAN, bf16_to_f32_bits, f32_to_bf16_rn};

    let b: u16 = kani::any();
    let widened = bf16_to_f32_bits(b);
    let exp = (widened >> 23) & 0xFF;
    let frac = widened & 0x007F_FFFF;
    let narrowed = f32_to_bf16_rn(widened);
    if exp == 0xFF && frac != 0 {
        let sign = b & 0x8000;
        assert_eq!(narrowed, sign | BF16_CANONICAL_QNAN);
        assert!(((bf16_to_f32_bits(narrowed) >> 23) & 0xFF) == 0xFF);
        assert!((bf16_to_f32_bits(narrowed) & 0x007F_FFFF) != 0);
    } else {
        assert_eq!(narrowed, b);
    }
}

/// Zero-assume proof for FP16 NaN safety and signed zero preservation.
#[kani::proof]
#[kani::unwind(12)]
fn kani_f16_nan_and_signed_zero_safety() {
    use crate::ptx::{F16_CANONICAL_QNAN, f16_to_f32_bits, f32_to_f16_rn};

    let h: u16 = kani::any();
    let exp = (h >> 10) & 0x1F;
    let frac = h & 0x03FF;
    let f32_bits = f16_to_f32_bits(h);
    let back = f32_to_f16_rn(f32_bits);
    if exp == 0x1F && frac != 0 {
        assert_eq!(back & 0x7FFF, F16_CANONICAL_QNAN);
        assert!(((f16_to_f32_bits(back) >> 23) & 0xFF) == 0xFF);
        assert!((f16_to_f32_bits(back) & 0x007F_FFFF) != 0);
    } else if exp == 0 && frac == 0 {
        assert_eq!(back, h);
    } else if exp == 0x1F && frac == 0 {
        assert_eq!(back, h);
    } else if exp != 0 {
        // Normal FP16 values roundtrip bit-exact through f32.
        assert_eq!(back, h);
    }
}

/// Zero-assume proof for shared-memory bounds checks and barrier uniformity gate.
#[kani::proof]
fn kani_shared_memory_bounds_and_barrier_uniformity() {
    use crate::ptx::{MAX_SHARED_BYTES, is_shared_offset_in_bounds};
    use crate::spirv::is_barrier_uniform;

    let off: u32 = kani::any();
    let access: u32 = kani::any();
    let shared: u32 = kani::any();
    let ok = is_shared_offset_in_bounds(off, access, shared);
    if ok {
        assert!(shared <= MAX_SHARED_BYTES);
        assert!(off.checked_add(access).is_some());
        assert!(off + access <= shared);
    }
    let depth: u32 = kani::any();
    assert_eq!(is_barrier_uniform(depth), depth == 0);
}

/// Zero-assume proof for cooperative-matrix lowering selection fallback.
#[kani::proof]
fn kani_coop_matrix_lowering_selection_safe() {
    use crate::ptx::PtxType;
    use crate::spirv::{
        CoOpMatrixLowering, CoOpMatrixTileSpec, select_mma_lowering, validate_coop_matrix_tile,
    };

    let elem = match kani::any::<u8>() % 4 {
        0 => PtxType::F16,
        1 => PtxType::BF16,
        2 => PtxType::F32,
        _ => PtxType::U32,
    };
    let spec = CoOpMatrixTileSpec {
        m: kani::any(),
        n: kani::any(),
        k: kani::any(),
        elem,
    };
    let negotiated: bool = kani::any();
    let sel = select_mma_lowering(spec, negotiated);
    if sel == CoOpMatrixLowering::CooperativeMatrixKhr {
        assert!(negotiated);
        assert!(validate_coop_matrix_tile(spec));
    } else {
        assert!(!negotiated || !validate_coop_matrix_tile(spec));
    }
}

/// Zero-assume proof that LZ4 offset and output-length bounds checks reject
/// zero, out-of-bounds, and overflowing runs without panicking.
#[kani::proof]
fn kani_lz4_bounds_and_bad_offset_rejected() {
    use crate::decompress::{decompress_lz4_block, is_valid_lz4_offset, lz4_checked_output_len};

    let off: usize = kani::any();
    let produced: usize = kani::any();
    let run_len: usize = kani::any();
    let max_len: usize = kani::any();

    assert_eq!(
        is_valid_lz4_offset(off, produced),
        off > 0 && off <= produced
    );
    assert!(!is_valid_lz4_offset(0, produced));
    if produced < usize::MAX {
        assert!(!is_valid_lz4_offset(produced + 1, produced));
    }

    if let Some(next) = lz4_checked_output_len(produced, run_len, max_len) {
        assert!(produced.checked_add(run_len) == Some(next));
        assert!(next <= max_len);
    } else if let Some(sum) = produced.checked_add(run_len) {
        assert!(sum > max_len);
    }

    // Concrete negative/positive witnesses through the production decoder.
    assert!(decompress_lz4_block(&[0x10, b'A', 0x00, 0x00], None, 64).is_err());
    assert!(decompress_lz4_block(&[0x10, b'A', 0x02, 0x00], None, 64).is_err());
    let ok = decompress_lz4_block(&[0x20, b'O', b'K'], Some(2), 8).expect("valid literal block");
    assert!(ok.len() == 2 && ok[0] == b'O' && ok[1] == b'K');
}

/// Zero-assume proof that fatbin wrapper validation accepts only magic
/// `FATBINC_WRAPPER_MAGIC` with ABI version `1` or `2`.
#[kani::proof]
fn kani_fatbin_wrapper_versions_gated() {
    use crate::ptx::{FATBINC_WRAPPER_MAGIC, is_supported_fatbin_wrapper, parse_fatbin_wrapper};

    let magic: u32 = kani::any();
    let version: u32 = kani::any();
    assert_eq!(
        is_supported_fatbin_wrapper(magic, version),
        magic == FATBINC_WRAPPER_MAGIC && (version == 1 || version == 2)
    );

    // Concrete v1/v2/v3 witnesses through the full byte parser.
    let mut bytes = [0u8; 24];
    bytes[0..4].copy_from_slice(&FATBINC_WRAPPER_MAGIC.to_le_bytes());
    bytes[4..8].copy_from_slice(&1u32.to_le_bytes());
    bytes[8..16].copy_from_slice(&0x1000u64.to_le_bytes());
    let hdr1 = parse_fatbin_wrapper(&bytes).expect("v1 must parse");
    assert_eq!(hdr1.version, 1);
    assert_eq!(hdr1.data_ptr, 0x1000);

    bytes[4..8].copy_from_slice(&2u32.to_le_bytes());
    let hdr2 = parse_fatbin_wrapper(&bytes).expect("v2 must parse");
    assert_eq!(hdr2.version, 2);

    bytes[4..8].copy_from_slice(&3u32.to_le_bytes());
    assert!(parse_fatbin_wrapper(&bytes).is_err());
}

/// Zero-assume proof for PTX ISA `6.0..=9.9` and SM `50..=120` bounds gates.
#[kani::proof]
fn kani_ptx_version_and_sm_target_bounds() {
    use crate::ptx::{
        MAX_PTX_VERSION, MAX_SM_ARCH, MIN_PTX_VERSION, MIN_SM_ARCH, is_supported_ptx_version,
        is_supported_sm_arch_num,
    };

    let maj: u32 = kani::any();
    let min: u32 = kani::any();
    let ok_ver = is_supported_ptx_version(maj, min);
    assert_eq!(
        ok_ver,
        maj >= MIN_PTX_VERSION.0 && maj <= MAX_PTX_VERSION.0 && min <= MAX_PTX_VERSION.1
    );

    let arch: u32 = kani::any();
    let ok_arch = is_supported_sm_arch_num(arch);
    assert_eq!(ok_arch, arch >= MIN_SM_ARCH && arch <= MAX_SM_ARCH);
}

/// Zero-assume proof that SASS-only detection fails closed with
/// `CUDA_ERROR_NO_BINARY_FOR_GPU` (`209`).
#[kani::proof]
fn kani_sass_only_detection_fail_closed() {
    use crate::ptx::{CUDA_ERROR_NO_BINARY_FOR_GPU, PtxError, is_elf_cubin, is_sass_only_result};

    let has_ptx: bool = kani::any();
    let saw_elf: bool = kani::any();
    assert_eq!(is_sass_only_result(has_ptx, saw_elf), !has_ptx && saw_elf);
    assert_eq!(CUDA_ERROR_NO_BINARY_FOR_GPU, 209);
    let err = PtxError::NoBinaryForGpu(String::new());
    assert_eq!(err.cuda_error_code(), Some(CUDA_ERROR_NO_BINARY_FOR_GPU));

    let hdr: [u8; 4] = kani::any();
    assert_eq!(is_elf_cubin(&hdr), hdr == [0x7F, b'E', b'L', b'F']);
}

/// Zero-assume proof that `is_bda_access_in_bounds` rejects null, zero-length,
/// overflowing, and out-of-bounds 64-bit BDA accesses.
#[kani::proof]
fn kani_bda_access_in_bounds_sound() {
    use crate::state::is_bda_access_in_bounds;

    let base_va: u64 = kani::any();
    let size_bytes: u64 = kani::any();
    let ptr: u64 = kani::any();
    let access_bytes: u64 = kani::any();

    if is_bda_access_in_bounds(base_va, size_bytes, ptr, access_bytes) {
        assert!(base_va > 0 && size_bytes > 0 && ptr > 0 && access_bytes > 0);
        let end = base_va.checked_add(size_bytes).expect("base overflow");
        let aend = ptr.checked_add(access_bytes).expect("access overflow");
        assert!(ptr >= base_va && aend <= end);
    }
}

/// Zero-assume proof that `is_valid_cache_key_hex` only accepts 64 lowercase
/// ASCII hex characters (never traversal, slashes, uppercase, or NUL).
#[kani::proof]
#[kani::unwind(65)]
fn kani_shader_cache_key_hex_confinement() {
    use crate::shader_cache::{CACHE_KEY_HEX_LEN, is_lower_hex_byte, is_valid_cache_key_hex};

    let b: u8 = kani::any();
    let ok = is_lower_hex_byte(b);
    assert_eq!(ok, b.is_ascii_digit() || (b'a'..=b'f').contains(&b));
    if ok {
        assert!(b != b'/' && b != b'\\' && b != b'.' && b != 0 && !b.is_ascii_uppercase());
    }
    let good = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    assert_eq!(good.len(), CACHE_KEY_HEX_LEN);
    assert!(is_valid_cache_key_hex(good));
    assert!(!is_valid_cache_key_hex(
        "../3456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
    ));
}

/// Zero-assume proof that `validate_structured_cfg_depth` never panics on
/// bounded symbolic headers and enforces `max_depth`.
#[kani::proof]
#[kani::unwind(12)]
fn kani_structured_cfg_depth_bounded() {
    use crate::spirv::{SPIRV_MAGIC, SPIRV_VERSION_1_6, validate_structured_cfg_depth};

    let max_depth: u32 = kani::any();
    let mut words: [u32; 12] = [
        SPIRV_MAGIC,
        SPIRV_VERSION_1_6,
        0,
        10,
        0,
        (5 << 16) | 54,
        1,
        2,
        0,
        3,
        (2 << 16) | 248,
        4,
    ];
    words[3] = kani::any();
    if let Ok(depth) = validate_structured_cfg_depth(&words, max_depth) {
        assert!(depth <= max_depth);
    }
}
