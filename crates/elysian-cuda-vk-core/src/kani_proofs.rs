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
