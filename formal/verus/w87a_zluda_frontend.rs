//! Standalone Verus model for Wave 87A (DAB-1557, `[M31.1]`):
//! Pure-Rust ZLUDA-class PTX 7-9 frontend, normalization safety, CUDA 11-13
//! launch-config bounds, and fail-closed `cuGetExportTable` registry invariants.
//!
//! Verified standalone (no `--crate-type=lib`), zero verifier escape hatches.

use vstd::prelude::*;

verus! {

/// Mirrors `crates/elysian-cuda-vk-core/src/ptx.rs::MAX_PTR_ALIGN`.
pub const MAX_PTR_ALIGN: u32 = 4096;
/// Mirrors `crates/elysian-cuda-vk-core/src/ptx.rs::MIN_SM_ARCH`.
pub const MIN_SM_ARCH: u32 = 50;
/// Mirrors `crates/elysian-cuda-vk-core/src/ptx.rs::MAX_SM_ARCH`.
pub const MAX_SM_ARCH: u32 = 120;
/// Mirrors `crates/elysian-cuda-vk-core/src/ptx.rs::MAX_SHARED_BYTES`.
pub const MAX_SHARED_BYTES: u32 = 65536;
/// Mirrors `crates/elysian-cuda-vk-core/src/cuda_types.rs::CUDA_MAX_THREADS_PER_BLOCK`.
pub const CUDA_MAX_THREADS_PER_BLOCK: u32 = 1024;
/// Mirrors `crates/elysian-cuda-vk-core/src/cuda_types.rs::CUDA_MAX_CLUSTER_SIZE`.
pub const CUDA_MAX_CLUSTER_SIZE: u32 = 16;
/// Mirrors `crates/elysian-cuda-vk-core/src/ptx_norm.rs::MAX_NORM_PASSES`.
pub const MAX_NORM_PASSES: u32 = 8;

/// Mirrors `crates/elysian-cuda-vk-core/src/ptx.rs::FEAT_*` bit positions.
pub const FEAT_RED: u32 = 1;
pub const FEAT_ATOM: u32 = 2;
pub const FEAT_FP16: u32 = 4;
pub const FEAT_BF16: u32 = 8;
pub const FEAT_FP8: u32 = 16;
pub const FEAT_MMA: u32 = 32;
pub const FEAT_SHFL_SYNC: u32 = 64;
pub const FEAT_VOTE_SYNC: u32 = 128;
pub const FEAT_SURFACE: u32 = 256;
pub const FEAT_SINK: u32 = 512;
pub const FEAT_PREDICATED: u32 = 1024;
pub const FEAT_BARRIER: u32 = 2048;

pub open spec fn spec_is_power_of_two(x: u32) -> bool {
    x > 0 && (x & sub(x, 1)) == 0
}

pub open spec fn spec_valid_ptr_align(align: u32) -> bool {
    align >= 1 && align <= MAX_PTR_ALIGN && spec_is_power_of_two(align)
}

pub open spec fn spec_valid_sm_arch(arch: u32) -> bool {
    arch >= MIN_SM_ARCH && arch <= MAX_SM_ARCH
}

pub open spec fn spec_valid_ptx_version(major: u32, minor: u32) -> bool {
    major >= 6 && major <= 9 && minor <= 9
}

pub open spec fn spec_can_drop_sink(has_side_effects: bool, dst_is_sink: bool) -> bool {
    dst_is_sink && !has_side_effects
}

pub open spec fn spec_red_lowering_preserves_fx(orig_is_red: bool, lowered_is_atom_sink: bool) -> bool {
    !orig_is_red || lowered_is_atom_sink
}

pub open spec fn spec_valid_cuda_version(major: u32, minor: u32) -> bool {
    major >= 11 && major <= 13 && minor <= 99
}

pub open spec fn spec_pack_cuda_version(major: u32, minor: u32) -> int {
    major * 1000 + minor * 10
}

pub open spec fn spec_valid_launch(
    bx: u32,
    by: u32,
    bz: u32,
    shared_bytes: u32,
    cluster_size: u32,
) -> bool {
    &&& bx >= 1 && by >= 1 && bz >= 1
    &&& (bx as int) * (by as int) * (bz as int) <= CUDA_MAX_THREADS_PER_BLOCK as int
    &&& shared_bytes <= MAX_SHARED_BYTES
    &&& cluster_size >= 1 && cluster_size <= CUDA_MAX_CLUSTER_SIZE
}

pub open spec fn spec_export_lookup_allowed(
    registry_valid: bool,
    uuid_registered: bool,
    entry_size_bytes: usize,
) -> bool {
    registry_valid && uuid_registered && entry_size_bytes >= 8
}

/// Valid pointer alignments are always non-zero, bounded, and powers of two.
pub proof fn proof_valid_ptr_align_properties(align: u32)
    requires
        spec_valid_ptr_align(align),
    ensures
        align >= 1,
        align <= MAX_PTR_ALIGN,
        (align & sub(align, 1)) == 0,
{
}

/// Zero and non-powers-of-two alignments like 12 are rejected.
pub proof fn proof_invalid_ptr_align_rejected()
    ensures
        !spec_valid_ptr_align(0),
        !spec_valid_ptr_align(12),
        !spec_valid_ptr_align(8192),
        spec_valid_ptr_align(16),
        spec_valid_ptr_align(4096),
{
    assert((12u32 & 11u32) != 0u32) by (bit_vector);
    assert((16u32 & 15u32) == 0u32) by (bit_vector);
    assert((4096u32 & 4095u32) == 0u32) by (bit_vector);
}

/// Side-effecting instructions targeting sink `_` are never dropped.
pub proof fn proof_side_effect_sink_preserved(has_fx: bool, dst_is_sink: bool)
    requires
        has_fx,
    ensures
        !spec_can_drop_sink(has_fx, dst_is_sink),
{
}

/// Pure instructions targeting sink `_` are eligible for elimination.
pub proof fn proof_pure_sink_eliminated()
    ensures
        spec_can_drop_sink(false, true),
        !spec_can_drop_sink(false, false),
{
}

/// `red` lowering to `atom _` always preserves side-effect semantics.
pub proof fn proof_red_to_atom_preserves_semantics()
    ensures
        spec_red_lowering_preserves_fx(true, true),
        !spec_red_lowering_preserves_fx(true, false),
{
}

/// Packed CUDA 11-13 versions decode back identically without overflow.
pub proof fn proof_cuda_version_pack_injective(
    maj1: u32,
    min1: u32,
    maj2: u32,
    min2: u32,
)
    requires
        spec_valid_cuda_version(maj1, min1),
        spec_valid_cuda_version(maj2, min2),
        spec_pack_cuda_version(maj1, min1) == spec_pack_cuda_version(maj2, min2),
    ensures
        maj1 == maj2 && min1 == min2,
{
}

/// Valid CUDA launch configurations keep thread count and shared memory bounded.
pub proof fn proof_valid_launch_bounded(
    bx: u32,
    by: u32,
    bz: u32,
    shared_bytes: u32,
    cluster_size: u32,
)
    requires
        spec_valid_launch(bx, by, bz, shared_bytes, cluster_size),
    ensures
        (bx as int) * (by as int) * (bz as int) >= 1,
        (bx as int) * (by as int) * (bz as int) <= 1024,
        shared_bytes <= 65536,
        cluster_size <= 16,
{
    assert((bx as int) * (by as int) * (bz as int) >= 1) by (nonlinear_arith)
        requires bx >= 1, by >= 1, bz >= 1;
}

/// Export table lookups fail closed if registry invalid, UUID unknown, or zero-sized.
pub proof fn proof_export_table_fail_closed(
    registry_valid: bool,
    uuid_registered: bool,
    entry_size_bytes: usize,
)
    requires
        !registry_valid || !uuid_registered || entry_size_bytes < 8,
    ensures
        !spec_export_lookup_allowed(registry_valid, uuid_registered, entry_size_bytes),
{
}

/// All 12 `FEAT_*` metadata flags occupy distinct bits `0..12`.
pub proof fn proof_feature_bitmask_complete()
    ensures
        (FEAT_RED | FEAT_ATOM | FEAT_FP16 | FEAT_BF16 | FEAT_FP8 | FEAT_MMA
            | FEAT_SHFL_SYNC | FEAT_VOTE_SYNC | FEAT_SURFACE | FEAT_SINK
            | FEAT_PREDICATED | FEAT_BARRIER) == 4095,
        MAX_NORM_PASSES == 8,
        spec_valid_sm_arch(89),
        spec_valid_ptx_version(8, 5),
{
    assert((FEAT_RED | FEAT_ATOM | FEAT_FP16 | FEAT_BF16 | FEAT_FP8 | FEAT_MMA
        | FEAT_SHFL_SYNC | FEAT_VOTE_SYNC | FEAT_SURFACE | FEAT_SINK
        | FEAT_PREDICATED | FEAT_BARRIER) == 4095) by (bit_vector);
}

} // verus!

fn main() {}
