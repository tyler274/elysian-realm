// Unbounded Verus invariants for Wave 75 Track 75H (`DAB-1360`).
// Models the 5-component self-hosting fixpoint ladder, CUDA 11/12/13 generation
// compatibility, ONNXRuntime EP selection & tensor bounds, PyTorch injective
// cache keys, and the first-party 3-vendor release gate.

use vstd::prelude::*;

verus! {

pub const FIXPOINT_REQUIRED_MASK: u8 = 31;
pub const FIXPOINT_STACK_MASK: u8 = 31;
pub const ORT_VENDOR_NVIDIA: u8 = 1;
pub const ORT_VENDOR_RADV: u8 = 2;
pub const ORT_VENDOR_LAVAPIPE: u8 = 4;
pub const ORT_MAX_TENSOR_BYTES: u64 = 17_179_869_184;
pub const TORCH_VENDOR_LAVAPIPE: u8 = 4;
pub const ALL_VENDORS_MASK: u8 = 7;

pub open spec fn fixpoint_reproducible(mask: u8, s2_eq_s3: bool, valid_digests: bool) -> bool {
    mask == FIXPOINT_REQUIRED_MASK && s2_eq_s3 && valid_digests
}

pub open spec fn cuda_gen_pair_ok(rt_rank: u8, drv_rank: u8, flags: u8) -> bool {
    drv_rank >= rt_rank
        && (rt_rank == 11u8 || rt_rank == 12u8 || rt_rank == 13u8)
        && ((rt_rank == 13u8) ==> ((flags & 1u8) != 0))
        && ((rt_rank != 13u8) ==> ((flags & 2u8) != 0))
}

pub open spec fn torch_cache_key(build: u8, sm: u16, vendor: u8, dtype: u8, coopmat: u8) -> u64 {
    ((build as u64) << 32u64)
        | ((sm as u64) << 16u64)
        | ((vendor as u64) << 8u64)
        | ((dtype as u64) << 1u64)
        | (if vendor == TORCH_VENDOR_LAVAPIPE { 0u64 } else { (coopmat & 1u8) as u64 })
}

pub open spec fn firstparty_gate_passes(
    passed: u8,
    failed: u8,
    blocked: u8,
    stack: u8,
    s2_eq_s3: bool,
    leak: u64,
) -> bool {
    stack == FIXPOINT_STACK_MASK
        && s2_eq_s3
        && leak == 0
        && failed == 0
        && (passed & !ALL_VENDORS_MASK) == 0
        && (blocked & !ALL_VENDORS_MASK) == 0
        && (passed & blocked) == 0
        && (passed | blocked) == ALL_VENDORS_MASK
}

pub proof fn proof_fixpoint_requires_all_five_components(mask: u8, s2_eq_s3: bool, valid: bool)
    ensures
        fixpoint_reproducible(mask, s2_eq_s3, valid) ==> mask == 31u8,
        (mask != 31u8) ==> !fixpoint_reproducible(mask, s2_eq_s3, valid),
{
}

pub proof fn proof_fixpoint_rejects_stage_drift(mask: u8, valid: bool)
    ensures
        !fixpoint_reproducible(mask, false, valid),
{
}

pub proof fn proof_fixpoint_rejects_poison_digest(mask: u8, s2_eq_s3: bool)
    ensures
        !fixpoint_reproducible(mask, s2_eq_s3, false),
{
}

pub proof fn proof_fixpoint_latch_monotone(cur: u8, target: u8)
    requires
        cur <= 3u8,
        target <= 3u8,
    ensures
        (if target > cur { target } else { cur }) >= cur,
        (if target > cur { target } else { cur }) <= 3u8,
{
}

pub proof fn proof_cuda13_rejects_driver_downgrade(drv: u8, flags: u8)
    requires
        drv < 13u8,
    ensures
        !cuda_gen_pair_ok(13u8, drv, flags),
{
}

pub proof fn proof_cuda13_requires_cu130_symbol_bit(drv: u8, flags: u8)
    requires
        (flags & 1u8) == 0,
    ensures
        !cuda_gen_pair_ok(13u8, drv, flags),
{
}

pub proof fn proof_cuda_legacy_allows_cuda13_driver_with_compat(flags: u8)
    requires
        (flags & 2u8) != 0,
    ensures
        cuda_gen_pair_ok(11u8, 13u8, flags),
        cuda_gen_pair_ok(12u8, 13u8, flags),
{
}

pub proof fn proof_ort_tensor_bytes_bounded(count: u64, elem: u64, limit: u64)
    requires
        count > 0,
        elem > 0,
        limit > 0 && limit <= ORT_MAX_TENSOR_BYTES,
        (count as int) * (elem as int) <= (limit as int),
    ensures
        (count as int) * (elem as int) <= (u64::MAX as int),
        (count as int) * (elem as int) <= 17_179_869_184,
{
}

pub proof fn proof_ort_vendor_bits_distinct()
    ensures
        ORT_VENDOR_NVIDIA != ORT_VENDOR_RADV,
        ORT_VENDOR_NVIDIA != ORT_VENDOR_LAVAPIPE,
        ORT_VENDOR_RADV != ORT_VENDOR_LAVAPIPE,
        (ORT_VENDOR_NVIDIA | ORT_VENDOR_RADV | ORT_VENDOR_LAVAPIPE) == ALL_VENDORS_MASK,
{
    assert((1u8 | 2u8 | 4u8) == 7u8) by (bit_vector);
}

pub proof fn proof_torch_cache_key_separates_builds(
    b1: u8,
    b2: u8,
    sm: u16,
    vendor: u8,
    dtype: u8,
    cm: u8,
)
    requires
        b1 <= 3u8,
        b2 <= 3u8,
        b1 != b2,
        vendor == 1u8 || vendor == 2u8 || vendor == 4u8,
        dtype <= 3u8,
    ensures
        torch_cache_key(b1, sm, vendor, dtype, cm)
            != torch_cache_key(b2, sm, vendor, dtype, cm),
{
    assert(
        ((b1 <= 3u8) && (b2 <= 3u8) && (b1 != b2)
            && (vendor == 1u8 || vendor == 2u8 || vendor == 4u8) && (dtype <= 3u8))
        ==> (torch_cache_key(b1, sm, vendor, dtype, cm)
            != torch_cache_key(b2, sm, vendor, dtype, cm))
    ) by (bit_vector);
}

pub proof fn proof_torch_cache_key_lavapipe_disables_hw_coopmat(
    b: u8,
    sm: u16,
    dtype: u8,
    cm: u8,
)
    requires
        b <= 3u8,
        dtype <= 3u8,
    ensures
        (torch_cache_key(b, sm, TORCH_VENDOR_LAVAPIPE, dtype, cm) & 1u64) == 0u64,
{
    assert(
        ((b <= 3u8) && (dtype <= 3u8))
        ==> ((torch_cache_key(b, sm, 4u8, dtype, cm) & 1u64) == 0u64)
    ) by (bit_vector);
}

pub proof fn proof_firstparty_gate_rejects_vram_leak(
    passed: u8,
    failed: u8,
    blocked: u8,
    stack: u8,
    s2_eq_s3: bool,
    leak: u64,
)
    requires
        leak > 0,
    ensures
        !firstparty_gate_passes(passed, failed, blocked, stack, s2_eq_s3, leak),
{
}

pub proof fn proof_firstparty_gate_rejects_missing_component(
    passed: u8,
    failed: u8,
    blocked: u8,
    stack: u8,
    s2_eq_s3: bool,
    leak: u64,
)
    requires
        stack != 31u8,
    ensures
        !firstparty_gate_passes(passed, failed, blocked, stack, s2_eq_s3, leak),
{
}

pub proof fn proof_firstparty_gate_rejects_vendor_overlap(
    passed: u8,
    blocked: u8,
)
    requires
        (passed & blocked) != 0,
    ensures
        !firstparty_gate_passes(passed, 0u8, blocked, 31u8, true, 0u64),
{
}

pub fn evaluate_firstparty_release_gate(
    passed_mask: u8,
    failed_mask: u8,
    hw_blocked_mask: u8,
    stack_mask: u8,
    stage2_eq_stage3: bool,
    vram_leaked_bytes: u64,
) -> (ok: bool)
    ensures
        ok == firstparty_gate_passes(
            passed_mask,
            failed_mask,
            hw_blocked_mask,
            stack_mask,
            stage2_eq_stage3,
            vram_leaked_bytes,
        ),
{
    if stack_mask != FIXPOINT_STACK_MASK || !stage2_eq_stage3 || vram_leaked_bytes != 0 {
        return false;
    }
    if (passed_mask & !ALL_VENDORS_MASK) != 0
        || (failed_mask & !ALL_VENDORS_MASK) != 0
        || (hw_blocked_mask & !ALL_VENDORS_MASK) != 0
    {
        proof {
            if (failed_mask & !ALL_VENDORS_MASK) != 0 {
                assert(failed_mask != 0u8) by (bit_vector)
                    requires
                        (failed_mask & !7u8) != 0u8,
                ;
            }
        }
        return false;
    }
    if failed_mask != 0 || (passed_mask & hw_blocked_mask) != 0 {
        return false;
    }
    (passed_mask | hw_blocked_mask) == ALL_VENDORS_MASK
}

pub fn is_valid_stage_digest_model(all_zero: bool, all_ones: bool) -> (ok: bool)
    ensures
        ok == (!all_zero && !all_ones),
{
    !all_zero && !all_ones
}

pub fn evaluate_fixpoint_ladder(
    present_mask: u8,
    s2_eq_s3: bool,
    valid_digests: bool,
) -> (ok: bool)
    ensures
        ok == fixpoint_reproducible(present_mask, s2_eq_s3, valid_digests),
{
    present_mask == FIXPOINT_REQUIRED_MASK && s2_eq_s3 && valid_digests
}

fn main() {}

} // verus!
