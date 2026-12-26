// Standalone Verus formal model for Wave 91 Track 91B (DAB-1608, M33.6):
// 3-tier PyTorch CUDA / Fatbin PTX / Stripped SASS parity policy and
// non-regressing basis-point ratchet invariants.

#[allow(unused_imports)]
use vstd::prelude::*;

verus! {

pub const TIER1_NATIVE_LIB: u8 = 1u8;
pub const TIER2_FATBIN_PTX: u8 = 2u8;
pub const TIER3_STRIPPED_SASS: u8 = 3u8;
pub const MAX_TIER_PASS_BPS: u32 = 10_000u32;
pub const PARITY_MAX_ERR_BPS: u32 = 100u32;

pub open spec fn spec_tier_parity_ok(
    tier_id: u8,
    passed: u32,
    failed: u32,
    is_sw: bool,
    used_hw_coopmat: bool,
    err_bps: u32,
    max_err_bps: u32,
) -> bool {
    tier_id >= TIER1_NATIVE_LIB && tier_id <= TIER3_STRIPPED_SASS
        && passed > 0 && failed == 0
        && !(is_sw && used_hw_coopmat)
        && max_err_bps <= PARITY_MAX_ERR_BPS
        && err_bps <= max_err_bps
}

pub fn check_tier_parity_entry(
    tier_id: u8,
    passed: u32,
    failed: u32,
    is_sw: bool,
    used_hw_coopmat: bool,
    err_bps: u32,
    max_err_bps: u32,
) -> (ok: bool)
    ensures
        ok == spec_tier_parity_ok(tier_id, passed, failed, is_sw, used_hw_coopmat, err_bps, max_err_bps),
{
    if tier_id < TIER1_NATIVE_LIB || tier_id > TIER3_STRIPPED_SASS {
        return false;
    }
    if failed > 0 || passed == 0 {
        return false;
    }
    if is_sw && used_hw_coopmat {
        return false;
    }
    if max_err_bps > PARITY_MAX_ERR_BPS || err_bps > max_err_bps {
        return false;
    }
    true
}

pub fn check_parity_ratchet(baseline_bps: u32, current_bps: u32) -> (ok: bool)
    ensures
        ok == (baseline_bps <= MAX_TIER_PASS_BPS && current_bps <= MAX_TIER_PASS_BPS && current_bps >= baseline_bps),
{
    baseline_bps <= MAX_TIER_PASS_BPS && current_bps <= MAX_TIER_PASS_BPS && current_bps >= baseline_bps
}

pub proof fn proof_sw_cannot_claim_hw_coopmat()
    ensures
        !spec_tier_parity_ok(TIER1_NATIVE_LIB, 4, 0, true, true, 0, 25),
        !spec_tier_parity_ok(TIER3_STRIPPED_SASS, 3, 0, true, true, 0, 25),
        !spec_tier_parity_ok(0, 1, 0, false, false, 0, 25),
        spec_tier_parity_ok(TIER3_STRIPPED_SASS, 3, 0, false, false, 0, 25),
{
}

pub proof fn proof_tier_order_and_bounds()
    ensures
        TIER1_NATIVE_LIB < TIER2_FATBIN_PTX,
        TIER2_FATBIN_PTX < TIER3_STRIPPED_SASS,
        MAX_TIER_PASS_BPS == 10_000u32,
        PARITY_MAX_ERR_BPS == 100u32,
{
}

} // verus!

fn main() {}
