//! Zero-`kani::assume` bounded model-checking proofs for 3-tier PyTorch/SASS parity policy.

use crate::sass_parity::{
    MAX_TIER_PASS_BPS, PARITY_MAX_ERR_BPS, TIER1_NATIVE_LIB, TIER3_STRIPPED_SASS,
    check_parity_no_regression, validate_tier_parity_entry,
};

#[kani::proof]
fn kani_tier_parity_entry_fail_closed() {
    let tier_id: u8 = kani::any();
    let passed: u32 = kani::any();
    let failed: u32 = kani::any();
    let is_sw: bool = kani::any();
    let used_hw: bool = kani::any();
    let err_bps: u32 = kani::any();
    let max_err_bps: u32 = kani::any();

    if validate_tier_parity_entry(
        tier_id,
        passed,
        failed,
        is_sw,
        used_hw,
        err_bps,
        max_err_bps,
    )
    .is_ok()
    {
        assert!(tier_id >= TIER1_NATIVE_LIB && tier_id <= TIER3_STRIPPED_SASS);
        assert!(passed > 0 && failed == 0);
        assert!(!(is_sw && used_hw));
        assert!(max_err_bps <= PARITY_MAX_ERR_BPS && err_bps <= max_err_bps);
    }
}

#[kani::proof]
fn kani_parity_no_regression_monotonic() {
    let base: u32 = kani::any();
    let cur: u32 = kani::any();
    if check_parity_no_regression(base, cur) {
        assert!(base <= MAX_TIER_PASS_BPS);
        assert!(cur <= MAX_TIER_PASS_BPS);
        assert!(cur >= base);
    }
}
