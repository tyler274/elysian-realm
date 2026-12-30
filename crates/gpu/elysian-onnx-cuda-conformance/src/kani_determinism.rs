//! Zero-`kani::assume` bounded proof for `determinism`.

use crate::determinism::{ONNX_MAX_DET_DRIFT_BPS, verify_cross_vendor_determinism};

#[kani::proof]
fn kani_onnx_determinism_rejects_nonfinite_and_drift() {
    let non_finite: bool = kani::any();
    let err_bps: u32 = kani::any();
    let ceiling_bps: u32 = kani::any();
    let strict: bool = kani::any();
    let d1: u64 = kani::any();
    let d2: u64 = kani::any();
    if let Ok(exact) =
        verify_cross_vendor_determinism(non_finite, err_bps, ceiling_bps, strict, d1, d2)
    {
        assert!(!non_finite);
        assert!(err_bps <= ceiling_bps);
        if strict {
            assert!(err_bps <= ONNX_MAX_DET_DRIFT_BPS);
        }
        assert_eq!(exact, d1 == d2);
    }
}
