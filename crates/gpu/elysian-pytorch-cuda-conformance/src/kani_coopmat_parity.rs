//! Zero-`kani::assume` bounded proof for `coopmat_parity`.

use crate::coopmat_parity::{PYTORCH_MAX_COOPMAT_ERR_BPS, validate_pytorch_coopmat_tolerance};

#[kani::proof]
fn kani_pytorch_coopmat_parity_safe() {
    let is_sw: bool = kani::any();
    let hw: bool = kani::any();
    let bits: u16 = kani::any();
    let err: u32 = kani::any();
    let max_err: u32 = kani::any();
    if validate_pytorch_coopmat_tolerance(is_sw, hw, bits, err, max_err).is_ok() {
        assert!(!(is_sw && hw));
        assert!(bits > 0);
        assert!(max_err <= PYTORCH_MAX_COOPMAT_ERR_BPS && err <= max_err);
    }
}
