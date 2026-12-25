//! ONNX Runtime cross-vendor determinism and tolerance ledger (`DAB-607`, `DAB-623`).

use crate::OnnxConformanceError;

/// Strict deterministic drift ceiling in basis points (`50` = `0.50%`).
pub const ONNX_MAX_DET_DRIFT_BPS: u32 = 50;

/// Verifies cross-vendor ONNX operator output drift and finiteness fail-closed.
pub const fn verify_cross_vendor_determinism(
    non_finite_seen: bool,
    max_abs_err_bps: u32,
    ceiling_bps: u32,
    strict_determinism: bool,
    ref_digest: u64,
    cand_digest: u64,
) -> Result<bool, OnnxConformanceError> {
    if non_finite_seen {
        return Err(OnnxConformanceError::RatchetViolation {
            reason: "non-finite ONNX output observed",
        });
    }
    if max_abs_err_bps > ceiling_bps {
        return Err(OnnxConformanceError::RatchetViolation {
            reason: "ONNX cross-vendor tolerance ceiling exceeded",
        });
    }
    if strict_determinism && max_abs_err_bps > ONNX_MAX_DET_DRIFT_BPS {
        return Err(OnnxConformanceError::RatchetViolation {
            reason: "ONNX deterministic drift floor exceeded",
        });
    }
    Ok(ref_digest == cand_digest)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn onnx_determinism_checks_finiteness_and_ceilings() {
        assert_eq!(
            verify_cross_vendor_determinism(false, 10, 100, true, 42, 42),
            Ok(true)
        );
        assert_eq!(
            verify_cross_vendor_determinism(false, 10, 100, true, 42, 43),
            Ok(false)
        );
        assert!(verify_cross_vendor_determinism(true, 0, 100, true, 42, 42).is_err());
        assert!(verify_cross_vendor_determinism(false, 60, 100, true, 42, 42).is_err());
        assert!(verify_cross_vendor_determinism(false, 60, 100, false, 42, 42).is_ok());
    }
}
