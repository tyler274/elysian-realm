//! PyTorch CUDA 13.x and `VK_KHR_cooperative_matrix` cross-vendor parity guard
//! (`DAB-607`, `DAB-623`).

use crate::ConformanceError;

/// Maximum permitted PyTorch coop-matrix error basis points (`100` = `1.00%`).
pub const PYTORCH_MAX_COOPMAT_ERR_BPS: u32 = 100;

/// Validates a PyTorch cross-vendor cooperative-matrix run fail-closed.
///
/// Rejects software backends claiming hardware cooperative-matrix execution,
/// zero bit-width precisions, or tolerance errors exceeding `max_err_bps` or
/// [`PYTORCH_MAX_COOPMAT_ERR_BPS`].
pub const fn validate_pytorch_coopmat_tolerance(
    is_software_backend: bool,
    used_hw_coopmat: bool,
    precision_bits: u16,
    err_bps: u32,
    max_err_bps: u32,
) -> Result<(), ConformanceError> {
    if is_software_backend && used_hw_coopmat {
        return Err(ConformanceError::InvalidAllocation {
            reason: "software backend cannot claim hardware coopmat",
        });
    }
    if precision_bits == 0 {
        return Err(ConformanceError::InvalidAllocation {
            reason: "precision_bits must be non-zero",
        });
    }
    if max_err_bps > PYTORCH_MAX_COOPMAT_ERR_BPS || err_bps > max_err_bps {
        return Err(ConformanceError::InvalidAllocation {
            reason: "coopmat error exceeded tolerance ceiling",
        });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pytorch_coopmat_rejects_sw_hw_claim_and_tolerance_breach() {
        assert!(validate_pytorch_coopmat_tolerance(false, true, 16, 10, 25).is_ok());
        assert!(validate_pytorch_coopmat_tolerance(true, true, 16, 0, 25).is_err());
        assert!(validate_pytorch_coopmat_tolerance(false, false, 0, 0, 25).is_err());
        assert!(validate_pytorch_coopmat_tolerance(false, true, 16, 30, 25).is_err());
    }
}
