//! Formal solver, BMC bound, and LEC miter soundness auditor (`85B`, `DAB-1440`).

use crate::PnrAuditError;

/// Maximum bounded model-checking unroll depth allowed per job.
pub const MAX_BMC_DEPTH: u32 = 4096;
/// Maximum CDCL clause count permitted per solver instance.
pub const MAX_SOLVER_CLAUSES: u32 = 16_777_216;

/// Pure scalar BMC/LEC miter soundness kernel mirrored in Verus and Kani.
#[must_use]
pub const fn is_bmc_and_miter_valid(
    vars: u32,
    clauses: u32,
    bmc_depth: u32,
    spec_inputs: u32,
    impl_inputs: u32,
    spec_outputs: u32,
    impl_outputs: u32,
) -> bool {
    vars > 0
        && clauses > 0
        && clauses <= MAX_SOLVER_CLAUSES
        && bmc_depth > 0
        && bmc_depth <= MAX_BMC_DEPTH
        && spec_inputs == impl_inputs
        && spec_outputs == impl_outputs
        && spec_outputs > 0
}

/// Validates a solver obligation ID and miter/BMC parameters.
#[allow(clippy::too_many_arguments)]
pub fn validate_bmc_and_miter(
    obligation_id: &str,
    vars: u32,
    clauses: u32,
    bmc_depth: u32,
    spec_inputs: u32,
    impl_inputs: u32,
    spec_outputs: u32,
    impl_outputs: u32,
) -> Result<(), PnrAuditError> {
    if obligation_id.trim().is_empty()
        || !is_bmc_and_miter_valid(
            vars,
            clauses,
            bmc_depth,
            spec_inputs,
            impl_inputs,
            spec_outputs,
            impl_outputs,
        )
    {
        return Err(PnrAuditError::InvalidSolverInput);
    }
    Ok(())
}

#[cfg(all(test, not(loom)))]
mod tests {
    use super::*;

    #[test]
    fn validates_solver_and_miter_bounds() {
        assert_eq!(
            validate_bmc_and_miter("lec_alu_eq", 128, 512, 32, 8, 8, 4, 4),
            Ok(())
        );
        assert_eq!(
            validate_bmc_and_miter("", 128, 512, 32, 8, 8, 4, 4),
            Err(PnrAuditError::InvalidSolverInput)
        );
        assert_eq!(
            validate_bmc_and_miter("lec", 128, MAX_SOLVER_CLAUSES + 1, 32, 8, 8, 4, 4),
            Err(PnrAuditError::InvalidSolverInput)
        );
        assert_eq!(
            validate_bmc_and_miter("lec", 128, 512, MAX_BMC_DEPTH + 1, 8, 8, 4, 4),
            Err(PnrAuditError::InvalidSolverInput)
        );
        assert_eq!(
            validate_bmc_and_miter("lec", 128, 512, 32, 8, 7, 4, 4),
            Err(PnrAuditError::InvalidSolverInput)
        );
        assert_eq!(
            validate_bmc_and_miter("lec", 128, 512, 32, 8, 8, 4, 3),
            Err(PnrAuditError::InvalidSolverInput)
        );
        assert_eq!(
            validate_bmc_and_miter("lec", 0, 512, 32, 8, 8, 4, 4),
            Err(PnrAuditError::InvalidSolverInput)
        );
    }
}
