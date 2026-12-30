//! Fail-closed numerical tolerance verification (`atol`/`rtol`).

use crate::EcosystemError;

/// Absolute and relative tolerance pair for `|actual - expected| <= atol + rtol * |expected|`.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct ToleranceSpec {
    /// Non-negative finite absolute tolerance.
    pub atol: f64,
    /// Non-negative finite relative tolerance.
    pub rtol: f64,
}

impl ToleranceSpec {
    /// Constructs a validated tolerance specification, rejecting negative or non-finite values.
    pub const fn new(atol: f64, rtol: f64) -> Result<Self, EcosystemError> {
        if !atol.is_finite() || !rtol.is_finite() {
            return Err(EcosystemError::InvalidTolerance {
                reason: "tolerance must be finite",
            });
        }
        if atol < 0.0 || rtol < 0.0 {
            return Err(EcosystemError::InvalidTolerance {
                reason: "tolerance must be non-negative",
            });
        }
        Ok(Self { atol, rtol })
    }

    /// Exact zero tolerance (`atol = 0.0`, `rtol = 0.0`).
    #[must_use]
    pub const fn exact() -> Self {
        Self {
            atol: 0.0,
            rtol: 0.0,
        }
    }

    /// Strict FP32 tolerance (`1e-5`, `1e-5`).
    #[must_use]
    pub const fn fp32_strict() -> Self {
        Self {
            atol: 1e-5,
            rtol: 1e-5,
        }
    }

    /// Relaxed FP32 tolerance (`1e-3`, `1e-3`).
    #[must_use]
    pub const fn fp32_relaxed() -> Self {
        Self {
            atol: 1e-3,
            rtol: 1e-3,
        }
    }

    /// Default FP16 tolerance (`1e-2`, `1e-2`).
    #[must_use]
    pub const fn fp16_default() -> Self {
        Self {
            atol: 1e-2,
            rtol: 1e-2,
        }
    }
}

/// Summary statistics produced by comparing two floating-point slices.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct ComparisonReport {
    /// Number of compared elements.
    pub element_count: usize,
    /// Number of elements violating tolerance or containing NaN/Inf.
    pub mismatch_count: usize,
    /// Maximum finite absolute error observed.
    pub max_abs_err: f64,
    /// Maximum finite relative error observed (for non-zero expected values).
    pub max_rel_err: f64,
    /// Index of the first failing element, if any.
    pub first_mismatch_index: Option<usize>,
    /// True if any actual or expected value was NaN or Inf.
    pub non_finite_detected: bool,
}

impl ComparisonReport {
    /// Returns true if all compared elements were finite and within tolerance.
    #[must_use]
    pub const fn is_pass(&self) -> bool {
        self.mismatch_count == 0 && !self.non_finite_detected
    }
}

/// Fail-closed scalar tolerance check. Rejects any NaN or Inf input.
#[must_use]
pub fn is_within_tolerance(actual: f64, expected: f64, spec: ToleranceSpec) -> bool {
    if !actual.is_finite() || !expected.is_finite() {
        return false;
    }
    if !spec.atol.is_finite() || !spec.rtol.is_finite() || spec.atol < 0.0 || spec.rtol < 0.0 {
        return false;
    }
    let diff = (actual - expected).abs();
    if !diff.is_finite() {
        return false;
    }
    let bound = spec.atol + spec.rtol * expected.abs();
    if !bound.is_finite() {
        return false;
    }
    diff <= bound
}

/// Exact integer-scaled tolerance predicate suitable for solver-tractable proofs.
///
/// Checks `|actual - expected| * rtol_den <= atol * rtol_den + rtol_num * expected`
/// using widening `u128` arithmetic, failing closed if `rtol_den == 0`.
#[must_use]
pub const fn is_within_scaled_tolerance(
    actual: u64,
    expected: u64,
    atol: u64,
    rtol_num: u64,
    rtol_den: u64,
) -> bool {
    if rtol_den == 0 {
        return false;
    }
    let diff = actual.abs_diff(expected) as u128;
    let den = rtol_den as u128;
    let lhs = diff * den;
    let rhs = (atol as u128) * den + (rtol_num as u128) * (expected as u128);
    lhs <= rhs
}

/// Compares two `f64` slices against `spec`.
pub fn compare_f64_slice(
    actual: &[f64],
    expected: &[f64],
    spec: ToleranceSpec,
) -> Result<ComparisonReport, EcosystemError> {
    let _validated = ToleranceSpec::new(spec.atol, spec.rtol)?;
    if actual.len() != expected.len() {
        return Err(EcosystemError::LengthMismatch {
            actual: actual.len(),
            expected: expected.len(),
        });
    }

    let mut report = ComparisonReport {
        element_count: actual.len(),
        mismatch_count: 0,
        max_abs_err: 0.0,
        max_rel_err: 0.0,
        first_mismatch_index: None,
        non_finite_detected: false,
    };

    for (idx, (&a, &e)) in actual.iter().zip(expected.iter()).enumerate() {
        if !a.is_finite() || !e.is_finite() {
            report.non_finite_detected = true;
            report.mismatch_count += 1;
            if report.first_mismatch_index.is_none() {
                report.first_mismatch_index = Some(idx);
            }
            continue;
        }
        let diff = (a - e).abs();
        if diff.is_finite() && diff > report.max_abs_err {
            report.max_abs_err = diff;
        }
        let denom = e.abs();
        if denom > 0.0 && diff.is_finite() {
            let rel = diff / denom;
            if rel.is_finite() && rel > report.max_rel_err {
                report.max_rel_err = rel;
            }
        }
        if !is_within_tolerance(a, e, spec) {
            report.mismatch_count += 1;
            if report.first_mismatch_index.is_none() {
                report.first_mismatch_index = Some(idx);
            }
        }
    }

    Ok(report)
}

/// Compares two `f32` slices by widening each element to `f64`.
pub fn compare_f32_slice(
    actual: &[f32],
    expected: &[f32],
    spec: ToleranceSpec,
) -> Result<ComparisonReport, EcosystemError> {
    let _validated = ToleranceSpec::new(spec.atol, spec.rtol)?;
    if actual.len() != expected.len() {
        return Err(EcosystemError::LengthMismatch {
            actual: actual.len(),
            expected: expected.len(),
        });
    }
    let a_f64: Vec<f64> = actual.iter().copied().map(f64::from).collect();
    let e_f64: Vec<f64> = expected.iter().copied().map(f64::from).collect();
    compare_f64_slice(&a_f64, &e_f64, spec)
}

/// Asserts that two `f32` slices match within `spec`, returning an error on violation.
pub fn assert_within_tolerance_f32(
    actual: &[f32],
    expected: &[f32],
    spec: ToleranceSpec,
) -> Result<(), EcosystemError> {
    let report = compare_f32_slice(actual, expected, spec)?;
    if report.is_pass() {
        Ok(())
    } else {
        Err(EcosystemError::ToleranceExceeded {
            index: report.first_mismatch_index.unwrap_or(0),
            mismatches: report.mismatch_count,
            non_finite: report.non_finite_detected,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_invalid_specs_and_non_finite_values() {
        assert!(ToleranceSpec::new(-1e-5, 0.0).is_err());
        assert!(ToleranceSpec::new(0.0, f64::NAN).is_err());
        assert!(ToleranceSpec::new(f64::INFINITY, 0.0).is_err());

        let spec = ToleranceSpec::fp32_strict();
        assert!(!is_within_tolerance(f64::NAN, 1.0, spec));
        assert!(!is_within_tolerance(1.0, f64::NAN, spec));
        assert!(!is_within_tolerance(f64::INFINITY, f64::INFINITY, spec));
        assert!(!is_within_tolerance(f64::NEG_INFINITY, 0.0, spec));
        assert!(is_within_tolerance(0.0, -0.0, ToleranceSpec::exact()));
    }

    #[test]
    fn compares_f32_slices_and_reports_mismatch() {
        let a = [1.0f32, 2.0, 3.000_001];
        let e = [1.0f32, 2.0, 3.0];
        assert!(assert_within_tolerance_f32(&a, &e, ToleranceSpec::fp32_strict()).is_ok());

        let bad = [1.0f32, f32::NAN, 3.0];
        let err = assert_within_tolerance_f32(&bad, &e, ToleranceSpec::fp32_strict()).unwrap_err();
        assert_eq!(
            err,
            EcosystemError::ToleranceExceeded {
                index: 1,
                mismatches: 1,
                non_finite: true,
            }
        );
    }

    #[test]
    fn scaled_tolerance_handles_zero_den_and_bounds() {
        assert!(!is_within_scaled_tolerance(1, 1, 0, 0, 0));
        assert!(is_within_scaled_tolerance(100, 100, 0, 0, 1000));
        assert!(is_within_scaled_tolerance(105, 100, 0, 5, 100));
        assert!(!is_within_scaled_tolerance(106, 100, 0, 5, 100));
    }
}
