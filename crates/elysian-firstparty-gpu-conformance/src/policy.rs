//! Fail-closed license gating, VRAM/latency budget enforcement, and zero-leak
//! balance evaluation.

use crate::ConformanceError;
use crate::catalog::{LicenseClass, WorkloadSpec};

/// Distribution license mode selected for a conformance run.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LicenseMode {
    /// Non-commercial mode; permits `CC-BY-NC-4.0` weights with attribution.
    NonCommercial,
    /// Commercial mode; unconditionally forbids `CC-BY-NC-4.0` weights.
    Commercial,
}

impl LicenseMode {
    /// Canonical label emitted in JSON reports.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::NonCommercial => "non-commercial",
            Self::Commercial => "commercial",
        }
    }
}

/// Enforces `CC-BY-NC-4.0` licensing rules fail-closed.
///
/// - Under [`LicenseMode::Commercial`], [`LicenseClass::CcByNc40`] always fails
///   with [`ConformanceError::LicenseBlocked`] regardless of attribution.
/// - Under [`LicenseMode::NonCommercial`], [`LicenseClass::CcByNc40`] requires
///   `has_attribution == true`.
pub const fn check_license_allowed(
    mode: LicenseMode,
    class: LicenseClass,
    has_attribution: bool,
) -> Result<(), ConformanceError> {
    match class {
        LicenseClass::Permissive => Ok(()),
        LicenseClass::CcByNc40 => match mode {
            LicenseMode::Commercial => Err(ConformanceError::LicenseBlocked),
            LicenseMode::NonCommercial => {
                if has_attribution {
                    Ok(())
                } else {
                    Err(ConformanceError::MissingAttribution)
                }
            }
        },
    }
}

/// Observed metrics from executing one first-party GPU workload sample.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WorkloadSample {
    /// Active license mode for this run.
    pub license_mode: LicenseMode,
    /// Whether required attribution notices were attached.
    pub has_attribution: bool,
    /// Peak resident VRAM usage in bytes.
    pub peak_vram_bytes: u64,
    /// Measured execution latency in milliseconds.
    pub observed_latency_ms: u32,
    /// Total VRAM bytes allocated during the run.
    pub alloc_bytes: u64,
    /// Total VRAM bytes freed at teardown.
    pub freed_bytes: u64,
    /// Total allocation calls made during the run.
    pub alloc_count: u64,
    /// Total free calls performed at teardown.
    pub free_count: u64,
}

/// Conformance pass/fail outcome for one workload sample.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WorkloadStatus {
    /// Sample cleared license, VRAM, latency, and zero-leak checks.
    Pass,
    /// Sample violated the reported policy or budget rule.
    Fail(ConformanceError),
}

/// Complete evaluated conformance verdict for one workload.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WorkloadVerdict {
    /// Specification evaluated.
    pub spec: WorkloadSpec,
    /// Outcome status.
    pub status: WorkloadStatus,
    /// Observed peak VRAM in bytes.
    pub peak_vram_bytes: u64,
    /// Observed latency in milliseconds.
    pub observed_latency_ms: u32,
    /// Signed difference magnitude `alloc_bytes.abs_diff(freed_bytes)`.
    pub byte_imbalance: u64,
    /// Signed difference magnitude `alloc_count.abs_diff(free_count)`.
    pub alloc_imbalance: u64,
}

/// Evaluates `sample` against `spec` in fail-closed order:
/// 1. License gate (`CC-BY-NC-4.0` blocked in `Commercial`, attribution in `NonCommercial`).
/// 2. VRAM ceiling (`peak_vram_bytes <= spec.budget_vram_bytes`).
/// 3. Latency budget (`observed_latency_ms <= spec.budget_latency_ms`).
/// 4. Zero-leak byte balance (`alloc_bytes == freed_bytes`).
/// 5. Zero-leak allocation count balance (`alloc_count == free_count`).
#[must_use]
pub const fn evaluate_workload(spec: WorkloadSpec, sample: WorkloadSample) -> WorkloadVerdict {
    let byte_imbalance = sample.alloc_bytes.abs_diff(sample.freed_bytes);
    let alloc_imbalance = sample.alloc_count.abs_diff(sample.free_count);

    let status = if let Err(err) =
        check_license_allowed(sample.license_mode, spec.license, sample.has_attribution)
    {
        WorkloadStatus::Fail(err)
    } else if sample.peak_vram_bytes > spec.budget_vram_bytes {
        WorkloadStatus::Fail(ConformanceError::VramBudgetExceeded {
            observed: sample.peak_vram_bytes,
            limit: spec.budget_vram_bytes,
        })
    } else if sample.observed_latency_ms > spec.budget_latency_ms {
        WorkloadStatus::Fail(ConformanceError::LatencyBudgetExceeded {
            observed_ms: sample.observed_latency_ms,
            limit_ms: spec.budget_latency_ms,
        })
    } else if sample.alloc_bytes != sample.freed_bytes {
        WorkloadStatus::Fail(ConformanceError::VramByteLeak {
            alloc_bytes: sample.alloc_bytes,
            freed_bytes: sample.freed_bytes,
        })
    } else if sample.alloc_count != sample.free_count {
        WorkloadStatus::Fail(ConformanceError::VramAllocCountMismatch {
            alloc_count: sample.alloc_count,
            free_count: sample.free_count,
        })
    } else {
        WorkloadStatus::Pass
    };

    WorkloadVerdict {
        spec,
        status,
        peak_vram_bytes: sample.peak_vram_bytes,
        observed_latency_ms: sample.observed_latency_ms,
        byte_imbalance,
        alloc_imbalance,
    }
}

#[cfg(all(test, not(loom)))]
mod tests {
    use super::*;
    use crate::catalog::FirstPartyWorkload;

    #[test]
    fn omnivoice_commercial_blocked_and_budgets_enforced() {
        let omni = FirstPartyWorkload::VoiceboxOmniVoice.spec();
        let base = WorkloadSample {
            license_mode: LicenseMode::NonCommercial,
            has_attribution: true,
            peak_vram_bytes: 1024,
            observed_latency_ms: 100,
            alloc_bytes: 4096,
            freed_bytes: 4096,
            alloc_count: 4,
            free_count: 4,
        };
        assert_eq!(evaluate_workload(omni, base).status, WorkloadStatus::Pass);
        assert_eq!(
            evaluate_workload(
                omni,
                WorkloadSample {
                    has_attribution: false,
                    ..base
                }
            )
            .status,
            WorkloadStatus::Fail(ConformanceError::MissingAttribution)
        );
        assert_eq!(
            evaluate_workload(
                omni,
                WorkloadSample {
                    license_mode: LicenseMode::Commercial,
                    ..base
                }
            )
            .status,
            WorkloadStatus::Fail(ConformanceError::LicenseBlocked)
        );
        assert_eq!(
            evaluate_workload(
                omni,
                WorkloadSample {
                    peak_vram_bytes: omni.budget_vram_bytes + 1,
                    ..base
                }
            )
            .status,
            WorkloadStatus::Fail(ConformanceError::VramBudgetExceeded {
                observed: omni.budget_vram_bytes + 1,
                limit: omni.budget_vram_bytes,
            })
        );
        assert_eq!(
            evaluate_workload(
                omni,
                WorkloadSample {
                    observed_latency_ms: omni.budget_latency_ms + 1,
                    ..base
                }
            )
            .status,
            WorkloadStatus::Fail(ConformanceError::LatencyBudgetExceeded {
                observed_ms: omni.budget_latency_ms + 1,
                limit_ms: omni.budget_latency_ms,
            })
        );
        assert_eq!(
            evaluate_workload(
                omni,
                WorkloadSample {
                    freed_bytes: 4000,
                    ..base
                }
            )
            .status,
            WorkloadStatus::Fail(ConformanceError::VramByteLeak {
                alloc_bytes: 4096,
                freed_bytes: 4000,
            })
        );
        assert_eq!(
            evaluate_workload(
                omni,
                WorkloadSample {
                    free_count: 5,
                    ..base
                }
            )
            .status,
            WorkloadStatus::Fail(ConformanceError::VramAllocCountMismatch {
                alloc_count: 4,
                free_count: 5,
            })
        );
    }
}
