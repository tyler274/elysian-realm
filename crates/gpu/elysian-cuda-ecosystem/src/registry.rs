//! Unified monotonic conformance registry and shrink-only ratchet validator.

use std::collections::BTreeMap;

use crate::EcosystemError;
use crate::backends::BackendKind;

/// Maximum number of entries tracked in a single conformance registry.
pub const MAX_REGISTRY_ENTRIES: usize = 512;

/// Domain grouping for conformance suite entries.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SuiteDomain {
    /// `NVIDIA/cuda-samples` CMake/CTest categories.
    CudaSamples,
    /// ONNX Runtime `CUDAExecutionProvider` suite.
    OnnxRuntime,
    /// PyTorch `test_cuda.py+` suite.
    PyTorch,
    /// First-party Elysian workloads.
    FirstParty,
}

impl SuiteDomain {
    /// Stable lowercase identifier used in JSON manifests.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::CudaSamples => "cuda-samples",
            Self::OnnxRuntime => "onnxruntime",
            Self::PyTorch => "pytorch",
            Self::FirstParty => "first-party",
        }
    }
}

/// Ordered conformance status of a single suite entry.
///
/// The monotonic rank ordering is `Fail (0) < Skipped (1) < Xfail (2) < Pass (3)`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SuiteStatus {
    /// Unexpected failure (lowest rank, never allowed to regress into).
    Fail,
    /// Suite skipped (for example hardware-blocked under `DAB-638`).
    Skipped,
    /// Expected failure tracked by the shrink-only ratchet ceiling.
    Xfail,
    /// Passing suite (highest rank).
    Pass,
}

impl SuiteStatus {
    /// Stable lowercase string representation.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Fail => "fail",
            Self::Skipped => "skipped",
            Self::Xfail => "xfail",
            Self::Pass => "pass",
        }
    }

    /// Parse a status string from JSON or CLI input.
    pub fn parse(name: &str) -> Result<Self, EcosystemError> {
        match name {
            "fail" => Ok(Self::Fail),
            "skipped" => Ok(Self::Skipped),
            "xfail" => Ok(Self::Xfail),
            "pass" => Ok(Self::Pass),
            _ => Err(EcosystemError::UnknownStatus {
                name: name.to_string(),
            }),
        }
    }
}

/// Maps a [`SuiteStatus`] to its monotonic integer rank (`0..=3`).
#[must_use]
pub const fn status_rank(status: SuiteStatus) -> u8 {
    match status {
        SuiteStatus::Fail => 0,
        SuiteStatus::Skipped => 1,
        SuiteStatus::Xfail => 2,
        SuiteStatus::Pass => 3,
    }
}

/// Returns true if moving from `baseline` to `observed` does not regress status rank.
#[must_use]
pub const fn is_transition_monotonic(baseline: SuiteStatus, observed: SuiteStatus) -> bool {
    status_rank(observed) >= status_rank(baseline)
}

/// Unique key identifying one conformance suite on one backend.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SuiteKey {
    /// Suite domain.
    pub domain: SuiteDomain,
    /// Unique suite identifier inside the domain.
    pub suite_id: String,
    /// Target Vulkan backend.
    pub backend: BackendKind,
}

impl SuiteKey {
    /// Construct a new [`SuiteKey`].
    #[must_use]
    pub fn new(domain: SuiteDomain, suite_id: impl Into<String>, backend: BackendKind) -> Self {
        Self {
            domain,
            suite_id: suite_id.into(),
            backend,
        }
    }
}

/// Stored record for a single suite entry.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SuiteEntry {
    /// Unique key.
    pub key: SuiteKey,
    /// Recorded status.
    pub status: SuiteStatus,
    /// Optional note or ticket reference (for example `DAB-638`).
    pub detail: String,
}

/// Aggregated status counts across a registry snapshot.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RatchetCounts {
    /// Number of passing entries.
    pub pass: usize,
    /// Number of expected-failure entries.
    pub xfail: usize,
    /// Number of unexpected-failure entries.
    pub fail: usize,
    /// Number of skipped entries.
    pub skipped: usize,
}

impl RatchetCounts {
    /// Total number of entries counted.
    #[must_use]
    pub const fn total(&self) -> usize {
        self.pass + self.xfail + self.fail + self.skipped
    }
}

/// Description of a single monotonic ratchet regression.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Regression {
    /// Key that regressed or went missing.
    pub key: SuiteKey,
    /// Baseline status.
    pub baseline: SuiteStatus,
    /// Observed status (`None` when a baseline entry was dropped).
    pub observed: Option<SuiteStatus>,
}

/// Outcome of validating an observed registry against a baseline registry.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RatchetVerdict {
    /// All per-entry regressions or missing baseline entries.
    pub regressions: Vec<Regression>,
    /// Observed status totals.
    pub counts: RatchetCounts,
    /// True when observed `xfail` exceeded baseline `max_xfail`.
    pub xfail_ceiling_exceeded: bool,
    /// True when observed `fail` exceeded baseline `max_fail`.
    pub fail_ceiling_exceeded: bool,
    /// Number of baseline entries whose status rank strictly improved.
    pub improvements: usize,
}

impl RatchetVerdict {
    /// Returns true if zero regressions occurred and ceilings held.
    #[must_use]
    pub fn is_pass(&self) -> bool {
        self.regressions.is_empty() && !self.xfail_ceiling_exceeded && !self.fail_ceiling_exceeded
    }
}

/// Shrink-only conformance registry holding suite records and failure ceilings.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConformanceRegistry {
    entries: BTreeMap<SuiteKey, SuiteEntry>,
    max_xfail: usize,
    max_fail: usize,
}

impl ConformanceRegistry {
    /// Creates an empty registry with the given shrink-only ceilings.
    #[must_use]
    pub const fn new(max_xfail: usize, max_fail: usize) -> Self {
        Self {
            entries: BTreeMap::new(),
            max_xfail,
            max_fail,
        }
    }

    /// Configured maximum allowed `xfail` count.
    #[must_use]
    pub const fn max_xfail(&self) -> usize {
        self.max_xfail
    }

    /// Configured maximum allowed `fail` count.
    #[must_use]
    pub const fn max_fail(&self) -> usize {
        self.max_fail
    }

    /// Number of entries currently stored.
    #[must_use]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Returns true when no entries are stored.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Inserts or replaces an entry, failing closed when capacity would be exceeded.
    pub fn insert(&mut self, entry: SuiteEntry) -> Result<(), EcosystemError> {
        if !self.entries.contains_key(&entry.key) && self.entries.len() >= MAX_REGISTRY_ENTRIES {
            return Err(EcosystemError::RegistryFull {
                max_entries: MAX_REGISTRY_ENTRIES,
            });
        }
        self.entries.insert(entry.key.clone(), entry);
        Ok(())
    }

    /// Looks up an entry by key.
    #[must_use]
    pub fn get(&self, key: &SuiteKey) -> Option<&SuiteEntry> {
        self.entries.get(key)
    }

    /// Counts entries by status.
    #[must_use]
    pub fn counts(&self) -> RatchetCounts {
        let mut counts = RatchetCounts::default();
        for entry in self.entries.values() {
            match entry.status {
                SuiteStatus::Pass => counts.pass += 1,
                SuiteStatus::Xfail => counts.xfail += 1,
                SuiteStatus::Fail => counts.fail += 1,
                SuiteStatus::Skipped => counts.skipped += 1,
            }
        }
        counts
    }

    /// Validates an `observed` registry against `self` as the shrink-only baseline.
    #[must_use]
    pub fn validate_observed(&self, observed: &Self) -> RatchetVerdict {
        let mut regressions = Vec::new();
        let mut improvements = 0usize;

        for (key, base_entry) in &self.entries {
            match observed.entries.get(key) {
                None => regressions.push(Regression {
                    key: key.clone(),
                    baseline: base_entry.status,
                    observed: None,
                }),
                Some(obs_entry) => {
                    if !is_transition_monotonic(base_entry.status, obs_entry.status) {
                        regressions.push(Regression {
                            key: key.clone(),
                            baseline: base_entry.status,
                            observed: Some(obs_entry.status),
                        });
                    } else if status_rank(obs_entry.status) > status_rank(base_entry.status) {
                        improvements += 1;
                    }
                }
            }
        }

        let counts = observed.counts();
        let xfail_ceiling_exceeded = counts.xfail > self.max_xfail;
        let fail_ceiling_exceeded = counts.fail > self.max_fail;

        RatchetVerdict {
            regressions,
            counts,
            xfail_ceiling_exceeded,
            fail_ceiling_exceeded,
            improvements,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_entry(id: &str, status: SuiteStatus) -> SuiteEntry {
        SuiteEntry {
            key: SuiteKey::new(SuiteDomain::CudaSamples, id, BackendKind::Lavapipe),
            status,
            detail: String::new(),
        }
    }

    #[test]
    fn transition_matrix_is_monotonic() {
        assert!(is_transition_monotonic(
            SuiteStatus::Pass,
            SuiteStatus::Pass
        ));
        assert!(is_transition_monotonic(
            SuiteStatus::Xfail,
            SuiteStatus::Pass
        ));
        assert!(is_transition_monotonic(
            SuiteStatus::Xfail,
            SuiteStatus::Xfail
        ));
        assert!(is_transition_monotonic(
            SuiteStatus::Skipped,
            SuiteStatus::Pass
        ));
        assert!(is_transition_monotonic(
            SuiteStatus::Fail,
            SuiteStatus::Xfail
        ));

        assert!(!is_transition_monotonic(
            SuiteStatus::Pass,
            SuiteStatus::Xfail
        ));
        assert!(!is_transition_monotonic(
            SuiteStatus::Pass,
            SuiteStatus::Skipped
        ));
        assert!(!is_transition_monotonic(
            SuiteStatus::Pass,
            SuiteStatus::Fail
        ));
        assert!(!is_transition_monotonic(
            SuiteStatus::Xfail,
            SuiteStatus::Skipped
        ));
        assert!(!is_transition_monotonic(
            SuiteStatus::Xfail,
            SuiteStatus::Fail
        ));
        assert!(!is_transition_monotonic(
            SuiteStatus::Skipped,
            SuiteStatus::Fail
        ));
    }

    #[test]
    fn ratchet_accepts_xfail_to_pass_improvement() {
        let mut base = ConformanceRegistry::new(1, 0);
        base.insert(sample_entry("0_Introduction/vectorAdd", SuiteStatus::Pass))
            .unwrap();
        base.insert(sample_entry("4_CUDA_Libraries/cublas", SuiteStatus::Xfail))
            .unwrap();

        let mut obs = ConformanceRegistry::new(1, 0);
        obs.insert(sample_entry("0_Introduction/vectorAdd", SuiteStatus::Pass))
            .unwrap();
        obs.insert(sample_entry("4_CUDA_Libraries/cublas", SuiteStatus::Pass))
            .unwrap();

        let verdict = base.validate_observed(&obs);
        assert!(verdict.is_pass());
        assert_eq!(verdict.improvements, 1);
        assert_eq!(verdict.counts.xfail, 0);
    }

    #[test]
    fn ratchet_rejects_regression_missing_and_ceiling_breach() {
        let mut base = ConformanceRegistry::new(1, 0);
        base.insert(sample_entry("a", SuiteStatus::Pass)).unwrap();
        base.insert(sample_entry("b", SuiteStatus::Xfail)).unwrap();

        let mut obs = ConformanceRegistry::new(1, 0);
        obs.insert(sample_entry("a", SuiteStatus::Xfail)).unwrap();
        obs.insert(sample_entry("new_xfail", SuiteStatus::Xfail))
            .unwrap();

        let verdict = base.validate_observed(&obs);
        assert!(!verdict.is_pass());
        assert_eq!(verdict.regressions.len(), 2);
        assert!(verdict.xfail_ceiling_exceeded);
    }

    #[test]
    fn status_parse_roundtrip() {
        for status in [
            SuiteStatus::Fail,
            SuiteStatus::Skipped,
            SuiteStatus::Xfail,
            SuiteStatus::Pass,
        ] {
            assert_eq!(SuiteStatus::parse(status.as_str()).unwrap(), status);
        }
        assert!(SuiteStatus::parse("unknown").is_err());
    }
}
