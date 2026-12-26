//! Non-regressing conformance baseline ratchet across Vulkan ICD targets
//! (NVIDIA RTX 4090, AMD Radeon iGPU, Mesa Lavapipe).

/// Maximum permitted Vulkan ICD JSON filename length.
pub const MAX_ICD_NAME_LEN: usize = 64;

/// Target Vulkan ICD class covered by the CUDA/ZLUDA conformance matrix.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum IcdKind {
    /// NVIDIA RTX 4090 (`nvidia_icd.json`).
    NvidiaRtx4090 = 0,
    /// AMD Radeon iGPU (`radeon_icd.x86_64.json`).
    AmdRadeonIgpu = 1,
    /// Mesa Lavapipe software Vulkan ICD (`lvp_icd.x86_64.json`).
    MesaLavapipe = 2,
}

/// Execution status of one conformance suite entry.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum SuiteStatus {
    /// Suite executed and passed all cases.
    Passed = 0,
    /// External oracle binary or fixture absent in environment (`env_blocked`).
    EnvBlocked = 1,
    /// Physical GPU/driver hardware absent (`hardware_blocked`).
    HardwareBlocked = 2,
    /// One or more cases failed (blocks ratchet).
    Failed = 3,
}

/// Snapshot of pass/fail/ignored counts for one conformance suite.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SuiteSnapshot {
    /// Target status.
    pub status: SuiteStatus,
    /// Number of passed checks.
    pub passed: u32,
    /// Number of failed checks.
    pub failed: u32,
    /// Number of ignored checks.
    pub ignored: u32,
}

/// Errors reported by [`ratchet_suite_counts`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RatchetError {
    /// Current run recorded one or more failures.
    FailuresPresent,
    /// Passed test count dropped below the baseline floor.
    PassedRegressed,
    /// Ignored test count grew above the baseline ceiling.
    IgnoredIncreased,
    /// Status downgraded from `Passed` to a blocked or failed status.
    StatusRegressed,
}

/// Validates a Vulkan ICD filename strictly (no path separators, `..`, or control bytes).
#[must_use]
pub fn is_safe_icd_name(name: &str) -> bool {
    let bytes = name.as_bytes();
    if bytes.is_empty() || bytes.len() > MAX_ICD_NAME_LEN {
        return false;
    }
    if name.contains("..") {
        return false;
    }
    bytes
        .iter()
        .all(|b| b.is_ascii_alphanumeric() || *b == b'_' || *b == b'-' || *b == b'.')
}

/// Enforces non-regression of `current` relative to `baseline`.
pub const fn ratchet_suite_counts(
    baseline: SuiteSnapshot,
    current: SuiteSnapshot,
) -> Result<(), RatchetError> {
    if current.failed > 0 || matches!(current.status, SuiteStatus::Failed) {
        return Err(RatchetError::FailuresPresent);
    }
    if matches!(baseline.status, SuiteStatus::Passed)
        && !matches!(current.status, SuiteStatus::Passed)
    {
        return Err(RatchetError::StatusRegressed);
    }
    if current.passed < baseline.passed {
        return Err(RatchetError::PassedRegressed);
    }
    if current.ignored > baseline.ignored {
        return Err(RatchetError::IgnoredIncreased);
    }
    Ok(())
}
