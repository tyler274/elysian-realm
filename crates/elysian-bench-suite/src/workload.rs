//! Cross-workload ElyOS vs Linux 7.4 latency and throughput comparison helpers
//! using exact basis-point integer arithmetic (`10_000` bps = `100.00%`).

use crate::BenchSuiteError;

/// Exact basis-point scale factor (`10_000` = `100.00%`).
pub const BPS_SCALE: u64 = 10_000;
/// Default permitted p99 regression ceiling (`500` bps = `5.00%`).
pub const MAX_DEFAULT_REGRESSION_BPS: u64 = 500;

/// Provenance tag separating offline fixtures from live hardware measurements.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EvidenceSource {
    /// Deterministic offline synthetic fixture (never conflated with bare metal).
    SyntheticOffline,
    /// Measured directly on target bare-metal hardware.
    HardwareMeasured,
}

impl EvidenceSource {
    /// Stable lowercase JSON identifier.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::SyntheticOffline => "synthetic_offline",
            Self::HardwareMeasured => "hardware_measured",
        }
    }
}

/// Functional workload domain covered by a benchmark comparison.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WorkloadDomain {
    /// Syscall, IPC, and scheduler latency.
    KernelSyscall,
    /// Block I/O and ZFS storage throughput/latency.
    StorageZfs,
    /// `io_uring` and socket networking throughput.
    NetworkIoUring,
    /// Compute shader / GPU dispatch latency.
    GpuCompute,
    /// Compiler and linker wall-clock performance.
    LinkerBuild,
    /// User/kernel heap allocation throughput and RSS.
    AllocatorHeap,
}

impl WorkloadDomain {
    /// Stable lowercase JSON identifier.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::KernelSyscall => "kernel_syscall",
            Self::StorageZfs => "storage_zfs",
            Self::NetworkIoUring => "network_io_uring",
            Self::GpuCompute => "gpu_compute",
            Self::LinkerBuild => "linker_build",
            Self::AllocatorHeap => "allocator_heap",
        }
    }
}

/// Paired ElyOS vs Linux 7.4 latency and throughput measurement.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WorkloadComparison {
    /// Stable workload identifier.
    pub name: &'static str,
    /// Functional domain.
    pub domain: WorkloadDomain,
    /// ElyOS median latency in nanoseconds.
    pub elyos_p50_ns: u64,
    /// Linux 7.4 median latency in nanoseconds.
    pub linux_p50_ns: u64,
    /// ElyOS tail (p99) latency in nanoseconds.
    pub elyos_p99_ns: u64,
    /// Linux 7.4 tail (p99) latency in nanoseconds.
    pub linux_p99_ns: u64,
    /// ElyOS throughput in operations per second.
    pub elyos_throughput_ops: u64,
    /// Linux 7.4 throughput in operations per second.
    pub linux_throughput_ops: u64,
    /// Measurement provenance tag.
    pub evidence: EvidenceSource,
}

/// Verdict produced by [`evaluate_workload`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WorkloadVerdict {
    /// Workload identifier.
    pub name: &'static str,
    /// Functional domain.
    pub domain: WorkloadDomain,
    /// Measurement provenance tag.
    pub evidence: EvidenceSource,
    /// Signed p50 latency delta in bps (positive = slower, negative = faster).
    pub p50_delta_bps: i64,
    /// Signed p99 latency delta in bps (positive = slower, negative = faster).
    pub p99_delta_bps: i64,
    /// Throughput ratio in bps (`10_000` = parity, `> 10_000` = faster).
    pub throughput_ratio_bps: u64,
    /// True iff p99 regression stayed within the configured budget.
    pub passed: bool,
}

/// Checks whether `elyos_ns` stays within `max_regression_bps` above `linux_ns`.
///
/// Fails closed if `linux_ns == 0` or `elyos_ns == 0`. Uses exact `u64` math
/// when operands fit in `u32::MAX` and widens to `u128` otherwise.
#[must_use]
pub const fn is_within_regression_budget(
    elyos_ns: u64,
    linux_ns: u64,
    max_regression_bps: u64,
) -> bool {
    if linux_ns == 0 || elyos_ns == 0 {
        return false;
    }
    if elyos_ns <= linux_ns {
        return true;
    }
    let Some(scale_plus) = BPS_SCALE.checked_add(max_regression_bps) else {
        return false;
    };
    if elyos_ns <= u32::MAX as u64 && linux_ns <= u32::MAX as u64 && scale_plus <= u32::MAX as u64 {
        elyos_ns * BPS_SCALE <= linux_ns * scale_plus
    } else {
        (elyos_ns as u128) * (BPS_SCALE as u128) <= (linux_ns as u128) * (scale_plus as u128)
    }
}

/// Computes signed latency delta in bps: `((elyos - linux) * 10_000) / linux`.
///
/// Returns `None` when `linux_ns == 0`.
#[must_use]
pub const fn latency_regression_bps(elyos_ns: u64, linux_ns: u64) -> Option<i64> {
    if linux_ns == 0 {
        return None;
    }
    let diff = elyos_ns as i128 - linux_ns as i128;
    let scaled = diff * (BPS_SCALE as i128) / (linux_ns as i128);
    if scaled > i64::MAX as i128 {
        Some(i64::MAX)
    } else if scaled < i64::MIN as i128 {
        Some(i64::MIN)
    } else {
        Some(scaled as i64)
    }
}

/// Computes throughput ratio in bps: `(elyos_ops * 10_000) / linux_ops`.
///
/// Returns `None` when `linux_ops == 0`.
#[must_use]
pub const fn throughput_ratio_bps(elyos_ops: u64, linux_ops: u64) -> Option<u64> {
    if linux_ops == 0 {
        return None;
    }
    if elyos_ops <= u32::MAX as u64 {
        Some((elyos_ops * BPS_SCALE) / linux_ops)
    } else {
        let q = (elyos_ops as u128) * (BPS_SCALE as u128) / (linux_ops as u128);
        if q > u64::MAX as u128 {
            Some(u64::MAX)
        } else {
            Some(q as u64)
        }
    }
}

/// Evaluates a paired ElyOS vs Linux 7.4 workload comparison against a p99 ceiling.
pub fn evaluate_workload(
    sample: &WorkloadComparison,
    max_p99_regression_bps: u64,
) -> Result<WorkloadVerdict, BenchSuiteError> {
    if sample.elyos_p50_ns == 0
        || sample.linux_p50_ns == 0
        || sample.elyos_p99_ns == 0
        || sample.linux_p99_ns == 0
        || sample.linux_throughput_ops == 0
    {
        return Err(BenchSuiteError::InvalidSample {
            reason: "latency and baseline throughput must be non-zero",
        });
    }
    if sample.elyos_p99_ns < sample.elyos_p50_ns || sample.linux_p99_ns < sample.linux_p50_ns {
        return Err(BenchSuiteError::InvalidSample {
            reason: "p99 latency must be greater than or equal to p50 latency",
        });
    }

    let p50_delta_bps =
        latency_regression_bps(sample.elyos_p50_ns, sample.linux_p50_ns).unwrap_or(i64::MAX);
    let p99_delta_bps =
        latency_regression_bps(sample.elyos_p99_ns, sample.linux_p99_ns).unwrap_or(i64::MAX);
    let throughput_ratio_bps =
        throughput_ratio_bps(sample.elyos_throughput_ops, sample.linux_throughput_ops).unwrap_or(0);
    let passed = is_within_regression_budget(
        sample.elyos_p99_ns,
        sample.linux_p99_ns,
        max_p99_regression_bps,
    );

    Ok(WorkloadVerdict {
        name: sample.name,
        domain: sample.domain,
        evidence: sample.evidence,
        p50_delta_bps,
        p99_delta_bps,
        throughput_ratio_bps,
        passed,
    })
}

#[cfg(all(test, not(loom)))]
mod tests {
    use super::*;

    #[test]
    fn regression_budget_and_deltas_are_exact() {
        assert!(!is_within_regression_budget(100, 0, 500));
        assert!(!is_within_regression_budget(0, 100, 500));
        assert!(is_within_regression_budget(95, 100, 500));
        assert!(is_within_regression_budget(105, 100, 500));
        assert!(!is_within_regression_budget(106, 100, 500));
        assert_eq!(latency_regression_bps(90, 100), Some(-1000));
        assert_eq!(latency_regression_bps(110, 100), Some(1000));
        assert_eq!(throughput_ratio_bps(120, 100), Some(12_000));
    }

    #[test]
    fn evaluate_workload_rejects_inverted_percentiles() {
        let bad = WorkloadComparison {
            name: "inverted",
            domain: WorkloadDomain::KernelSyscall,
            elyos_p50_ns: 200,
            linux_p50_ns: 100,
            elyos_p99_ns: 150,
            linux_p99_ns: 150,
            elyos_throughput_ops: 1000,
            linux_throughput_ops: 1000,
            evidence: EvidenceSource::SyntheticOffline,
        };
        assert!(evaluate_workload(&bad, MAX_DEFAULT_REGRESSION_BPS).is_err());
    }
}
