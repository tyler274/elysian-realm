//! Deterministic differential latency and RSS benchmark schema
//! (`elysian-libc-bench/v1`) using checked integer basis points.

use alloc::format;
use alloc::string::String;

use crate::LibcOracleError;
use crate::matrix::{LibcProfile, WorkloadClass};

/// Schema identifier emitted by [`render_bench_json`].
pub const BENCH_SCHEMA: &str = "elysian-libc-bench/v1";
/// Basis-point unity (`10_000 == 1.00x`).
pub const BPS_UNITY: u64 = 10_000;

/// Single differential libc benchmark measurement.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LibcBenchSample {
    /// Libc profile measured.
    pub profile: LibcProfile,
    /// Workload class measured.
    pub workload: WorkloadClass,
    /// Process startup time in microseconds (`> 0`).
    pub startup_us: u64,
    /// Syscall median latency in nanoseconds.
    pub syscall_p50_ns: u64,
    /// Syscall 99th-percentile latency in nanoseconds (`>= syscall_p50_ns`).
    pub syscall_p99_ns: u64,
    /// Peak resident set size in KiB (`> 0`).
    pub peak_rss_kib: u64,
    /// Final executable size in bytes (`> 0`).
    pub binary_bytes: u64,
}

impl LibcBenchSample {
    /// Validates basic measurement sanity and quantile ordering.
    pub const fn validate(&self) -> Result<(), LibcOracleError> {
        if self.startup_us == 0
            || self.peak_rss_kib == 0
            || self.binary_bytes == 0
            || self.syscall_p99_ns < self.syscall_p50_ns
        {
            return Err(LibcOracleError::InvalidBenchSample);
        }
        Ok(())
    }
}

/// Computes `candidate_rss_kib * 10_000 / baseline_rss_kib` using checked integer math.
///
/// Returns `Ok(10_000)` when `candidate == baseline`.
pub const fn compute_ratio_bps(candidate: u64, baseline: u64) -> Result<u64, LibcOracleError> {
    if baseline == 0 {
        return Err(LibcOracleError::InvalidBenchSample);
    }
    match candidate.checked_mul(BPS_UNITY) {
        Some(scaled) => Ok(scaled / baseline),
        None => Err(LibcOracleError::ArithmeticOverflow),
    }
}

const fn workload_str(w: WorkloadClass) -> &'static str {
    match w {
        WorkloadClass::CoreCli => "core-cli",
        WorkloadClass::Initrd => "initrd",
        WorkloadClass::ZfsTooling => "zfs-tooling",
        WorkloadClass::DynamicDesktop => "dynamic-desktop",
    }
}

/// Renders validated benchmark samples into deterministic compact JSON.
pub fn render_bench_json(samples: &[LibcBenchSample]) -> Result<String, LibcOracleError> {
    let mut out = format!("{{\"schema\":\"{BENCH_SCHEMA}\",\"samples\":[");
    for (idx, s) in samples.iter().enumerate() {
        s.validate()?;
        if idx > 0 {
            out.push(',');
        }
        out.push_str(&format!(
            "{{\"profile\":\"{}\",\"workload\":\"{}\",\"startup_us\":{},\"syscall_p50_ns\":{},\"syscall_p99_ns\":{},\"peak_rss_kib\":{},\"binary_bytes\":{}}}",
            s.profile.as_str(),
            workload_str(s.workload),
            s.startup_us,
            s.syscall_p50_ns,
            s.syscall_p99_ns,
            s.peak_rss_kib,
            s.binary_bytes,
        ));
    }
    out.push_str("]}");
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ratio_and_json_render_validate_bounds() {
        let s1 = LibcBenchSample {
            profile: LibcProfile::EyraStaticZeroC,
            workload: WorkloadClass::CoreCli,
            startup_us: 120,
            syscall_p50_ns: 85,
            syscall_p99_ns: 210,
            peak_rss_kib: 512,
            binary_bytes: 262_144,
        };
        assert_eq!(compute_ratio_bps(512, 1024), Ok(5_000));
        assert_eq!(
            compute_ratio_bps(100, 0),
            Err(LibcOracleError::InvalidBenchSample)
        );
        assert_eq!(
            compute_ratio_bps(u64::MAX, 2),
            Err(LibcOracleError::ArithmeticOverflow)
        );
        let json = render_bench_json(&[s1]).unwrap();
        assert!(json.contains("\"schema\":\"elysian-libc-bench/v1\""));
        assert!(json.contains("\"profile\":\"eyra-static-zero-c\""));

        let mut bad = s1;
        bad.syscall_p99_ns = 10;
        assert_eq!(bad.validate(), Err(LibcOracleError::InvalidBenchSample));
    }
}
