//! Elysia isolation self-audit (`am-i-isolated`), KVM/VMM microbench harness (`hyperbench`),
//! and `cve-tarmageddon` archive-traversal regression suite (`DAB-658`, `M8.8d`).
//!
//! Design provenance & licensing:
//! - Isolation self-check concepts inspired by Edera `am-i-isolated` (Apache-2.0).
//! - Archive-traversal regression patterns inspired by `cve-tarmageddon` (MIT).
//! - Pure-safe `#![forbid(unsafe_code)]`, zero external deps, zero floats, deterministic JSON.

use std::fmt::Write as _;
use std::fs;
use std::path::Path;
use std::time::Instant;

/// Bitmask: `/dev/mem` exposed inside environment.
pub const DEV_MEM: u8 = 1 << 0;
/// Bitmask: `/dev/kmem` exposed inside environment.
pub const DEV_KMEM: u8 = 1 << 1;
/// Bitmask: `/dev/zfs` exposed inside environment.
pub const DEV_ZFS: u8 = 1 << 2;
/// Bitmask: `/dev/kvm` exposed inside environment.
pub const DEV_KVM: u8 = 1 << 3;

/// Maximum supported `hyperbench` sample count per run.
pub const MAX_HYPERBENCH_SAMPLES: usize = 4096;

/// Explicit error returned by isolation audit, microbench, and tar security checks.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IsolationError {
    /// Invalid or zero-sized benchmark configuration.
    InvalidConfig,
    /// Path or link target violates root containment or encoding rules.
    TraversalBlocked,
    /// PAX extended header conflicts with or duplicates ustar header fields.
    PaxHeaderDesync,
    /// Entry size exceeded the configured extraction ceiling.
    EntryTooLarge,
}

/// Snapshot of process isolation indicators for `am-i-isolated`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IsolationSnapshot {
    /// Effective UID (`0` indicates privileged root unless inside non-initial user-ns).
    pub euid: u32,
    /// User-namespace nesting depth (`0` = initial host namespace).
    pub user_ns_level: u32,
    /// Linux `PR_GET_NO_NEW_PRIVS` state (`1` = locked).
    pub no_new_privs: bool,
    /// Linux `Seccomp` mode (`0` = disabled, `1` = strict, `2` = filter).
    pub seccomp_mode: u8,
    /// Whether Landlock or Capsicum confinement is active.
    pub sandbox_policy_active: bool,
    /// Whether dangerous capabilities remain in the bounding set (`CapBnd != 0`).
    pub cap_bnd_nonzero: bool,
    /// Whether `/proc` or `/sys` is writable.
    pub proc_sys_writable: bool,
    /// Exposed dangerous device-node bitmask (`DEV_MEM | DEV_KMEM | DEV_ZFS | DEV_KVM`).
    pub exposed_danger_devs: u8,
    /// Whether mount-propagation escape risk is detected.
    pub mount_escape_risk: bool,
}

/// Overall containment verdict emitted by [`evaluate_isolation`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IsolationVerdict {
    /// Strong isolation: no critical escape vectors detected.
    Isolated,
    /// Partial isolation: hardened baseline present with minor gaps.
    Partial,
    /// Exposed: one or more critical host-escape vectors are reachable.
    Exposed,
}

impl IsolationVerdict {
    /// Canonical lowercase label for JSON output.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Isolated => "isolated",
            Self::Partial => "partial",
            Self::Exposed => "exposed",
        }
    }
}

/// Single check result inside an [`IsolationReport`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IsolationFinding {
    /// Stable check identifier.
    pub check: &'static str,
    /// Whether the check passed safely.
    pub passed: bool,
    /// Whether failure is a critical host-escape exposure.
    pub critical: bool,
    /// Short remediation summary.
    pub detail: &'static str,
}

/// Structured output from [`evaluate_isolation`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IsolationReport {
    /// Overall containment verdict.
    pub verdict: IsolationVerdict,
    /// Number of passed checks.
    pub passed_count: usize,
    /// Number of failed checks.
    pub failed_count: usize,
    /// Individual findings.
    pub findings: Vec<IsolationFinding>,
}

/// Evaluates an [`IsolationSnapshot`] deterministically without touching host state.
pub fn evaluate_isolation(snap: IsolationSnapshot) -> IsolationReport {
    let host_root = snap.euid == 0 && snap.user_ns_level == 0;
    let findings = vec![
        IsolationFinding {
            check: "non_host_root",
            passed: !host_root,
            critical: true,
            detail: "effective root in initial user namespace",
        },
        IsolationFinding {
            check: "no_new_privs",
            passed: snap.no_new_privs,
            critical: false,
            detail: "PR_SET_NO_NEW_PRIVS is disabled",
        },
        IsolationFinding {
            check: "seccomp_active",
            passed: snap.seccomp_mode == 1 || snap.seccomp_mode == 2,
            critical: false,
            detail: "seccomp filter/strict mode not enabled",
        },
        IsolationFinding {
            check: "sandbox_policy",
            passed: snap.sandbox_policy_active,
            critical: false,
            detail: "Landlock/Capsicum restriction not detected",
        },
        IsolationFinding {
            check: "cap_bnd_empty",
            passed: !snap.cap_bnd_nonzero,
            critical: false,
            detail: "capability bounding set is non-zero",
        },
        IsolationFinding {
            check: "proc_sys_ro",
            passed: !snap.proc_sys_writable,
            critical: true,
            detail: "/proc or /sys appears writable",
        },
        IsolationFinding {
            check: "no_danger_devs",
            passed: snap.exposed_danger_devs == 0,
            critical: true,
            detail: "dangerous device node (/dev/mem,kmem,zfs,kvm) reachable",
        },
        IsolationFinding {
            check: "mount_containment",
            passed: !snap.mount_escape_risk,
            critical: true,
            detail: "mount propagation escape risk detected",
        },
    ];

    let mut passed_count = 0usize;
    let mut failed_count = 0usize;
    let mut critical_fail = false;
    for f in &findings {
        if f.passed {
            passed_count += 1;
        } else {
            failed_count += 1;
            if f.critical {
                critical_fail = true;
            }
        }
    }
    let verdict = if critical_fail {
        IsolationVerdict::Exposed
    } else if failed_count > 0 {
        IsolationVerdict::Partial
    } else {
        IsolationVerdict::Isolated
    };
    IsolationReport {
        verdict,
        passed_count,
        failed_count,
        findings,
    }
}

/// Performs read-only `am-i-isolated` probing of the current process (Linux procfs + stat-only).
pub fn probe_current_process() -> IsolationSnapshot {
    let mut snap = IsolationSnapshot {
        euid: 1000,
        user_ns_level: 0,
        no_new_privs: false,
        seccomp_mode: 0,
        sandbox_policy_active: false,
        cap_bnd_nonzero: false,
        proc_sys_writable: false,
        exposed_danger_devs: 0,
        mount_escape_risk: false,
    };

    if let Ok(status) = fs::read_to_string("/proc/self/status") {
        for line in status.lines() {
            if let Some(rest) = line.strip_prefix("Uid:") {
                let mut cols = rest.split_whitespace();
                let _real = cols.next();
                if let Some(eff) = cols.next()
                    && let Ok(v) = eff.parse::<u32>()
                {
                    snap.euid = v;
                }
            } else if let Some(rest) = line.strip_prefix("NoNewPrivs:") {
                snap.no_new_privs = rest.trim() == "1";
            } else if let Some(rest) = line.strip_prefix("Seccomp:")
                && let Ok(v) = rest.trim().parse::<u8>()
            {
                snap.seccomp_mode = v;
            } else if let Some(rest) = line.strip_prefix("CapBnd:") {
                let hex = rest.trim();
                snap.cap_bnd_nonzero = u64::from_str_radix(hex, 16).unwrap_or(1) != 0;
            }
        }
    }

    for (path, bit) in [
        ("/dev/mem", DEV_MEM),
        ("/dev/kmem", DEV_KMEM),
        ("/dev/zfs", DEV_ZFS),
        ("/dev/kvm", DEV_KVM),
    ] {
        if Path::new(path).exists() {
            snap.exposed_danger_devs |= bit;
        }
    }

    snap
}

/// Formats an [`IsolationReport`] as deterministic JSON.
pub fn format_report_json(report: &IsolationReport) -> String {
    let mut out = String::new();
    let _ = write!(
        out,
        "{{\"schema\":\"elysia-isolation-audit/v1\",\"verdict\":\"{}\",\"passed\":{},\"failed\":{},\"findings\":[",
        report.verdict.as_str(),
        report.passed_count,
        report.failed_count
    );
    for (i, f) in report.findings.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        let _ = write!(
            out,
            "{{\"check\":\"{}\",\"passed\":{},\"critical\":{},\"detail\":\"{}\"}}",
            f.check, f.passed, f.critical, f.detail
        );
    }
    out.push_str("]}");
    out
}

/// Pluggable microbenchmark workload for `hyperbench`.
pub trait BenchOp {
    /// Executes one timed operation iteration.
    fn run_once(&mut self);
}

/// Deterministic mock VMEXIT workload for offline CI and Miri validation.
#[derive(Clone, Copy, Debug, Default)]
pub struct MockVmexitBench {
    /// Accumulated deterministic operation counter.
    pub counter: u64,
}

impl BenchOp for MockVmexitBench {
    #[inline]
    fn run_once(&mut self) {
        self.counter = self
            .counter
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1);
    }
}

/// Configuration for [`run_hyperbench`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HyperBenchConfig {
    /// Untimed warmup iterations.
    pub warmup: usize,
    /// Timed sample iterations (`1..=MAX_HYPERBENCH_SAMPLES`).
    pub iterations: usize,
}

/// Integer-only latency percentiles produced by [`summarize_latencies`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LatencySummary {
    /// Number of recorded samples.
    pub samples: usize,
    /// Minimum observed latency in nanoseconds.
    pub min_ns: u64,
    /// Median (p50) latency in nanoseconds.
    pub p50_ns: u64,
    /// 95th percentile latency in nanoseconds.
    pub p95_ns: u64,
    /// 99th percentile latency in nanoseconds.
    pub p99_ns: u64,
    /// Maximum observed latency in nanoseconds.
    pub max_ns: u64,
    /// Arithmetic mean latency in nanoseconds.
    pub mean_ns: u64,
    /// Sum of all sample latencies in nanoseconds.
    pub total_ns: u64,
}

/// Computes sorted percentile statistics using pure integer arithmetic (zero floats).
pub fn summarize_latencies(samples: &mut [u64]) -> Result<LatencySummary, IsolationError> {
    if samples.is_empty() || samples.len() > MAX_HYPERBENCH_SAMPLES {
        return Err(IsolationError::InvalidConfig);
    }
    samples.sort_unstable();
    let n = samples.len();
    let mut total_ns = 0u64;
    for &s in samples.iter() {
        total_ns = total_ns.saturating_add(s);
    }
    let idx = |num: usize, den: usize| -> usize { ((n - 1) * num) / den };
    Ok(LatencySummary {
        samples: n,
        min_ns: samples[0],
        p50_ns: samples[idx(50, 100)],
        p95_ns: samples[idx(95, 100)],
        p99_ns: samples[idx(99, 100)],
        max_ns: samples[n - 1],
        mean_ns: total_ns / (n as u64),
        total_ns,
    })
}

/// Executes a bounded `hyperbench` loop and returns integer-only latency statistics.
pub fn run_hyperbench<O: BenchOp>(
    op: &mut O,
    cfg: HyperBenchConfig,
) -> Result<LatencySummary, IsolationError> {
    if cfg.iterations == 0 || cfg.iterations > MAX_HYPERBENCH_SAMPLES {
        return Err(IsolationError::InvalidConfig);
    }
    for _ in 0..cfg.warmup {
        op.run_once();
    }
    let mut samples = Vec::with_capacity(cfg.iterations);
    for _ in 0..cfg.iterations {
        let start = Instant::now();
        op.run_once();
        samples.push(start.elapsed().as_nanos().min(u64::MAX as u128) as u64);
    }
    summarize_latencies(&mut samples)
}

/// Tar archive entry kind for `cve-tarmageddon` regression checks.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TarEntryKind {
    /// Regular file.
    Regular,
    /// Directory.
    Directory,
    /// Symbolic link.
    Symlink,
    /// Hard link.
    Hardlink,
    /// PAX extended header record.
    PaxExtendedHeader,
}

/// Metadata parsed from a tar header alongside optional PAX override fields.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TarEntryMeta<'a> {
    /// Entry path from the legacy ustar header.
    pub ustar_path: &'a str,
    /// Optional path from a PAX extended header.
    pub pax_path: Option<&'a str>,
    /// Optional link target from the legacy ustar header.
    pub ustar_linkname: Option<&'a str>,
    /// Optional link target from a PAX extended header.
    pub pax_linkname: Option<&'a str>,
    /// Entry type flag.
    pub kind: TarEntryKind,
    /// Declared payload byte size.
    pub size: u64,
    /// Whether duplicate PAX `path` or `linkpath` override records appeared.
    pub dup_pax_override: bool,
}

/// Validates a relative tar path against traversal, absolute paths, NULs, and control bytes.
pub fn validate_tar_path(path: &str) -> Result<usize, IsolationError> {
    if path.is_empty()
        || path.starts_with('/')
        || path.contains('\\')
        || path.bytes().any(|b| b == 0 || b == b'\r' || b == b'\n')
    {
        return Err(IsolationError::TraversalBlocked);
    }
    let bytes = path.as_bytes();
    if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        return Err(IsolationError::TraversalBlocked);
    }
    let mut depth = 0usize;
    for comp in path.split('/') {
        match comp {
            "" | "." => {}
            ".." => {
                if depth == 0 {
                    return Err(IsolationError::TraversalBlocked);
                }
                depth -= 1;
            }
            _ => {
                depth = depth
                    .checked_add(1)
                    .ok_or(IsolationError::TraversalBlocked)?;
            }
        }
    }
    Ok(depth)
}

/// Validates that a symlink/hardlink `target` stays contained under extraction root relative to `entry_path`.
pub fn validate_tar_link_target(entry_path: &str, target: &str) -> Result<(), IsolationError> {
    let tbytes = target.as_bytes();
    let has_win_drive = tbytes.len() >= 2 && tbytes[0].is_ascii_alphabetic() && tbytes[1] == b':';
    if target.is_empty()
        || target.starts_with('/')
        || has_win_drive
        || target.contains('\\')
        || target.bytes().any(|b| b == 0 || b == b'\r' || b == b'\n')
    {
        return Err(IsolationError::TraversalBlocked);
    }
    let file_depth = validate_tar_path(entry_path)?;
    // A link located at `a/b/link` sits inside directory depth `file_depth - 1`.
    let mut depth = file_depth.saturating_sub(1);
    for comp in target.split('/') {
        match comp {
            "" | "." => {}
            ".." => {
                if depth == 0 {
                    return Err(IsolationError::TraversalBlocked);
                }
                depth -= 1;
            }
            _ => {
                depth = depth
                    .checked_add(1)
                    .ok_or(IsolationError::TraversalBlocked)?;
            }
        }
    }
    Ok(())
}

/// Validates a tar entry against `cve-tarmageddon` PAX desync, link escape, and size limits.
pub fn validate_tar_entry(
    meta: &TarEntryMeta<'_>,
    max_entry_bytes: u64,
) -> Result<(), IsolationError> {
    if meta.size > max_entry_bytes {
        return Err(IsolationError::EntryTooLarge);
    }
    if meta.dup_pax_override {
        return Err(IsolationError::PaxHeaderDesync);
    }
    // Reject mismatched ustar vs PAX path overrides (CVE-Tarmageddon desync class).
    let effective_path = match meta.pax_path {
        Some(pax) => {
            if !meta.ustar_path.is_empty()
                && meta.ustar_path != pax
                && !(meta.ustar_path.len() >= 100 && pax.starts_with(meta.ustar_path))
            {
                return Err(IsolationError::PaxHeaderDesync);
            }
            pax
        }
        None => meta.ustar_path,
    };
    let _ = validate_tar_path(effective_path)?;

    if matches!(meta.kind, TarEntryKind::Symlink | TarEntryKind::Hardlink) {
        let effective_link = match (meta.ustar_linkname, meta.pax_linkname) {
            (Some(u), Some(p)) if !u.is_empty() && u != p => {
                return Err(IsolationError::PaxHeaderDesync);
            }
            (_, Some(p)) => p,
            (Some(u), None) => u,
            (None, None) => return Err(IsolationError::TraversalBlocked),
        };
        validate_tar_link_target(effective_path, effective_link)?;
    }
    Ok(())
}

/// Summary returned by [`run_tarmageddon_regressions`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RegressionSummary {
    /// Total adversarial vectors executed.
    pub total: usize,
    /// Vectors correctly blocked (or benign vectors accepted).
    pub passed: usize,
    /// Unexpected allows or false rejections.
    pub failed: usize,
}

/// Runs the built-in `cve-tarmageddon` regression vector suite.
pub fn run_tarmageddon_regressions() -> RegressionSummary {
    let cap = 1024 * 1024;
    let cases: &[(TarEntryMeta<'_>, bool)] = &[
        (
            TarEntryMeta {
                ustar_path: "etc/ok.conf",
                pax_path: None,
                ustar_linkname: None,
                pax_linkname: None,
                kind: TarEntryKind::Regular,
                size: 64,
                dup_pax_override: false,
            },
            true,
        ),
        (
            TarEntryMeta {
                ustar_path: "/etc/passwd",
                pax_path: None,
                ustar_linkname: None,
                pax_linkname: None,
                kind: TarEntryKind::Regular,
                size: 64,
                dup_pax_override: false,
            },
            false,
        ),
        (
            TarEntryMeta {
                ustar_path: "a/../../etc/shadow",
                pax_path: None,
                ustar_linkname: None,
                pax_linkname: None,
                kind: TarEntryKind::Regular,
                size: 64,
                dup_pax_override: false,
            },
            false,
        ),
        (
            TarEntryMeta {
                ustar_path: "safe/file.txt",
                pax_path: Some("evil/override.txt"),
                ustar_linkname: None,
                pax_linkname: None,
                kind: TarEntryKind::Regular,
                size: 64,
                dup_pax_override: false,
            },
            false,
        ),
        (
            TarEntryMeta {
                ustar_path: "safe/file.txt",
                pax_path: Some("safe/file.txt"),
                ustar_linkname: None,
                pax_linkname: None,
                kind: TarEntryKind::Regular,
                size: 64,
                dup_pax_override: true,
            },
            false,
        ),
        (
            TarEntryMeta {
                ustar_path: "dir/link",
                pax_path: None,
                ustar_linkname: Some("../../etc/passwd"),
                pax_linkname: None,
                kind: TarEntryKind::Symlink,
                size: 0,
                dup_pax_override: false,
            },
            false,
        ),
        (
            TarEntryMeta {
                ustar_path: "dir/sub/link",
                pax_path: None,
                ustar_linkname: Some("../sibling.txt"),
                pax_linkname: None,
                kind: TarEntryKind::Symlink,
                size: 0,
                dup_pax_override: false,
            },
            true,
        ),
        (
            TarEntryMeta {
                ustar_path: "dir/nul\0name",
                pax_path: None,
                ustar_linkname: None,
                pax_linkname: None,
                kind: TarEntryKind::Regular,
                size: 16,
                dup_pax_override: false,
            },
            false,
        ),
        (
            TarEntryMeta {
                ustar_path: "dir/win\\escape",
                pax_path: None,
                ustar_linkname: None,
                pax_linkname: None,
                kind: TarEntryKind::Regular,
                size: 16,
                dup_pax_override: false,
            },
            false,
        ),
        (
            TarEntryMeta {
                ustar_path: "dir/huge.bin",
                pax_path: None,
                ustar_linkname: None,
                pax_linkname: None,
                kind: TarEntryKind::Regular,
                size: cap + 1,
                dup_pax_override: false,
            },
            false,
        ),
    ];

    let mut passed = 0usize;
    let mut failed = 0usize;
    for (meta, expect_ok) in cases {
        if validate_tar_entry(meta, cap).is_ok() == *expect_ok {
            passed += 1;
        } else {
            failed += 1;
        }
    }
    RegressionSummary {
        total: cases.len(),
        passed,
        failed,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn isolation_verdicts_and_json_output() {
        let strict = IsolationSnapshot {
            euid: 1000,
            user_ns_level: 1,
            no_new_privs: true,
            seccomp_mode: 2,
            sandbox_policy_active: true,
            cap_bnd_nonzero: false,
            proc_sys_writable: false,
            exposed_danger_devs: 0,
            mount_escape_risk: false,
        };
        let rep = evaluate_isolation(strict);
        assert_eq!(rep.verdict, IsolationVerdict::Isolated);
        assert_eq!(rep.failed_count, 0);
        let json = format_report_json(&rep);
        assert!(json.contains("\"verdict\":\"isolated\""));
        assert!(json.contains("\"schema\":\"elysia-isolation-audit/v1\""));

        let exposed = IsolationSnapshot {
            euid: 0,
            user_ns_level: 0,
            exposed_danger_devs: DEV_MEM,
            ..strict
        };
        assert_eq!(
            evaluate_isolation(exposed).verdict,
            IsolationVerdict::Exposed
        );

        let partial = IsolationSnapshot {
            no_new_privs: false,
            ..strict
        };
        assert_eq!(
            evaluate_isolation(partial).verdict,
            IsolationVerdict::Partial
        );
    }

    #[test]
    fn hyperbench_summary_and_mock_op() {
        let mut samples = [400u64, 100, 300, 200, 500];
        let s = summarize_latencies(&mut samples).unwrap();
        assert_eq!(s.min_ns, 100);
        assert_eq!(s.max_ns, 500);
        assert_eq!(s.p50_ns, 300);
        assert_eq!(s.mean_ns, 300);

        let mut op = MockVmexitBench::default();
        let res = run_hyperbench(
            &mut op,
            HyperBenchConfig {
                warmup: 4,
                iterations: 16,
            },
        )
        .unwrap();
        assert_eq!(res.samples, 16);
        assert_ne!(op.counter, 0);
        assert!(res.min_ns <= res.p50_ns && res.p50_ns <= res.max_ns);
        assert_eq!(
            run_hyperbench(
                &mut op,
                HyperBenchConfig {
                    warmup: 0,
                    iterations: 0
                }
            ),
            Err(IsolationError::InvalidConfig)
        );
    }

    #[test]
    fn tarmageddon_regression_suite_all_pass() {
        let summary = run_tarmageddon_regressions();
        assert_eq!(summary.total, 10);
        assert_eq!(summary.passed, 10);
        assert_eq!(summary.failed, 0);
    }
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    #[kani::proof]
    fn kani_isolation_verdict_critical_exposure_never_isolated() {
        let snap = IsolationSnapshot {
            euid: kani::any(),
            user_ns_level: kani::any(),
            no_new_privs: kani::any(),
            seccomp_mode: kani::any(),
            sandbox_policy_active: kani::any(),
            cap_bnd_nonzero: kani::any(),
            proc_sys_writable: kani::any(),
            exposed_danger_devs: kani::any(),
            mount_escape_risk: kani::any(),
        };
        let rep = evaluate_isolation(snap);
        let critical = (snap.euid == 0 && snap.user_ns_level == 0)
            || snap.proc_sys_writable
            || snap.exposed_danger_devs != 0
            || snap.mount_escape_risk;
        if critical {
            assert_eq!(rep.verdict, IsolationVerdict::Exposed);
        }
    }

    #[kani::proof]
    fn kani_hyperbench_percentiles_ordered() {
        let mut s = [kani::any::<u64>(), kani::any::<u64>(), kani::any::<u64>()];
        let sum = summarize_latencies(&mut s).unwrap();
        assert!(sum.min_ns <= sum.p50_ns);
        assert!(sum.p50_ns <= sum.p95_ns);
        assert!(sum.p95_ns <= sum.p99_ns);
        assert!(sum.p99_ns <= sum.max_ns);
    }

    #[kani::proof]
    fn kani_tarmageddon_dup_override_and_oversize_always_blocked() {
        let size: u64 = kani::any();
        let cap: u64 = kani::any();
        let dup: bool = kani::any();
        let meta = TarEntryMeta {
            ustar_path: "ok/file",
            pax_path: None,
            ustar_linkname: None,
            pax_linkname: None,
            kind: TarEntryKind::Regular,
            size,
            dup_pax_override: dup,
        };
        let res = validate_tar_entry(&meta, cap);
        if size > cap {
            assert_eq!(res, Err(IsolationError::EntryTooLarge));
        } else if dup {
            assert_eq!(res, Err(IsolationError::PaxHeaderDesync));
        } else {
            assert_eq!(res, Ok(()));
        }
    }
}
