//! `selftests/bpf`, `libbpf`, `scx`, and `aya` conformance matrix validator.

use alloc::collections::BTreeSet;
use alloc::string::String;

/// Maximum basis points representing `100.00%` pass rate.
pub const MAX_PASS_RATE_BPS: u16 = 10_000;
/// Maximum verified instruction count allowed per classic/extended BPF program.
pub const MAX_BPF_INSNS: u32 = 1_000_000;
/// Maximum BPF stack frame depth in bytes.
pub const MAX_BPF_STACK_BYTES: u32 = 512;
/// Maximum case identifier byte length.
pub const MAX_CASE_NAME_LEN: usize = 128;

/// Ecosystem test suite origin.
#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum BpfEcosystem {
    /// Upstream Linux `tools/testing/selftests/bpf`.
    SelftestsBpf = 0,
    /// `libbpf` loader, CO-RE relocation, and ringbuf tests.
    Libbpf = 1,
    /// `sched_ext` (`scx`) scheduler framework tests.
    Scx = 2,
    /// `aya` pure-Rust eBPF loader and maps tests.
    Aya = 3,
}

/// eBPF program class covered by a conformance case.
#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum BpfProgType {
    /// Express Data Path (`BPF_PROG_TYPE_XDP`).
    Xdp = 0,
    /// Traffic Control (`BPF_PROG_TYPE_SCHED_CLS`).
    Tc = 1,
    /// Tracepoint (`BPF_PROG_TYPE_TRACEPOINT`).
    Tracepoint = 2,
    /// Kprobe (`BPF_PROG_TYPE_KPROBE`).
    Kprobe = 3,
    /// `sched_ext` (`BPF_PROG_TYPE_STRUCT_OPS`).
    SchedExt = 4,
    /// Cgroup socket buffer (`BPF_PROG_TYPE_CGROUP_SKB`).
    CgroupSkb = 5,
    /// Socket operations (`BPF_PROG_TYPE_SOCK_OPS`).
    SockOps = 6,
    /// Linux Security Module (`BPF_PROG_TYPE_LSM`).
    Lsm = 7,
}

/// Observed outcome of a conformance test case.
#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum TestOutcome {
    /// Case passed as expected.
    Pass = 0,
    /// Case failed or diverged.
    Fail = 1,
    /// Feature explicitly unsupported by the target backend.
    Unsupported = 2,
    /// Case skipped due to missing optional capability or fixture.
    Skipped = 3,
}

/// Single conformance matrix row.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConformanceEntry {
    /// Ecosystem source suite.
    pub ecosystem: BpfEcosystem,
    /// Unique case name within `ecosystem`.
    pub case_name: String,
    /// Program type under test.
    pub prog_type: BpfProgType,
    /// Instruction count (must be `1..=MAX_BPF_INSNS`).
    pub insn_count: u32,
    /// Peak stack usage in bytes (must be `<= MAX_BPF_STACK_BYTES`).
    pub stack_bytes: u32,
    /// Observed outcome.
    pub outcome: TestOutcome,
}

/// Aggregated conformance summary across one ecosystem matrix.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ConformanceSummary {
    /// Total validated entries.
    pub total: usize,
    /// Passed entries.
    pub passed: usize,
    /// Failed entries.
    pub failed: usize,
    /// Unsupported entries.
    pub unsupported: usize,
    /// Skipped entries.
    pub skipped: usize,
    /// Overall pass rate in basis points (`0..=10_000`).
    pub pass_rate_bps: u16,
}

/// Fail-closed conformance matrix validation error.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ConformanceError {
    /// Matrix contained zero entries.
    EmptyMatrix,
    /// Case name was empty, oversized, contained traversal, or control bytes.
    InvalidCaseName,
    /// Duplicate `(ecosystem, case_name)` entry.
    DuplicateCase,
    /// Instruction count was zero or exceeded [`MAX_BPF_INSNS`].
    InvalidInsnCount,
    /// Stack usage exceeded [`MAX_BPF_STACK_BYTES`].
    StackOverflow,
}

/// Computes `floor(passed * 10_000 / total)` clamped to `0..=10_000`,
/// returning `0` when `total == 0` (overflow-safe `u128` arithmetic).
#[must_use]
pub const fn pass_rate_bps(passed: usize, total: usize) -> u16 {
    if total == 0 {
        return 0;
    }
    let clamped = if passed > total { total } else { passed };
    let num = (clamped as u128) * (MAX_PASS_RATE_BPS as u128);
    let bps = num / (total as u128);
    if bps > MAX_PASS_RATE_BPS as u128 {
        MAX_PASS_RATE_BPS
    } else {
        bps as u16
    }
}

/// Returns `true` for non-empty safe case names free of control chars,
/// backslashes, duplicate slashes, and `.`/`..`/`.zfs` segments.
#[must_use]
pub fn is_valid_case_name(name: &str) -> bool {
    let bytes = name.as_bytes();
    if bytes.is_empty() || bytes.len() > MAX_CASE_NAME_LEN || bytes[0] == b'/' {
        return false;
    }
    if bytes.iter().any(|&b| b <= 0x20 || b == 0x7f || b == b'\\') {
        return false;
    }
    for seg in name.split('/') {
        if seg.is_empty() || seg == "." || seg == ".." || seg.eq_ignore_ascii_case(".zfs") {
            return false;
        }
    }
    true
}

/// Validates and aggregates a conformance matrix slice.
pub fn validate_conformance_matrix(
    entries: &[ConformanceEntry],
) -> Result<ConformanceSummary, ConformanceError> {
    if entries.is_empty() {
        return Err(ConformanceError::EmptyMatrix);
    }
    let mut seen: BTreeSet<(BpfEcosystem, &str)> = BTreeSet::new();
    let mut passed = 0usize;
    let mut failed = 0usize;
    let mut unsupported = 0usize;
    let mut skipped = 0usize;

    for entry in entries {
        if !is_valid_case_name(&entry.case_name) {
            return Err(ConformanceError::InvalidCaseName);
        }
        if !seen.insert((entry.ecosystem, entry.case_name.as_str())) {
            return Err(ConformanceError::DuplicateCase);
        }
        if entry.insn_count == 0 || entry.insn_count > MAX_BPF_INSNS {
            return Err(ConformanceError::InvalidInsnCount);
        }
        if entry.stack_bytes > MAX_BPF_STACK_BYTES {
            return Err(ConformanceError::StackOverflow);
        }
        match entry.outcome {
            TestOutcome::Pass => passed += 1,
            TestOutcome::Fail => failed += 1,
            TestOutcome::Unsupported => unsupported += 1,
            TestOutcome::Skipped => skipped += 1,
        }
    }

    let total = entries.len();
    Ok(ConformanceSummary {
        total,
        passed,
        failed,
        unsupported,
        skipped,
        pass_rate_bps: pass_rate_bps(passed, total),
    })
}
