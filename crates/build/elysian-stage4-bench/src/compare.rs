//! Differential benchmark comparisons: allocators, linkers, storage, and mitigations.

use crate::schema::{EvidenceKind, PaperId};

/// Computes `(candidate - baseline) * 10_000 / baseline` in basis points.
///
/// Returns `None` when `baseline == 0` so callers never divide by zero.
#[must_use]
pub const fn delta_bps(baseline: u64, candidate: u64) -> Option<i64> {
    if baseline == 0 {
        return None;
    }
    let diff = (candidate as i128) - (baseline as i128);
    let scaled = diff.saturating_mul(10_000) / (baseline as i128);
    if scaled > i64::MAX as i128 {
        Some(i64::MAX)
    } else if scaled < i64::MIN as i128 {
        Some(i64::MIN)
    } else {
        Some(scaled as i64)
    }
}

/// Computes `candidate * 1_000 / baseline` (`1000` == parity, `1050` == `1.05x`).
#[must_use]
pub const fn ratio_milli(baseline: u64, candidate: u64) -> Option<u64> {
    if baseline == 0 {
        return None;
    }
    let wide = (candidate as u128).saturating_mul(1_000) / (baseline as u128);
    if wide > u64::MAX as u128 {
        Some(u64::MAX)
    } else {
        Some(wide as u64)
    }
}

/// Computes positive overhead in basis points for mitigation ON vs OFF latency.
///
/// Returns `None` if `off_ns == 0`. If `on_ns <= off_ns`, returns `Some(0)`.
#[must_use]
pub const fn overhead_bps(off_ns: u64, on_ns: u64) -> Option<u64> {
    if off_ns == 0 {
        return None;
    }
    if on_ns <= off_ns {
        return Some(0);
    }
    let diff = on_ns - off_ns;
    if let Some(scaled) = diff.checked_mul(10_000) {
        return Some(scaled / off_ns);
    }
    let wide = (diff as u128).saturating_mul(10_000) / (off_ns as u128);
    if wide > u64::MAX as u128 {
        Some(u64::MAX)
    } else {
        Some(wide as u64)
    }
}

/// Memory allocators compared in the allocator benchmark matrix.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum AllocatorCompetitor {
    /// Elysia's pure-Rust allocator (`ElyMalloc`).
    ElyMalloc,
    /// Upstream `mimalloc`.
    Mimalloc,
    /// `glibc` ptmalloc2.
    GlibcMalloc,
}

impl AllocatorCompetitor {
    /// Stable wire identifier.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ElyMalloc => "elymalloc",
            Self::Mimalloc => "mimalloc",
            Self::GlibcMalloc => "glibc",
        }
    }
}

/// Single row in the allocator comparison matrix.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct AllocatorRow {
    /// Allocator implementation under test.
    pub competitor: AllocatorCompetitor,
    /// Associated companion paper.
    pub paper: PaperId,
    /// Measured or synthetic allocation/free throughput (ops/sec).
    pub ops_per_sec: u64,
    /// `p99` allocation latency in nanoseconds.
    pub p99_alloc_ns: u64,
    /// Peak resident set size in KiB.
    pub rss_kib: u64,
    /// Data provenance classification.
    pub evidence: EvidenceKind,
}

/// Linkers compared in the linker benchmark matrix.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum LinkerCompetitor {
    /// Elysia's pure-Rust linker (`ElyLD`).
    ElyLd,
    /// `mold` linker.
    Mold,
    /// LLVM `lld` linker.
    Lld,
}

impl LinkerCompetitor {
    /// Stable wire identifier.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ElyLd => "elyld",
            Self::Mold => "mold",
            Self::Lld => "lld",
        }
    }
}

/// Single row in the linker comparison matrix.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct LinkerRow {
    /// Linker implementation under test.
    pub competitor: LinkerCompetitor,
    /// Associated companion paper.
    pub paper: PaperId,
    /// Wall-clock link time in milliseconds.
    pub link_time_ms: u64,
    /// Peak resident set size in MiB.
    pub peak_rss_mib: u64,
    /// Output binary size in bytes.
    pub output_bytes: u64,
    /// Data provenance classification.
    pub evidence: EvidenceKind,
}

/// NVMe ZFS storage workload profiles.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum StorageProfile {
    /// 4 KiB random reads.
    RandomRead4k,
    /// 4 KiB random writes.
    RandomWrite4k,
    /// 1 MiB sequential reads.
    SeqRead1m,
    /// 1 MiB sequential writes.
    SeqWrite1m,
    /// Checksum scrub verification pass.
    ScrubVerify,
}

impl StorageProfile {
    /// Stable wire identifier.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::RandomRead4k => "rand-read-4k",
            Self::RandomWrite4k => "rand-write-4k",
            Self::SeqRead1m => "seq-read-1m",
            Self::SeqWrite1m => "seq-write-1m",
            Self::ScrubVerify => "scrub-verify",
        }
    }
}

/// Single row comparing Linux 7.4 and Elysia NVMe ZFS workloads.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct StorageRow {
    /// Storage workload profile.
    pub profile: StorageProfile,
    /// Associated companion paper.
    pub paper: PaperId,
    /// Linux 7.4 baseline throughput (IOPS).
    pub linux_iops: u64,
    /// Elysia throughput (IOPS).
    pub elysia_iops: u64,
    /// Linux 7.4 `p99` completion latency in microseconds.
    pub linux_p99_us: u64,
    /// Elysia `p99` completion latency in microseconds.
    pub elysia_p99_us: u64,
    /// Data provenance classification.
    pub evidence: EvidenceKind,
}

/// Named system mitigation profiles compared in the ON-vs-OFF matrix.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum MitigationProfile {
    /// Maximum hardening profile (`strict`).
    Strict,
    /// Default balanced workstation/server profile (`balanced`).
    Balanced,
    /// Peak throughput profile (`performance`).
    Performance,
    /// Hard real-time deterministic profile (`rt-deterministic`).
    RtDeterministic,
}

impl MitigationProfile {
    /// Ordered list of all named mitigation profiles.
    pub const ALL: [Self; 4] = [
        Self::Strict,
        Self::Balanced,
        Self::Performance,
        Self::RtDeterministic,
    ];

    /// Stable wire identifier.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Strict => "strict",
            Self::Balanced => "balanced",
            Self::Performance => "performance",
            Self::RtDeterministic => "rt-deterministic",
        }
    }
}

/// Hardware/kernel security mitigations evaluated ON vs OFF.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum MitigationId {
    /// Spectre v2 retpoline mitigation.
    SpectreV2Retpoline,
    /// Indirect Branch Prediction Barrier on context switch.
    Ibpb,
    /// Speculative Return Stack Overflow mitigation.
    Srso,
    /// Single Thread Indirect Branch Predictors.
    Stibp,
    /// SMAP/SMEP enforcement.
    SmapSmep,
    /// KPTI or address-space isolation.
    KptiOrIsol,
    /// Kernel/userspace ASLR and PIE randomization.
    AslrPie,
    /// Control-flow integrity / shadow stack.
    CfiShadowStack,
}

impl MitigationId {
    /// Stable wire identifier.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::SpectreV2Retpoline => "spectre-v2-retpoline",
            Self::Ibpb => "ibpb",
            Self::Srso => "srso",
            Self::Stibp => "stibp",
            Self::SmapSmep => "smap-smep",
            Self::KptiOrIsol => "kpti-or-isol",
            Self::AslrPie => "aslr-pie",
            Self::CfiShadowStack => "cfi-shadow-stack",
        }
    }
}

/// ON-vs-OFF mitigation overhead measurement row.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct MitigationRow {
    /// Mitigation identifier.
    pub id: MitigationId,
    /// Associated companion paper.
    pub paper: PaperId,
    /// Latency with mitigation disabled (ns).
    pub off_ns: u64,
    /// Latency with mitigation enabled (ns).
    pub on_ns: u64,
    /// Maximum allowed overhead in basis points.
    pub budget_bps: u64,
    /// Computed overhead in basis points (`None` when `off_ns == 0`).
    pub overhead_bps: Option<u64>,
}

impl MitigationRow {
    /// Constructs a mitigation row and computes its exact integer overhead.
    #[must_use]
    pub const fn new(
        id: MitigationId,
        paper: PaperId,
        off_ns: u64,
        on_ns: u64,
        budget_bps: u64,
    ) -> Self {
        Self {
            id,
            paper,
            off_ns,
            on_ns,
            budget_bps,
            overhead_bps: overhead_bps(off_ns, on_ns),
        }
    }

    /// Fail-closed budget check: returns `false` when `off_ns == 0` or overhead exceeds `budget_bps`.
    #[must_use]
    pub const fn within_budget(&self) -> bool {
        match overhead_bps(self.off_ns, self.on_ns) {
            Some(bps) => bps <= self.budget_bps,
            None => false,
        }
    }
}
