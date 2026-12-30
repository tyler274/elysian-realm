//! Core schema types, paper identifiers, and honest evidence classification.

use crate::compare::{AllocatorRow, LinkerRow, MitigationRow, StorageRow};
use crate::histogram::{LatencyHistogram, RtLatencySummary};
use crate::pmu::{IbsOpSample, Zen5PmuSample};

/// Canonical schema version emitted in JSON reports.
pub const SCHEMA_VERSION: &str = "elysian-stage4-bench/v1";

/// Kernel/OS target compared in differential benchmarks.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum PlatformTarget {
    /// Linux 7.4 reference baseline.
    Linux74Baseline,
    /// Elysia kernel target.
    ElysiaKernel,
}

impl PlatformTarget {
    /// Stable wire identifier.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Linux74Baseline => "linux-7.4-baseline",
            Self::ElysiaKernel => "elysia-kernel",
        }
    }
}

/// Origin and verification strength of benchmark data.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum EvidenceKind {
    /// Deterministic offline fixture data used to validate pipelines and emitters.
    SyntheticOffline,
    /// Placeholder blocked on bare-metal Tier 3 hardware (`DAB-638`).
    HardwareBlocked,
    /// Captured from live bare-metal execution.
    MeasuredLive,
}

impl EvidenceKind {
    /// Stable wire identifier.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::SyntheticOffline => "synthetic-offline",
            Self::HardwareBlocked => "hardware-blocked",
            Self::MeasuredLive => "measured-live",
        }
    }

    /// Returns `true` only when the data represents real hardware measurements.
    #[must_use]
    pub const fn is_live_measured(self) -> bool {
        matches!(self, Self::MeasuredLive)
    }
}

/// Companion research paper identifiers (`P1`-`P8`).
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum PaperId {
    /// P1: TCB minimization and privilege separation.
    P1,
    /// P2: Monotonic proof-hygiene ratchets.
    P2,
    /// P3: Pure-safe copy-on-write storage (`elysia-zfs`).
    P3,
    /// P4: Firmware-assisted asymmetric scheduling and hard-RT locks.
    P4,
    /// P5: Finite-dimensional convex-hull and cut-rank pricing.
    P5,
    /// P6: Composable sovereign networking and post-quantum SSH.
    P6,
    /// P7: Memory-safe DMA-BUF peer-to-peer pipelines.
    P7,
    /// P8: Zero-SUID container sandboxes with delegated ZFS leases.
    P8,
}

impl PaperId {
    /// Ordered list of all companion papers.
    pub const ALL: [Self; 8] = [
        Self::P1,
        Self::P2,
        Self::P3,
        Self::P4,
        Self::P5,
        Self::P6,
        Self::P7,
        Self::P8,
    ];

    /// Short canonical identifier (`"P1"`..`"P8"`).
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::P1 => "P1",
            Self::P2 => "P2",
            Self::P3 => "P3",
            Self::P4 => "P4",
            Self::P5 => "P5",
            Self::P6 => "P6",
            Self::P7 => "P7",
            Self::P8 => "P8",
        }
    }

    /// Concise topic label used in Markdown tables.
    #[must_use]
    pub const fn topic(self) -> &'static str {
        match self {
            Self::P1 => "TCB minimization",
            Self::P2 => "Formal ratchets",
            Self::P3 => "Elysia-ZFS storage",
            Self::P4 => "Asym sched & hard-RT",
            Self::P5 => "ATG pricing",
            Self::P6 => "Sovereign networking",
            Self::P7 => "DMA-BUF P2P",
            Self::P8 => "Rootless OCI ZFS",
        }
    }
}

/// Errors produced by benchmark validation and analysis helpers.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum BenchError {
    /// Baseline value was zero where a ratio or percentage requires a non-zero denominator.
    ZeroBaseline,
    /// Arithmetic overflow during delta or aggregation.
    Overflow,
    /// Observed latency or counter violated a strict monotonicity invariant.
    NonMonotonic,
}

/// Fixed-size Tier 3 differential benchmark report covering all Stage 4 domains.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BenchReport {
    /// Schema version string (`SCHEMA_VERSION`).
    pub schema_version: &'static str,
    /// Deterministic seed used for offline runs (0 when live).
    pub seed: u64,
    /// Evidence honesty classification for the whole report.
    pub evidence_kind: EvidenceKind,
    /// Whether bare-metal hardware sign-off (`DAB-638`) is still pending.
    pub hardware_blocked: bool,
    /// Tracking key for deferred live hardware capture.
    pub tracking_ref: &'static str,
    /// Linux 7.4 reference Zen 5 PMU snapshot.
    pub pmu_linux: Zen5PmuSample,
    /// Elysia kernel Zen 5 PMU snapshot.
    pub pmu_elysia: Zen5PmuSample,
    /// Sampled IBS operation summary for Elysia.
    pub ibs_sample: IbsOpSample,
    /// Allocator differential rows (`ElyMalloc` vs `mimalloc` / `glibc`).
    pub allocators: [AllocatorRow; 3],
    /// Linker differential rows (`ElyLD` vs `mold` / `lld`).
    pub linkers: [LinkerRow; 3],
    /// NVMe ZFS storage workload rows.
    pub storage: [StorageRow; 5],
    /// Linux 7.4 hard-RT latency summary.
    pub rt_linux: RtLatencySummary,
    /// Elysia hard-RT latency summary.
    pub rt_elysia: RtLatencySummary,
    /// Mitigation ON-vs-OFF overhead matrix rows.
    pub mitigations: [MitigationRow; 8],
}

impl BenchReport {
    /// Returns `true` if every mitigation row stays within its overhead budget
    /// and the Elysia hard-RT summary passes its deadline check.
    #[must_use]
    pub const fn all_budgets_ok(&self) -> bool {
        let mut i = 0;
        while i < self.mitigations.len() {
            if !self.mitigations[i].within_budget() {
                return false;
            }
            i += 1;
        }
        self.rt_elysia.determinism_pass
    }
}

/// Constructs a deterministic offline synthetic report for pipeline validation.
///
/// Values are strictly synthetic placeholders tagged [`EvidenceKind::SyntheticOffline`]
/// with `hardware_blocked = true` until bare-metal Tier 3 runs execute (`DAB-638`).
#[must_use]
pub fn synthetic_offline_report(seed: u64) -> BenchReport {
    use crate::compare::{AllocatorCompetitor, LinkerCompetitor, MitigationId, StorageProfile};

    let jitter = seed % 17;

    let mut linux_hist = LatencyHistogram::new();
    let mut elysia_hist = LatencyHistogram::new();

    // Deterministic synthetic latency distribution (nanoseconds).
    let linux_samples: [u64; 10] = [
        1_200, 1_400, 1_600, 1_900, 2_200, 2_800, 4_500, 8_200, 14_500, 28_000,
    ];
    let elysia_samples: [u64; 10] = [
        950, 1_100, 1_250, 1_400, 1_650, 2_000, 3_100, 5_600, 9_200, 15_400,
    ];

    for (idx, (&l_ns, &e_ns)) in linux_samples.iter().zip(elysia_samples.iter()).enumerate() {
        let weight = match idx {
            0..=4 => 40,
            5..=6 => 20,
            7 => 8,
            8 => 2,
            _ => 1,
        };
        let mut w = 0u32;
        while w < weight {
            linux_hist.record(l_ns + jitter * 10);
            elysia_hist.record(e_ns + jitter * 5);
            w += 1;
        }
    }

    BenchReport {
        schema_version: SCHEMA_VERSION,
        seed,
        evidence_kind: EvidenceKind::SyntheticOffline,
        hardware_blocked: true,
        tracking_ref: "DAB-638",
        pmu_linux: Zen5PmuSample {
            cycles: 1_000_000_000 + jitter * 1_000,
            instructions: 2_450_000_000,
            l1d_accesses: 310_000_000,
            l1d_misses: 6_200_000,
            llc_accesses: 18_500_000,
            llc_misses: 1_480_000,
            branch_misses: 2_450_000,
        },
        pmu_elysia: Zen5PmuSample {
            cycles: 960_000_000 + jitter * 800,
            instructions: 2_448_000_000,
            l1d_accesses: 305_000_000,
            l1d_misses: 5_490_000,
            llc_accesses: 17_200_000,
            llc_misses: 1_204_000,
            branch_misses: 2_100_000,
        },
        ibs_sample: IbsOpSample {
            total_ops: 200_000,
            tagged_ops: 196_000,
            remote_dram_ops: 1_200,
            tlb_miss_ops: 840,
            max_latency_cycles: 412,
        },
        allocators: [
            AllocatorRow {
                competitor: AllocatorCompetitor::ElyMalloc,
                paper: PaperId::P5,
                ops_per_sec: 14_800_000 + jitter * 1_000,
                p99_alloc_ns: 68,
                rss_kib: 18_432,
                evidence: EvidenceKind::SyntheticOffline,
            },
            AllocatorRow {
                competitor: AllocatorCompetitor::Mimalloc,
                paper: PaperId::P5,
                ops_per_sec: 14_200_000,
                p99_alloc_ns: 74,
                rss_kib: 19_456,
                evidence: EvidenceKind::SyntheticOffline,
            },
            AllocatorRow {
                competitor: AllocatorCompetitor::GlibcMalloc,
                paper: PaperId::P5,
                ops_per_sec: 9_600_000,
                p99_alloc_ns: 132,
                rss_kib: 24_576,
                evidence: EvidenceKind::SyntheticOffline,
            },
        ],
        linkers: [
            LinkerRow {
                competitor: LinkerCompetitor::ElyLd,
                paper: PaperId::P1,
                link_time_ms: 410 + jitter,
                peak_rss_mib: 620,
                output_bytes: 14_680_064,
                evidence: EvidenceKind::SyntheticOffline,
            },
            LinkerRow {
                competitor: LinkerCompetitor::Mold,
                paper: PaperId::P1,
                link_time_ms: 395,
                peak_rss_mib: 710,
                output_bytes: 14_680_064,
                evidence: EvidenceKind::SyntheticOffline,
            },
            LinkerRow {
                competitor: LinkerCompetitor::Lld,
                paper: PaperId::P1,
                link_time_ms: 780,
                peak_rss_mib: 890,
                output_bytes: 14_712_832,
                evidence: EvidenceKind::SyntheticOffline,
            },
        ],
        storage: [
            StorageRow {
                profile: StorageProfile::RandomRead4k,
                paper: PaperId::P3,
                linux_iops: 620_000,
                elysia_iops: 598_000 + jitter * 100,
                linux_p99_us: 148,
                elysia_p99_us: 156,
                evidence: EvidenceKind::SyntheticOffline,
            },
            StorageRow {
                profile: StorageProfile::RandomWrite4k,
                paper: PaperId::P3,
                linux_iops: 310_000,
                elysia_iops: 298_000,
                linux_p99_us: 265,
                elysia_p99_us: 279,
                evidence: EvidenceKind::SyntheticOffline,
            },
            StorageRow {
                profile: StorageProfile::SeqRead1m,
                paper: PaperId::P7,
                linux_iops: 6_400,
                elysia_iops: 6_320,
                linux_p99_us: 1_900,
                elysia_p99_us: 1_940,
                evidence: EvidenceKind::SyntheticOffline,
            },
            StorageRow {
                profile: StorageProfile::SeqWrite1m,
                paper: PaperId::P7,
                linux_iops: 4_800,
                elysia_iops: 4_680,
                linux_p99_us: 2_350,
                elysia_p99_us: 2_420,
                evidence: EvidenceKind::SyntheticOffline,
            },
            StorageRow {
                profile: StorageProfile::ScrubVerify,
                paper: PaperId::P8,
                linux_iops: 5_200,
                elysia_iops: 5_100,
                linux_p99_us: 2_100,
                elysia_p99_us: 2_150,
                evidence: EvidenceKind::SyntheticOffline,
            },
        ],
        rt_linux: RtLatencySummary::from_histogram(&linux_hist, 50_000),
        rt_elysia: RtLatencySummary::from_histogram(&elysia_hist, 50_000),
        mitigations: [
            MitigationRow::new(
                MitigationId::SpectreV2Retpoline,
                PaperId::P1,
                1_000,
                1_024,
                500,
            ),
            MitigationRow::new(MitigationId::Ibpb, PaperId::P1, 1_000, 1_018, 400),
            MitigationRow::new(MitigationId::Srso, PaperId::P2, 1_000, 1_032, 600),
            MitigationRow::new(MitigationId::Stibp, PaperId::P4, 1_000, 1_015, 400),
            MitigationRow::new(MitigationId::SmapSmep, PaperId::P1, 1_000, 1_009, 250),
            MitigationRow::new(MitigationId::KptiOrIsol, PaperId::P6, 1_000, 1_042, 700),
            MitigationRow::new(MitigationId::AslrPie, PaperId::P6, 1_000, 1_006, 200),
            MitigationRow::new(MitigationId::CfiShadowStack, PaperId::P2, 1_000, 1_014, 350),
        ],
    }
}
