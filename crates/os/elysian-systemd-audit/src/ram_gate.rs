//! Pure-safe constrained-RAM (`128 / 256 / 512 MiB`) PID-1 budget gates for
//! comparing Elysia's pure-Rust init/systemd stack against stock `systemd 262.2`
//! (`DAB-3464`, `M55.3`).
//!
//! Provenance discipline:
//! - [`M47_ZEN5_RUST_VM_HWM_KIB`] is a **measured** cumulative in-process
//!   `VmHWM` value from `docs/benchmarks/m47-rust-systemd-vs-c-systemd.md`
//!   (not a live Stage-2 boot RSS).
//! - Per-tier PID-1 ceilings in [`CONSTRAINED_RAM_TIERS`] are **modeled**
//!   engineering budgets (12.5% of total guest RAM reserved for PID 1).
//! - Live guest Stage-2 PID-1 RSS comparisons against `systemd 262.2` are
//!   explicitly tagged [`EvidenceSource::PendingLive`].

/// Provenance class for any benchmark or budget-gate metric.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EvidenceSource {
    /// Measured directly on the Zen 5 host in an isolated run.
    MeasuredHost,
    /// Deterministic modeled engineering budget (not a live measurement).
    ModeledBudget,
    /// Live guest PID-1 measurement not yet captured.
    PendingLive,
}

/// Constrained-RAM guest memory tiers (`128`, `256`, and `512 MiB`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RamBudgetTier {
    /// `128 MiB` (`131_072 KiB`) constrained embedded/microVM tier.
    Mb128,
    /// `256 MiB` (`262_144 KiB`) small VM / container tier.
    Mb256,
    /// `512 MiB` (`524_288 KiB`) baseline CI guest tier.
    Mb512,
}

impl RamBudgetTier {
    /// Total guest RAM in KiB for this tier.
    #[must_use]
    pub const fn total_kib(self) -> u64 {
        match self {
            Self::Mb128 => 128 * 1024,
            Self::Mb256 => 256 * 1024,
            Self::Mb512 => 512 * 1024,
        }
    }

    /// Modeled PID-1 RSS ceiling in KiB (`12.5%` of total guest RAM).
    #[must_use]
    pub const fn pid1_ceiling_kib(self) -> u64 {
        self.total_kib() / 8
    }

    /// Canonical display label for reports.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Mb128 => "128MiB",
            Self::Mb256 => "256MiB",
            Self::Mb512 => "512MiB",
        }
    }
}

/// Static specification of one constrained-RAM PID-1 budget tier.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RamTierSpec {
    /// Guest RAM tier.
    pub tier: RamBudgetTier,
    /// Total guest RAM in KiB.
    pub total_kib: u64,
    /// Modeled PID-1 ceiling in KiB before headroom reserve.
    pub ceiling_kib: u64,
    /// Provenance of `ceiling_kib`.
    pub ceiling_source: EvidenceSource,
    /// Provenance of live `elysian-init` vs `systemd 262.2` RSS comparison.
    pub live_comparison_source: EvidenceSource,
}

/// Cumulative `VmHWM` (`5,980 KiB`) measured across the in-process M47 Zen 5
/// benchmark (`docs/benchmarks/m47-rust-systemd-vs-c-systemd.md`).
pub const M47_ZEN5_RUST_VM_HWM_KIB: u64 = 5_980;

/// Provenance tag for [`M47_ZEN5_RUST_VM_HWM_KIB`].
pub const M47_ZEN5_RUST_VM_HWM_SOURCE: EvidenceSource = EvidenceSource::MeasuredHost;

/// Default safety headroom percentage held back below a tier's PID-1 ceiling.
pub const DEFAULT_RESERVE_PCT: u8 = 10;

/// Reference table for the three constrained-RAM PID-1 tiers.
pub const CONSTRAINED_RAM_TIERS: [RamTierSpec; 3] = [
    RamTierSpec {
        tier: RamBudgetTier::Mb128,
        total_kib: RamBudgetTier::Mb128.total_kib(),
        ceiling_kib: RamBudgetTier::Mb128.pid1_ceiling_kib(),
        ceiling_source: EvidenceSource::ModeledBudget,
        live_comparison_source: EvidenceSource::PendingLive,
    },
    RamTierSpec {
        tier: RamBudgetTier::Mb256,
        total_kib: RamBudgetTier::Mb256.total_kib(),
        ceiling_kib: RamBudgetTier::Mb256.pid1_ceiling_kib(),
        ceiling_source: EvidenceSource::ModeledBudget,
        live_comparison_source: EvidenceSource::PendingLive,
    },
    RamTierSpec {
        tier: RamBudgetTier::Mb512,
        total_kib: RamBudgetTier::Mb512.total_kib(),
        ceiling_kib: RamBudgetTier::Mb512.pid1_ceiling_kib(),
        ceiling_source: EvidenceSource::ModeledBudget,
        live_comparison_source: EvidenceSource::PendingLive,
    },
];

/// Outcome of evaluating a PID-1 RSS reading against a constrained-RAM tier.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RamGateDecision {
    /// RSS fits within the reserve-adjusted ceiling with `headroom_kib` remaining.
    Pass {
        /// Remaining KiB below the reserve-adjusted ceiling.
        headroom_kib: u64,
    },
    /// RSS exceeds the reserve-adjusted ceiling by `excess_kib`.
    ExceedsBudget {
        /// KiB above the reserve-adjusted ceiling.
        excess_kib: u64,
    },
    /// Invalid input (`rss_kib == 0` or `reserve_pct >= 100`).
    InvalidInput,
}

/// Computes the reserve-adjusted PID-1 RSS ceiling in KiB without overflow.
#[must_use]
pub const fn effective_ceiling_kib(tier: RamBudgetTier, reserve_pct: u8) -> Option<u64> {
    if reserve_pct >= 100 {
        return None;
    }
    let keep = (100 - reserve_pct) as u64;
    Some((tier.pid1_ceiling_kib() * keep) / 100)
}

/// Evaluates whether `pid1_rss_kib` satisfies `tier` after holding back
/// `reserve_pct` percent headroom. Fails closed on zero RSS or `reserve_pct >= 100`.
#[must_use]
pub const fn evaluate_ram_budget(
    tier: RamBudgetTier,
    pid1_rss_kib: u64,
    reserve_pct: u8,
) -> RamGateDecision {
    if pid1_rss_kib == 0 {
        return RamGateDecision::InvalidInput;
    }
    let Some(limit) = effective_ceiling_kib(tier, reserve_pct) else {
        return RamGateDecision::InvalidInput;
    };
    if pid1_rss_kib <= limit {
        RamGateDecision::Pass {
            headroom_kib: limit - pid1_rss_kib,
        }
    } else {
        RamGateDecision::ExceedsBudget {
            excess_kib: pid1_rss_kib - limit,
        }
    }
}
