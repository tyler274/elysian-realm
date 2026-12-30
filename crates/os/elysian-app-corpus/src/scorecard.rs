// SPDX-FileCopyrightText: Copyright 2026 Tyler Port
// SPDX-License-Identifier: MIT OR Apache-2.0

//! UX and performance scorecard aggregation and monotonic non-regression checks.

use crate::CorpusError;

/// Full pass-rate scale in basis points (`10000` = `100.00%`).
pub const FULL_PASS_BPS: u16 = 10_000;

/// Execution outcome for an external corpus invocation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CorpusRunStatus {
    /// Corpus executed and produced verified UX/perf metrics.
    Executed,
    /// External binary cache absent on this host (graceful CI skip).
    ExternalCacheAbsent,
    /// Live L1/L2 boot cutover pending (`DAB-1829`).
    PendingLiveCutover,
    /// Discrete GPU / physical silicon gate blocked (`DAB-638`).
    HardwareBlocked,
}

/// Measured UX and performance metrics for one corpus run.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct UxPerfScorecard {
    /// Cold-to-interactive launch latency in microseconds.
    pub launch_latency_us: u64,
    /// 99th-percentile frame time in microseconds.
    pub frametime_p99_us: u64,
    /// 99.9th-percentile frame time in microseconds (must be `>= frametime_p99_us`).
    pub frametime_p99_9_us: u64,
    /// Count of RT audio underruns/overruns during the run.
    pub audio_xruns: u32,
    /// Peak resident memory in MiB.
    pub peak_rss_mib: u32,
    /// Sustained I/O throughput in MiB/s.
    pub io_throughput_mib_s: u32,
    /// Wayland surface/input/clipboard pass rate in basis points (`0..=10000`).
    pub wayland_pass_bps: u16,
}

/// Aggregated summary over zero or more validated scorecards.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ScorecardSummary {
    /// Number of aggregated runs.
    pub run_count: usize,
    /// Worst (maximum) launch latency in microseconds.
    pub max_launch_us: u64,
    /// Worst (maximum) p99.9 frame time in microseconds.
    pub max_p99_9_us: u64,
    /// Total audio xruns summed with saturation.
    pub total_xruns: u32,
    /// Worst (maximum) peak RSS in MiB.
    pub max_rss_mib: u32,
    /// Minimum observed Wayland/input/clipboard pass rate in basis points.
    pub min_wayland_bps: u16,
}

/// Validate structural invariants of one scorecard.
pub const fn validate_scorecard(card: UxPerfScorecard) -> Result<(), CorpusError> {
    if card.frametime_p99_9_us < card.frametime_p99_us || card.wayland_pass_bps > FULL_PASS_BPS {
        Err(CorpusError::InvalidScorecard)
    } else {
        Ok(())
    }
}

/// Enforce monotonic non-regression against a baseline scorecard.
pub const fn check_scorecard_non_regression(
    baseline: UxPerfScorecard,
    candidate: UxPerfScorecard,
) -> Result<(), CorpusError> {
    if validate_scorecard(baseline).is_err() || validate_scorecard(candidate).is_err() {
        return Err(CorpusError::InvalidScorecard);
    }
    if candidate.launch_latency_us > baseline.launch_latency_us
        || candidate.frametime_p99_us > baseline.frametime_p99_us
        || candidate.frametime_p99_9_us > baseline.frametime_p99_9_us
        || candidate.audio_xruns > baseline.audio_xruns
        || candidate.peak_rss_mib > baseline.peak_rss_mib
        || candidate.io_throughput_mib_s < baseline.io_throughput_mib_s
        || candidate.wayland_pass_bps < baseline.wayland_pass_bps
    {
        return Err(CorpusError::ScorecardRegression);
    }
    Ok(())
}

/// Aggregate a slice of validated scorecards into worst-case summary metrics.
pub fn aggregate_scorecards(cards: &[UxPerfScorecard]) -> Result<ScorecardSummary, CorpusError> {
    if cards.is_empty() {
        return Ok(ScorecardSummary {
            run_count: 0,
            max_launch_us: 0,
            max_p99_9_us: 0,
            total_xruns: 0,
            max_rss_mib: 0,
            min_wayland_bps: FULL_PASS_BPS,
        });
    }
    let mut max_launch_us = 0u64;
    let mut max_p99_9_us = 0u64;
    let mut total_xruns = 0u32;
    let mut max_rss_mib = 0u32;
    let mut min_wayland_bps = FULL_PASS_BPS;
    for &c in cards {
        validate_scorecard(c)?;
        if c.launch_latency_us > max_launch_us {
            max_launch_us = c.launch_latency_us;
        }
        if c.frametime_p99_9_us > max_p99_9_us {
            max_p99_9_us = c.frametime_p99_9_us;
        }
        total_xruns = total_xruns.saturating_add(c.audio_xruns);
        if c.peak_rss_mib > max_rss_mib {
            max_rss_mib = c.peak_rss_mib;
        }
        if c.wayland_pass_bps < min_wayland_bps {
            min_wayland_bps = c.wayland_pass_bps;
        }
    }
    Ok(ScorecardSummary {
        run_count: cards.len(),
        max_launch_us,
        max_p99_9_us,
        total_xruns,
        max_rss_mib,
        min_wayland_bps,
    })
}

/// Determine graceful run status when external cache or hardware is unavailable.
#[must_use]
pub const fn resolve_corpus_status(
    external_cache_present: bool,
    live_cutover_ready: bool,
    requires_discrete_gpu: bool,
    discrete_gpu_opt_in: bool,
) -> CorpusRunStatus {
    if !external_cache_present {
        CorpusRunStatus::ExternalCacheAbsent
    } else if requires_discrete_gpu && !discrete_gpu_opt_in {
        CorpusRunStatus::HardwareBlocked
    } else if !live_cutover_ready {
        CorpusRunStatus::PendingLiveCutover
    } else {
        CorpusRunStatus::Executed
    }
}
