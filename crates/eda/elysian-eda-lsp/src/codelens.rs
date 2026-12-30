//! Inline STA slack and resource utilization code lenses.

use alloc::format;
use alloc::string::String;

/// Availability status for backing analysis data.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CodeLensStatus {
    /// Backed by real computed STA/synthesis data.
    Available,
    /// Backing analysis tool or report is absent (`env_blocked`).
    EnvBlocked,
}

/// Optional integer-picosecond timing summary for a module/path.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SlackLensData {
    /// Worst Negative Slack (setup) in picoseconds.
    pub wns_ps: i64,
    /// Worst Hold Slack in picoseconds.
    pub whs_ps: i64,
    /// Whether timing meets constraints.
    pub timing_met: bool,
}

/// Resource utilization counts for a synthesized module.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ResourceUsage {
    /// Mapped LUT count.
    pub luts: u32,
    /// Mapped BRAM tile count.
    pub brams: u32,
    /// Mapped DSP slice count.
    pub dsps: u32,
}

/// Rendered inline code-lens annotation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CodeLensEntry {
    /// Zero-based line number in the HDL source.
    pub line: u32,
    /// Provenance status.
    pub status: CodeLensStatus,
    /// Formatted display text.
    pub title: String,
}

/// Emits an inline STA slack code lens, honestly labeling absent reports `env_blocked`.
#[must_use]
pub fn emit_sta_slack_lens(line: u32, data: Option<SlackLensData>) -> CodeLensEntry {
    match data {
        Some(s) => CodeLensEntry {
            line,
            status: CodeLensStatus::Available,
            title: format!(
                "STA: WNS={}ps WHS={}ps ({})",
                s.wns_ps,
                s.whs_ps,
                if s.timing_met { "MET" } else { "VIOLATED" }
            ),
        },
        None => CodeLensEntry {
            line,
            status: CodeLensStatus::EnvBlocked,
            title: String::from("STA: env_blocked (no timing report)"),
        },
    }
}

/// Emits an inline LUT/BRAM/DSP resource utilization code lens.
#[must_use]
pub fn emit_resource_lens(line: u32, usage: Option<ResourceUsage>) -> CodeLensEntry {
    match usage {
        Some(u) => CodeLensEntry {
            line,
            status: CodeLensStatus::Available,
            title: format!("Util: LUT={} BRAM={} DSP={}", u.luts, u.brams, u.dsps),
        },
        None => CodeLensEntry {
            line,
            status: CodeLensStatus::EnvBlocked,
            title: String::from("Util: env_blocked (no synthesis report)"),
        },
    }
}
