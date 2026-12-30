//! Bounded telemetry event log and lock-free counters for Shadow Dogfood
//! dual-protocol runs (`DAB-1484`, `M29.4`).

#[cfg(all(test, loom))]
use loom::sync::atomic::{AtomicU64, Ordering};
#[cfg(not(all(test, loom)))]
use std::sync::atomic::{AtomicU64, Ordering};

use std::collections::VecDeque;

use crate::redact::{RedactedText, strip_secrets_and_pii};

/// Maximum retained events inside a single [`DogfoodTelemetryLog`].
pub const MAX_TELEMETRY_EVENTS: usize = 256;

/// Protocol participating in a Shadow Dogfood dual-protocol run.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProtocolKind {
    /// Authoritative Linear MCP server (`linear-mcp`).
    LinearMcp,
    /// Shadow IronTomb MCP server (`irontomb-mcp`).
    IrontombMcp,
    /// Authoritative upstream C `git` binary.
    UpstreamCgit,
    /// Shadow pure-Rust `elygit-shadow` wrapper.
    ElygitShadow,
}

/// Pure scalar helper deciding whether an outbound write is permitted.
///
/// When `shadow_mode` is `true`, outbound writes to authoritative services are
/// unconditionally denied at both policy and transport layers.
#[must_use]
pub const fn outbound_write_allowed(shadow_mode: bool, transport_enabled: bool) -> bool {
    !shadow_mode && transport_enabled
}

/// Single sanitized telemetry event with zero raw secret/PII fields.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TelemetryEvent {
    /// Source protocol.
    pub protocol: ProtocolKind,
    /// Short operation name (redacted).
    pub op: String,
    /// Observed latency in microseconds.
    pub latency_us: u64,
    /// True if the operation completed without error.
    pub success: bool,
    /// True if shadow output matched the authoritative peer.
    pub parity_ok: bool,
    /// True if the session operated in `shadow_mode`.
    pub shadow_mode: bool,
    /// Sanitized diagnostic note.
    pub note: RedactedText,
}

impl TelemetryEvent {
    /// Constructs a sanitized [`TelemetryEvent`], stripping secrets/PII from
    /// both `op` and `note`.
    #[must_use]
    pub fn sanitized(
        protocol: ProtocolKind,
        raw_op: &str,
        latency_us: u64,
        success: bool,
        parity_ok: bool,
        shadow_mode: bool,
        raw_note: &str,
    ) -> Self {
        let op = strip_secrets_and_pii(raw_op);
        let note = strip_secrets_and_pii(raw_note);
        let total_redactions = op.redactions().saturating_add(note.redactions());
        let combined_note = RedactedTextWithCount {
            note,
            total_redactions,
        };
        let _ = combined_note.total_redactions;
        Self {
            protocol,
            op: op.as_str().to_owned(),
            latency_us,
            success,
            parity_ok,
            shadow_mode,
            note: combined_note.note,
        }
    }
}

struct RedactedTextWithCount {
    note: RedactedText,
    total_redactions: u32,
}

/// Summary snapshot emitted by [`DogfoodTelemetryLog::summary`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DogfoodSummary {
    /// Retained event count.
    pub retained_events: usize,
    /// Events dropped when the ring hit [`MAX_TELEMETRY_EVENTS`].
    pub dropped_events: u64,
    /// Retained events where `parity_ok` was `false`.
    pub parity_mismatches: usize,
    /// Total redaction replacements observed in retained event notes.
    pub redactions_in_retained: u64,
    /// 50th percentile latency in microseconds across retained events.
    pub p50_latency_us: u64,
    /// 99th percentile latency in microseconds across retained events.
    pub p99_latency_us: u64,
}

/// Bounded FIFO telemetry log holding at most [`MAX_TELEMETRY_EVENTS`] entries.
#[derive(Clone, Debug, Default)]
pub struct DogfoodTelemetryLog {
    events: VecDeque<TelemetryEvent>,
    dropped_events: u64,
}

impl DogfoodTelemetryLog {
    /// Creates an empty bounded telemetry log.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            events: VecDeque::new(),
            dropped_events: 0,
        }
    }

    /// Number of currently retained events (`<= MAX_TELEMETRY_EVENTS`).
    #[must_use]
    pub fn len(&self) -> usize {
        self.events.len()
    }

    /// True if no events are currently retained.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.events.is_empty()
    }

    /// Number of events evicted due to capacity saturation.
    #[must_use]
    pub const fn dropped_events(&self) -> u64 {
        self.dropped_events
    }

    /// Returns a slice-like iterator over retained events from oldest to newest.
    pub fn iter(&self) -> impl Iterator<Item = &TelemetryEvent> {
        self.events.iter()
    }

    /// Appends one sanitized event, evicting the oldest when at capacity.
    pub fn push(&mut self, event: TelemetryEvent) {
        if self.events.len() >= MAX_TELEMETRY_EVENTS {
            let _ = self.events.pop_front();
            self.dropped_events = self.dropped_events.saturating_add(1);
        }
        self.events.push_back(event);
    }

    /// Computes summary statistics over currently retained events.
    #[must_use]
    pub fn summary(&self) -> DogfoodSummary {
        let mut latencies: Vec<u64> = self.events.iter().map(|e| e.latency_us).collect();
        latencies.sort_unstable();
        let percentile = |num: usize, den: usize| -> u64 {
            if latencies.is_empty() {
                return 0;
            }
            let idx = (latencies.len() - 1).saturating_mul(num) / den;
            latencies[idx]
        };
        let parity_mismatches = self.events.iter().filter(|e| !e.parity_ok).count();
        let redactions_in_retained: u64 = self
            .events
            .iter()
            .map(|e| u64::from(e.note.redactions()))
            .sum();
        DogfoodSummary {
            retained_events: self.events.len(),
            dropped_events: self.dropped_events,
            parity_mismatches,
            redactions_in_retained,
            p50_latency_us: percentile(50, 100),
            p99_latency_us: percentile(99, 100),
        }
    }
}

/// Snapshot returned by [`AtomicDogfoodCounters::snapshot`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DogfoodCounterSnapshot {
    /// Total recorded operations.
    pub total_events: u64,
    /// Operations where shadow output diverged from authoritative peer.
    pub parity_mismatches: u64,
    /// Outbound writes blocked because `shadow_mode` was active.
    pub outbound_blocked: u64,
    /// Total secret/PII redaction replacements applied.
    pub redactions_applied: u64,
}

/// Lock-free monotonic counters for concurrent Shadow Dogfood sessions.
pub struct AtomicDogfoodCounters {
    total_events: AtomicU64,
    parity_mismatches: AtomicU64,
    outbound_blocked: AtomicU64,
    redactions_applied: AtomicU64,
}

impl Default for AtomicDogfoodCounters {
    fn default() -> Self {
        Self::new()
    }
}

impl AtomicDogfoodCounters {
    /// Initializes all counters to zero.
    #[must_use]
    pub fn new() -> Self {
        Self {
            total_events: AtomicU64::new(0),
            parity_mismatches: AtomicU64::new(0),
            outbound_blocked: AtomicU64::new(0),
            redactions_applied: AtomicU64::new(0),
        }
    }

    /// Records one completed operation and any redactions applied.
    pub fn record_event(&self, parity_ok: bool, redactions: u64) {
        self.total_events.fetch_add(1, Ordering::AcqRel);
        if !parity_ok {
            self.parity_mismatches.fetch_add(1, Ordering::AcqRel);
        }
        if redactions > 0 {
            self.redactions_applied
                .fetch_add(redactions, Ordering::AcqRel);
        }
    }

    /// Records one outbound write blocked by `shadow_mode`.
    pub fn record_outbound_blocked(&self) {
        self.outbound_blocked.fetch_add(1, Ordering::AcqRel);
    }

    /// Reads a consistent acquire snapshot of all counters.
    #[must_use]
    pub fn snapshot(&self) -> DogfoodCounterSnapshot {
        DogfoodCounterSnapshot {
            total_events: self.total_events.load(Ordering::Acquire),
            parity_mismatches: self.parity_mismatches.load(Ordering::Acquire),
            outbound_blocked: self.outbound_blocked.load(Ordering::Acquire),
            redactions_applied: self.redactions_applied.load(Ordering::Acquire),
        }
    }
}

#[cfg(all(test, not(loom)))]
mod tests {
    use super::*;

    #[test]
    fn telemetry_log_bounds_eviction_and_summary() {
        let mut log = DogfoodTelemetryLog::new();
        for i in 0..(MAX_TELEMETRY_EVENTS + 10) {
            let ev = TelemetryEvent::sanitized(
                ProtocolKind::IrontombMcp,
                "issue.read",
                i as u64,
                true,
                i % 50 != 0,
                true,
                "token=supersecret",
            );
            assert!(!ev.note.as_str().contains("supersecret"));
            log.push(ev);
        }
        assert_eq!(log.len(), MAX_TELEMETRY_EVENTS);
        assert_eq!(log.dropped_events(), 10);
        let summary = log.summary();
        assert_eq!(summary.retained_events, MAX_TELEMETRY_EVENTS);
        assert_eq!(summary.dropped_events, 10);
        assert!(summary.redactions_in_retained >= MAX_TELEMETRY_EVENTS as u64);
        assert!(summary.p99_latency_us >= summary.p50_latency_us);
    }

    #[test]
    fn shadow_mode_blocks_outbound_even_if_transport_enabled() {
        assert!(!outbound_write_allowed(true, true));
        assert!(!outbound_write_allowed(true, false));
        assert!(!outbound_write_allowed(false, false));
        assert!(outbound_write_allowed(false, true));
    }
}
