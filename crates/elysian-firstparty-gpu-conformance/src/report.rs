//! Deterministic canonical JSON conformance report emitter (zero external deps).

use std::fmt::Write;

use crate::ConformanceError;
use crate::policy::{LicenseMode, WorkloadStatus, WorkloadVerdict};

/// Schema version emitted in conformance JSON reports.
pub const REPORT_SCHEMA_VERSION: u32 = 1;

/// Escapes `input` for safe embedding inside a JSON double-quoted string.
#[must_use]
pub fn escape_json_str(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out
}

fn error_reason(err: ConformanceError) -> &'static str {
    match err {
        ConformanceError::LicenseBlocked => "license_blocked_cc_by_nc",
        ConformanceError::MissingAttribution => "missing_attribution",
        ConformanceError::VramBudgetExceeded { .. } => "vram_budget_exceeded",
        ConformanceError::LatencyBudgetExceeded { .. } => "latency_budget_exceeded",
        ConformanceError::VramByteLeak { .. } => "vram_byte_leak",
        ConformanceError::VramAllocCountMismatch { .. } => "vram_alloc_count_mismatch",
        ConformanceError::LedgerSealed => "ledger_sealed",
        ConformanceError::LedgerOverflow => "ledger_overflow",
    }
}

/// Renders a deterministic canonical JSON report sorted by workload ID.
#[must_use]
pub fn render_conformance_report_json(
    license_mode: LicenseMode,
    verdicts: &[WorkloadVerdict],
) -> String {
    let mut sorted = verdicts.to_vec();
    sorted.sort_by_key(|v| v.spec.workload);

    let pass_count = sorted
        .iter()
        .filter(|v| matches!(v.status, WorkloadStatus::Pass))
        .count();
    let fail_count = sorted.len() - pass_count;
    let all_passed = fail_count == 0;

    let mut out = String::new();
    let _ = writeln!(out, "{{");
    let _ = writeln!(out, "  \"schema_version\": {REPORT_SCHEMA_VERSION},");
    let _ = writeln!(
        out,
        "  \"license_mode\": \"{}\",",
        escape_json_str(license_mode.as_str())
    );
    let _ = writeln!(out, "  \"pass_count\": {pass_count},");
    let _ = writeln!(out, "  \"fail_count\": {fail_count},");
    let _ = writeln!(out, "  \"all_passed\": {all_passed},");
    let _ = writeln!(out, "  \"workloads\": [");
    for (idx, v) in sorted.iter().enumerate() {
        let comma = if idx + 1 < sorted.len() { "," } else { "" };
        let (status_str, reason_json) = match v.status {
            WorkloadStatus::Pass => ("pass", String::from("null")),
            WorkloadStatus::Fail(err) => (
                "fail",
                format!("\"{}\"", escape_json_str(error_reason(err))),
            ),
        };
        let _ = writeln!(
            out,
            "    {{\"id\":\"{}\",\"app\":\"{}\",\"license\":\"{}\",\"status\":\"{}\",\"reason\":{},\"peak_vram_bytes\":{},\"budget_vram_bytes\":{},\"observed_latency_ms\":{},\"budget_latency_ms\":{},\"byte_imbalance\":{},\"alloc_imbalance\":{}}}{}",
            escape_json_str(v.spec.workload.id()),
            escape_json_str(v.spec.app.as_str()),
            escape_json_str(v.spec.license.as_str()),
            status_str,
            reason_json,
            v.peak_vram_bytes,
            v.spec.budget_vram_bytes,
            v.observed_latency_ms,
            v.spec.budget_latency_ms,
            v.byte_imbalance,
            v.alloc_imbalance,
            comma
        );
    }
    let _ = writeln!(out, "  ]");
    let _ = writeln!(out, "}}");
    out
}

#[cfg(all(test, not(loom)))]
mod tests {
    use super::*;
    use crate::catalog::FirstPartyWorkload;
    use crate::policy::{WorkloadSample, evaluate_workload};

    #[test]
    fn report_json_is_deterministic_and_escapes_strings() {
        assert_eq!(escape_json_str("a\"b\\c\n"), "a\\\"b\\\\c\\n");

        let s_ok = WorkloadSample {
            license_mode: LicenseMode::NonCommercial,
            has_attribution: true,
            peak_vram_bytes: 100,
            observed_latency_ms: 50,
            alloc_bytes: 100,
            freed_bytes: 100,
            alloc_count: 1,
            free_count: 1,
        };
        let v1 = evaluate_workload(FirstPartyWorkload::LlmRouterDispatch.spec(), s_ok);
        let v2 = evaluate_workload(FirstPartyWorkload::VoiceboxOmniVoice.spec(), s_ok);
        let r_ab = render_conformance_report_json(LicenseMode::NonCommercial, &[v1, v2]);
        let r_ba = render_conformance_report_json(LicenseMode::NonCommercial, &[v2, v1]);
        assert_eq!(r_ab, r_ba);
        assert!(r_ab.contains("\"all_passed\": true"));
        assert!(r_ab.contains("\"voicebox-omnivoice\""));
        assert!(r_ab.contains("\"CC-BY-NC-4.0\""));
    }
}
