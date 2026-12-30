//! Deterministic canonical `elyos-e2e-deploy-oracle/v1` JSON report emitter.

use elysian_agent_guardrails::DeployPhase;

use crate::stages::{OracleReport, OracleStage, OverallStatus, StageOutcome};

/// Canonical report schema identifier.
pub const REPORT_SCHEMA: &str = "elyos-e2e-deploy-oracle/v1";

/// Numeric report schema version.
pub const REPORT_SCHEMA_VERSION: u32 = 1;

/// Escapes a single ASCII byte (`< 0x80`) into a fixed buffer and returns `(buf, len)`.
///
/// Guarantees every emitted byte is printable ASCII (`>= 0x20`) and never a raw
/// unescaped quote or backslash.
#[must_use]
pub const fn escape_json_ascii_byte(b: u8) -> ([u8; 6], usize) {
    const HEX: [u8; 16] = *b"0123456789abcdef";
    match b {
        b'"' => (*b"\\\"    ", 2),
        b'\\' => (*b"\\\\    ", 2),
        b'\n' => (*b"\\n    ", 2),
        b'\r' => (*b"\\r    ", 2),
        b'\t' => (*b"\\t    ", 2),
        0x08 => (*b"\\b    ", 2),
        0x0c => (*b"\\f    ", 2),
        0x00..=0x1f => (
            [
                b'\\',
                b'u',
                b'0',
                b'0',
                HEX[(b >> 4) as usize],
                HEX[(b & 0x0f) as usize],
            ],
            6,
        ),
        _ => ([b, 0, 0, 0, 0, 0], 1),
    }
}

/// Escapes an arbitrary UTF-8 string into a JSON string body (without outer quotes).
#[must_use]
pub fn escape_json_str(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        if ch.is_ascii() {
            let (buf, len) = escape_json_ascii_byte(ch as u8);
            for &byte in &buf[..len] {
                out.push(byte as char);
            }
        } else {
            out.push(ch);
        }
    }
    out
}

const fn stage_name(stage: OracleStage) -> &'static str {
    match stage {
        OracleStage::CheckoutElygit => "checkout_elygit",
        OracleStage::ZedAcpVoice => "zed_acp_voice",
        OracleStage::GuardrailsGatedEdit => "guardrails_gated_edit",
        OracleStage::ElyldElymallocBuild => "elyld_elymalloc_build",
        OracleStage::ZfsPreSnapshot => "zfs_pre_snapshot",
        OracleStage::TransactionalDeploy => "transactional_deploy",
        OracleStage::QemuSkydiveSmoke => "qemu_skydive_smoke",
        OracleStage::FaultInjection => "fault_injection",
        OracleStage::ZfsRollbackVerify => "zfs_rollback_verify",
    }
}

const fn outcome_name(outcome: StageOutcome) -> &'static str {
    match outcome {
        StageOutcome::Passed => "pass",
        StageOutcome::Failed => "fail",
        StageOutcome::Skipped => "skipped",
        StageOutcome::RolledBack => "rolled_back",
    }
}

const fn status_name(status: OverallStatus) -> &'static str {
    match status {
        OverallStatus::Committed => "committed",
        OverallStatus::RolledBack => "rolled_back",
        OverallStatus::Failed => "failed",
    }
}

const fn deploy_phase_name(phase: DeployPhase) -> &'static str {
    match phase {
        DeployPhase::Idle => "idle",
        DeployPhase::Snapshotted => "snapshotted",
        DeployPhase::Applied => "applied",
        DeployPhase::HealthChecking => "health_checking",
        DeployPhase::Committed => "committed",
        DeployPhase::RollingBack => "rolling_back",
        DeployPhase::RolledBack => "rolled_back",
    }
}

/// Renders an [`OracleReport`] as deterministic canonical JSON matching
/// `elyos-e2e-deploy-oracle/v1`.
#[must_use]
pub fn render_oracle_report_json(report: &OracleReport) -> String {
    let mut out = String::from("{\n");
    out.push_str(&format!("  \"schema\": \"{REPORT_SCHEMA}\",\n"));
    out.push_str(&format!("  \"schema_version\": {REPORT_SCHEMA_VERSION},\n"));
    out.push_str(&format!(
        "  \"overall_status\": \"{}\",\n",
        status_name(report.overall_status)
    ));
    out.push_str(&format!(
        "  \"tx_phase\": \"{}\",\n",
        deploy_phase_name(report.tx_phase)
    ));
    out.push_str(&format!(
        "  \"pre_snapshot_id\": {},\n",
        report.pre_snapshot_id
    ));
    match report.restored_snapshot_id {
        Some(id) => out.push_str(&format!("  \"restored_snapshot_id\": {id},\n")),
        None => out.push_str("  \"restored_snapshot_id\": null,\n"),
    }
    out.push_str(&format!(
        "  \"fault_injected\": {},\n",
        report.fault_injected
    ));
    out.push_str(&format!("  \"rolled_back\": {},\n", report.rolled_back));
    out.push_str(&format!("  \"elyld_active\": {},\n", report.elyld_active));
    out.push_str(&format!(
        "  \"elymalloc_active\": {},\n",
        report.elymalloc_active
    ));
    out.push_str(&format!(
        "  \"commit_oid\": \"{}\",\n",
        escape_json_str(&report.commit_oid)
    ));
    out.push_str("  \"stages\": [\n");
    for (idx, rec) in report.stages.iter().enumerate() {
        out.push_str("    {\n");
        out.push_str(&format!("      \"index\": {},\n", rec.stage.as_u8()));
        out.push_str(&format!(
            "      \"stage\": \"{}\",\n",
            stage_name(rec.stage)
        ));
        out.push_str(&format!(
            "      \"outcome\": \"{}\",\n",
            outcome_name(rec.outcome)
        ));
        out.push_str(&format!("      \"duration_ms\": {},\n", rec.duration_ms));
        out.push_str(&format!(
            "      \"detail\": \"{}\"\n",
            escape_json_str(&rec.detail)
        ));
        if idx + 1 < report.stages.len() {
            out.push_str("    },\n");
        } else {
            out.push_str("    }\n");
        }
    }
    out.push_str("  ]\n");
    out.push_str("}\n");
    out
}
