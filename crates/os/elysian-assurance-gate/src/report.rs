//! Deterministic canonical `elyos-assurance-gate/v1` JSON report emitter
//! with strict RFC 8259 string escaping.

use alloc::string::String;
use core::fmt::Write;

use crate::cyrene::CyreneReadiness;
use crate::domains::{DomainVerdict, GateAggregation, REQUIRED_DOMAIN_COUNT, ReleaseGateDecision};

/// Canonical report schema identifier.
pub const REPORT_SCHEMA: &str = "elyos-assurance-gate/v1";

/// Canonical numeric report schema version.
pub const REPORT_SCHEMA_VERSION: u32 = 1;

/// Appends `s` escaped strictly according to RFC 8259 (without enclosing quotes).
pub fn escape_json_str(s: &str, out: &mut String) {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{08}' => out.push_str("\\b"),
            '\u{0C}' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                let b = c as u8;
                out.push_str("\\u00");
                out.push(HEX[(b >> 4) as usize] as char);
                out.push(HEX[(b & 0x0F) as usize] as char);
            }
            c => out.push(c),
        }
    }
}

fn push_json_str(out: &mut String, s: &str) {
    out.push('"');
    escape_json_str(s, out);
    out.push('"');
}

/// Renders a deterministic canonical JSON summary of the unified release gate
/// and Stage-2 headless Cyrene workstation readiness evaluation.
///
/// `release_eligible` is strictly `true` only when `agg.decision == Pass` AND
/// `cyrene == CyreneReadiness::Ready`.
#[must_use]
pub fn render_assurance_gate_json(agg: &GateAggregation, cyrene: &CyreneReadiness) -> String {
    let mut out = String::new();
    let release_eligible = agg.decision == ReleaseGateDecision::Pass && cyrene.is_ready();

    out.push('{');
    out.push_str("\"schema\":");
    push_json_str(&mut out, REPORT_SCHEMA);
    let _ = write!(out, ",\"schema_version\":{REPORT_SCHEMA_VERSION}");
    out.push_str(",\"decision\":");
    push_json_str(&mut out, agg.decision.as_str());
    let _ = write!(
        out,
        ",\"release_eligible\":{},\"required_domains\":{REQUIRED_DOMAIN_COUNT},\"passed_count\":{},\"failed_count\":{},\"hardware_blocked_count\":{},\"missing_mask\":{},\"duplicate_mask\":{},\"unbound_proof_mask\":{}",
        release_eligible,
        agg.passed_count,
        agg.failed_count,
        agg.hardware_blocked_count,
        agg.missing_mask,
        agg.duplicate_mask,
        agg.unbound_proof_mask
    );

    out.push_str(",\"cyrene_stage2\":{");
    match cyrene {
        CyreneReadiness::Ready => {
            out.push_str("\"status\":\"ready\"");
        }
        CyreneReadiness::NotReady { reason } => {
            out.push_str("\"status\":\"not_ready\",\"reason\":");
            push_json_str(&mut out, reason.as_str());
        }
        CyreneReadiness::HardwareBlocked { ticket } => {
            out.push_str("\"status\":\"hardware_blocked\",\"ticket\":");
            push_json_str(&mut out, ticket);
        }
    }
    out.push('}');

    out.push_str(",\"domains\":[");
    for (idx, entry) in agg.entries.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        out.push_str("{\"domain\":");
        push_json_str(&mut out, entry.domain.as_str());
        let _ = write!(out, ",\"proof_bound\":{}", entry.proof_bound);
        match &entry.verdict {
            DomainVerdict::Pass => {
                out.push_str(",\"verdict\":\"pass\"");
            }
            DomainVerdict::Fail { reason } => {
                out.push_str(",\"verdict\":\"fail\",\"reason\":");
                push_json_str(&mut out, reason);
            }
            DomainVerdict::HardwareBlocked { ticket } => {
                out.push_str(",\"verdict\":\"hardware_blocked\",\"ticket\":");
                push_json_str(&mut out, ticket);
            }
        }
        out.push('}');
    }
    out.push_str("]}");
    out
}

#[cfg(all(test, not(loom)))]
mod tests {
    use super::*;
    use crate::domains::{AssuranceDomain, DomainEntry, aggregate_release_gate};
    use alloc::string::ToString;
    use alloc::vec::Vec;

    #[test]
    fn json_escapes_controls_and_never_marks_hw_blocked_eligible() {
        let mut entries: Vec<DomainEntry> = AssuranceDomain::ALL
            .iter()
            .map(|&domain| DomainEntry {
                domain,
                verdict: DomainVerdict::Pass,
                proof_bound: true,
            })
            .collect();
        entries[0].verdict = DomainVerdict::Fail {
            reason: "bad\"quote\\\n\u{0001}".to_string(),
        };
        entries[1].verdict = DomainVerdict::HardwareBlocked {
            ticket: "DAB-638".to_string(),
        };
        let agg = aggregate_release_gate(&entries).unwrap();
        let json = render_assurance_gate_json(&agg, &CyreneReadiness::Ready);
        assert!(json.contains("\"schema\":\"elyos-assurance-gate/v1\""));
        assert!(json.contains("\"decision\":\"fail\""));
        assert!(json.contains("\"release_eligible\":false"));
        assert!(json.contains("bad\\\"quote\\\\\\n\\u0001"));
        assert!(json.contains("\"ticket\":\"DAB-638\""));

        let mut blocked_only: Vec<DomainEntry> = AssuranceDomain::ALL
            .iter()
            .map(|&domain| DomainEntry {
                domain,
                verdict: DomainVerdict::Pass,
                proof_bound: true,
            })
            .collect();
        blocked_only[1].verdict = DomainVerdict::HardwareBlocked {
            ticket: "DAB-638".to_string(),
        };
        let agg_b = aggregate_release_gate(&blocked_only).unwrap();
        let json_b = render_assurance_gate_json(&agg_b, &CyreneReadiness::Ready);
        assert!(json_b.contains("\"decision\":\"hardware_blocked\""));
        assert!(json_b.contains("\"release_eligible\":false"));
    }
}
