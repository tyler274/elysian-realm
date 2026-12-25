//! Streaming markdown chunks and diff-preview approval envelopes bound to
//! non-replayable HITL tokens (`DAB-1058`, `DAB-1055`).

use elysian_agent_guardrails::{ApprovalToken, CapSet, GuardrailError, TokenLedger};

use crate::AcpError;
use crate::protocol::{encode_jsonrpc_notification, json_escape};

/// FNV-1a 64-bit offset basis used for domain-separated action digests.
const FNV_OFFSET_BASIS: u64 = 0xcbf2_9ce4_8422_2325;
/// FNV-1a 64-bit prime multiplier.
const FNV_PRIME: u64 = 0x0000_0100_0000_01b3;

/// Computes a deterministic domain-separated 64-bit digest over a diff target,
/// unified diff body, and required capability bits.
#[must_use]
pub fn compute_diff_digest(path: &str, unified_diff: &str, required_caps: CapSet) -> u64 {
    let mut hash = FNV_OFFSET_BASIS;
    let feed = |h: &mut u64, bytes: &[u8]| {
        for &b in bytes {
            *h ^= u64::from(b);
            *h = h.wrapping_mul(FNV_PRIME);
        }
    };
    feed(&mut hash, b"elysian-acp-diff-v1\0");
    feed(&mut hash, path.as_bytes());
    feed(&mut hash, b"\0");
    feed(&mut hash, unified_diff.as_bytes());
    feed(&mut hash, &[0xff, required_caps.bits()]);
    hash
}

/// One sequenced markdown chunk streamed to the ACP client.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StreamChunk {
    /// Strictly monotonic sequence number within the session.
    pub seq: u64,
    /// Owning session identifier.
    pub session_id: String,
    /// Voice-interrupt turn epoch active when this chunk was produced.
    pub turn_epoch: u64,
    /// Markdown payload text.
    pub markdown: String,
    /// True on the terminal chunk of a turn.
    pub is_final: bool,
}

impl StreamChunk {
    /// Encodes this chunk as an ACP `session/update` JSON-RPC 2.0 notification.
    #[must_use]
    pub fn to_notification_json(&self) -> String {
        let params = format!(
            r#"{{"sessionId":"{}","seq":{},"epoch":{},"markdown":"{}","final":{}}}"#,
            json_escape(&self.session_id),
            self.seq,
            self.turn_epoch,
            json_escape(&self.markdown),
            self.is_final
        );
        encode_jsonrpc_notification("session/update", &params)
    }
}

/// Structured diff preview presented to the human reviewer before applying edits.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DiffPreview {
    /// Target relative workspace or config path.
    pub path: String,
    /// Unified diff content.
    pub unified_diff: String,
    /// Lines added in the preview.
    pub added_lines: u32,
    /// Lines removed in the preview.
    pub removed_lines: u32,
    /// Precomputed digest verified independently during approval consumption.
    pub action_digest: u64,
}

impl DiffPreview {
    /// Builds a [`DiffPreview`] computing line counts and the canonical digest.
    #[must_use]
    pub fn new(
        path: impl Into<String>,
        unified_diff: impl Into<String>,
        required_caps: CapSet,
    ) -> Self {
        let path = path.into();
        let unified_diff = unified_diff.into();
        let mut added = 0u32;
        let mut removed = 0u32;
        for line in unified_diff.lines() {
            if line.starts_with('+') && !line.starts_with("+++") {
                added = added.saturating_add(1);
            } else if line.starts_with('-') && !line.starts_with("---") {
                removed = removed.saturating_add(1);
            }
        }
        let action_digest = compute_diff_digest(&path, &unified_diff, required_caps);
        Self {
            path,
            unified_diff,
            added_lines: added,
            removed_lines: removed,
            action_digest,
        }
    }
}

/// Diff-preview approval envelope bound to a single-use HITL token.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ApprovalEnvelope {
    /// Unique envelope identifier.
    pub envelope_id: u64,
    /// Owning session identifier.
    pub session_id: String,
    /// Diff preview requiring authorization.
    pub diff: DiffPreview,
    /// Capability bits required to execute this edit.
    pub required_caps: CapSet,
    /// Optional non-replayable HITL approval token supplied by the client.
    pub token: Option<ApprovalToken>,
}

/// Verifies capabilities and consumes the HITL token against the recomputed
/// diff digest (never trusting `envelope.diff.action_digest` alone).
pub fn verify_and_consume_approval(
    envelope: &ApprovalEnvelope,
    ledger: &mut TokenLedger,
    granted_caps: CapSet,
    now_tick: u64,
) -> Result<u64, AcpError> {
    if !granted_caps.contains(envelope.required_caps) {
        let missing_bits = envelope.required_caps.bits() & !granted_caps.bits();
        return Err(GuardrailError::MissingCapability { missing_bits }.into());
    }
    let recomputed = compute_diff_digest(
        &envelope.diff.path,
        &envelope.diff.unified_diff,
        envelope.required_caps,
    );
    if recomputed != envelope.diff.action_digest {
        return Err(GuardrailError::TokenMismatch.into());
    }
    let token = envelope.token.ok_or(GuardrailError::HitlApprovalRequired)?;
    ledger.consume(token, recomputed, envelope.required_caps, now_tick)?;
    Ok(recomputed)
}

#[cfg(all(test, not(loom)))]
mod tests {
    use super::*;
    use elysian_agent_guardrails::capability::Capability;

    #[test]
    fn diff_approval_blocks_replay_tamper_and_missing_token() {
        let caps = CapSet::singleton(Capability::SystemConfig);
        let diff = DiffPreview::new("flake.nix", "--- a\n+++ b\n-old\n+new\n", caps);
        assert_eq!(diff.added_lines, 1);
        assert_eq!(diff.removed_lines, 1);

        let mut ledger = TokenLedger::new();
        let tok = ApprovalToken {
            token_id: 7,
            action_digest: diff.action_digest,
            approved_caps: caps,
            expires_at_tick: 50,
        };

        let mut env = ApprovalEnvelope {
            envelope_id: 1,
            session_id: "sess-1".to_owned(),
            diff: diff.clone(),
            required_caps: caps,
            token: None,
        };
        assert_eq!(
            verify_and_consume_approval(&env, &mut ledger, caps, 10),
            Err(AcpError::Guardrail(GuardrailError::HitlApprovalRequired))
        );

        env.token = Some(tok);
        assert_eq!(
            verify_and_consume_approval(&env, &mut ledger, CapSet::EMPTY, 10),
            Err(AcpError::Guardrail(GuardrailError::MissingCapability {
                missing_bits: caps.bits()
            }))
        );

        // Tamper diff body while leaving stored digest untouched.
        let mut tampered = env.clone();
        tampered.diff.unified_diff = "+malicious\n".to_owned();
        assert_eq!(
            verify_and_consume_approval(&tampered, &mut ledger, caps, 10),
            Err(AcpError::Guardrail(GuardrailError::TokenMismatch))
        );

        // Valid consumption succeeds once, replay fails closed.
        assert_eq!(
            verify_and_consume_approval(&env, &mut ledger, caps, 10),
            Ok(diff.action_digest)
        );
        assert_eq!(
            verify_and_consume_approval(&env, &mut ledger, caps, 10),
            Err(AcpError::Guardrail(GuardrailError::TokenReplayed))
        );
    }

    #[test]
    fn stream_chunk_formats_valid_notification() {
        let chunk = StreamChunk {
            seq: 3,
            session_id: "sess-1".to_owned(),
            turn_epoch: 1,
            markdown: "hello\nworld".to_owned(),
            is_final: false,
        };
        let wire = chunk.to_notification_json();
        assert!(wire.contains(r#""method":"session/update""#));
        assert!(wire.contains(r#""seq":3"#));
        assert!(wire.contains(r#"hello\nworld"#));
    }
}
