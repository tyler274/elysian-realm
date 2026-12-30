//! Dual-layer `shadow_mode` outbound write-back hard-block, echo-loop
//! suppression, and `UntrustedText` boundary validation.

use crate::ForgeAuditError;

/// Maximum accepted byte length for externally mirrored `UntrustedText` fields.
pub const MAX_UNTRUSTED_TEXT_BYTES: usize = 65_536;

/// Layer where an outbound write-back attempt is checked.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WriteLayer {
    /// Mirror/sync policy engine decision before framing a request.
    Policy,
    /// HTTP/SSH/git transport layer immediately before socket send.
    Transport,
}

/// Origin authority tag for mirrored events.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EventOrigin {
    /// Authoritative upstream (GitHub, Linear, upstream C git).
    AuthoritativeUpstream,
    /// Local IronTomb / `elygit` shadow mirror instance.
    LocalShadowMirror,
}

/// Hard-blocks any outbound write-back whenever `shadow_mode` is enabled, at
/// both [`WriteLayer::Policy`] and [`WriteLayer::Transport`].
pub const fn check_outbound_write_allowed(
    shadow_mode: bool,
    is_write_op: bool,
    _layer: WriteLayer,
) -> Result<(), ForgeAuditError> {
    if shadow_mode && is_write_op {
        return Err(ForgeAuditError::ShadowOutboundBlocked);
    }
    Ok(())
}

/// Rejects mirror echo loops: events originating from the local shadow mirror
/// or carrying an already-seen monotonic sequence ID must never be re-ingested.
pub const fn check_sync_echo_loop(
    origin: EventOrigin,
    event_seq: u64,
    last_ingested_seq: u64,
) -> Result<(), ForgeAuditError> {
    if matches!(origin, EventOrigin::LocalShadowMirror) {
        return Err(ForgeAuditError::EchoLoopDetected);
    }
    if event_seq == 0 || event_seq <= last_ingested_seq {
        return Err(ForgeAuditError::EchoLoopDetected);
    }
    Ok(())
}

/// Validates an external `UntrustedText` payload so oversized buffers, NUL
/// bytes, and raw HTML script tags are rejected before storage or display.
pub fn validate_untrusted_text(text: &str) -> Result<(), ForgeAuditError> {
    if text.len() > MAX_UNTRUSTED_TEXT_BYTES {
        return Err(ForgeAuditError::UntrustedTextRejected);
    }
    if text.as_bytes().contains(&0) {
        return Err(ForgeAuditError::UntrustedTextRejected);
    }
    // Reject literal `<script` (case-insensitive) to defend downstream viewers.
    let bytes = text.as_bytes();
    let needle = b"<script";
    if bytes.len() >= needle.len() {
        let mut i = 0;
        while i + needle.len() <= bytes.len() {
            let mut matched = true;
            let mut j = 0;
            while j < needle.len() {
                if bytes[i + j].to_ascii_lowercase() != needle[j] {
                    matched = false;
                    break;
                }
                j += 1;
            }
            if matched {
                return Err(ForgeAuditError::UntrustedTextRejected);
            }
            i += 1;
        }
    }
    Ok(())
}
