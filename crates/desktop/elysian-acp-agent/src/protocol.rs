//! Zed Agent Client Protocol (ACP) JSON-RPC 2.0 session lifecycle and
//! framing (`DAB-1058`, `DAB-1055`).

use crate::AcpError;

/// Supported ACP protocol version string.
pub const ACP_PROTOCOL_VERSION: &str = "1";

/// Integer tag for [`AcpSessionState::Uninitialized`].
pub const ACP_STATE_UNINITIALIZED: u8 = 0;
/// Integer tag for [`AcpSessionState::Initialized`].
pub const ACP_STATE_INITIALIZED: u8 = 1;
/// Integer tag for [`AcpSessionState::Active`].
pub const ACP_STATE_ACTIVE: u8 = 2;
/// Integer tag for [`AcpSessionState::AwaitingApproval`].
pub const ACP_STATE_AWAITING_APPROVAL: u8 = 3;
/// Integer tag for [`AcpSessionState::Cancelled`].
pub const ACP_STATE_CANCELLED: u8 = 4;
/// Integer tag for [`AcpSessionState::Closed`].
pub const ACP_STATE_CLOSED: u8 = 5;

/// ACP session lifecycle states.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum AcpSessionState {
    /// Created locally before `initialize`.
    Uninitialized = ACP_STATE_UNINITIALIZED,
    /// Handshake complete; ready for prompts or provider swaps.
    Initialized = ACP_STATE_INITIALIZED,
    /// Actively executing a prompt turn / streaming response chunks.
    Active = ACP_STATE_ACTIVE,
    /// Paused awaiting single-use HITL diff/tool approval.
    AwaitingApproval = ACP_STATE_AWAITING_APPROVAL,
    /// Current turn cancelled by voice barge-in or `session/cancel`.
    Cancelled = ACP_STATE_CANCELLED,
    /// Terminal absorbing state after `session/close` or kill-switch trip.
    Closed = ACP_STATE_CLOSED,
}

impl AcpSessionState {
    /// Returns the compact integer tag matching the formal model.
    #[must_use]
    pub const fn as_u8(self) -> u8 {
        self as u8
    }
}

/// Pure scalar ACP session transition kernel matching the Verus model.
///
/// [`ACP_STATE_CLOSED`] is strictly absorbing: once closed, no transition
/// (including self-transition) is permitted.
#[must_use]
pub const fn acp_transition_valid(from: u8, to: u8) -> bool {
    if from == ACP_STATE_CLOSED {
        return false;
    }
    matches!(
        (from, to),
        (ACP_STATE_UNINITIALIZED, ACP_STATE_INITIALIZED)
            | (ACP_STATE_UNINITIALIZED, ACP_STATE_CLOSED)
            | (ACP_STATE_INITIALIZED, ACP_STATE_ACTIVE)
            | (ACP_STATE_INITIALIZED, ACP_STATE_CLOSED)
            | (ACP_STATE_ACTIVE, ACP_STATE_INITIALIZED)
            | (ACP_STATE_ACTIVE, ACP_STATE_AWAITING_APPROVAL)
            | (ACP_STATE_ACTIVE, ACP_STATE_CANCELLED)
            | (ACP_STATE_ACTIVE, ACP_STATE_CLOSED)
            | (ACP_STATE_AWAITING_APPROVAL, ACP_STATE_ACTIVE)
            | (ACP_STATE_AWAITING_APPROVAL, ACP_STATE_CANCELLED)
            | (ACP_STATE_AWAITING_APPROVAL, ACP_STATE_CLOSED)
            | (ACP_STATE_CANCELLED, ACP_STATE_INITIALIZED)
            | (ACP_STATE_CANCELLED, ACP_STATE_CLOSED)
    )
}

/// Standard and ACP-specific JSON-RPC 2.0 error codes.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[repr(i32)]
pub enum JsonRpcErrorCode {
    /// Invalid JSON syntax.
    ParseError = -32700,
    /// Invalid JSON-RPC 2.0 request object.
    InvalidRequest = -32600,
    /// Requested method is not implemented.
    MethodNotFound = -32601,
    /// Method parameters failed validation.
    InvalidParams = -32602,
    /// Internal runtime failure.
    InternalError = -32603,
    /// Explicit HITL approval token is required before executing action.
    ApprovalRequired = -32001,
    /// Turn preempted by full-duplex voice-dictation barge-in.
    VoiceBargeIn = -32002,
    /// Permanent kill switch engaged.
    KillSwitchActive = -32003,
}

/// Parsed ACP JSON-RPC 2.0 method dispatch enum.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum AcpMethod {
    /// Handshake and protocol negotiation.
    Initialize,
    /// Create a fresh session.
    SessionNew,
    /// Begin a prompt turn.
    SessionPrompt,
    /// Cancel an active or pending turn.
    SessionCancel,
    /// Hot-swap the active LLM provider mid-thread.
    SessionSetProvider,
    /// Permanently close the session.
    SessionClose,
    /// Forward a tool invocation through the MCP registry.
    ToolsCall,
}

impl AcpMethod {
    /// Parses a JSON-RPC 2.0 `method` string fail-closed.
    pub fn parse(name: &str) -> Result<Self, AcpError> {
        match name {
            "initialize" => Ok(Self::Initialize),
            "session/new" => Ok(Self::SessionNew),
            "session/prompt" => Ok(Self::SessionPrompt),
            "session/cancel" => Ok(Self::SessionCancel),
            "session/set_provider" => Ok(Self::SessionSetProvider),
            "session/close" => Ok(Self::SessionClose),
            "tools/call" => Ok(Self::ToolsCall),
            _ => Err(AcpError::MethodNotFound),
        }
    }

    /// Canonical wire method name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Initialize => "initialize",
            Self::SessionNew => "session/new",
            Self::SessionPrompt => "session/prompt",
            Self::SessionCancel => "session/cancel",
            Self::SessionSetProvider => "session/set_provider",
            Self::SessionClose => "session/close",
            Self::ToolsCall => "tools/call",
        }
    }
}

/// State tracked for one live Zed ACP session.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AcpSession {
    /// Unique session identifier.
    pub session_id: String,
    /// Current lifecycle state.
    pub state: AcpSessionState,
    /// Active voice-interrupt turn epoch.
    pub turn_epoch: u64,
    /// Active LLM provider identifier.
    pub active_provider_id: u32,
    /// Active route generation matching [`elysian_llm_router::ActiveRouteSlot`].
    pub route_generation: u32,
    /// Next expected streaming markdown chunk sequence number.
    pub next_chunk_seq: u64,
}

impl AcpSession {
    /// Creates a new uninitialized ACP session pinned to `initial_provider_id`.
    #[must_use]
    pub fn new(session_id: impl Into<String>, initial_provider_id: u32) -> Self {
        Self {
            session_id: session_id.into(),
            state: AcpSessionState::Uninitialized,
            turn_epoch: 0,
            active_provider_id: initial_provider_id,
            route_generation: 0,
            next_chunk_seq: 0,
        }
    }

    /// Attempts a validated lifecycle transition to `target`.
    pub fn transition(&mut self, target: AcpSessionState) -> Result<(), AcpError> {
        let from = self.state.as_u8();
        let to = target.as_u8();
        if !acp_transition_valid(from, to) {
            return Err(AcpError::InvalidSessionTransition { from, to });
        }
        self.state = target;
        Ok(())
    }

    /// Negotiates the ACP handshake version.
    pub fn initialize(&mut self, protocol_version: &str) -> Result<(), AcpError> {
        if protocol_version != ACP_PROTOCOL_VERSION {
            return Err(AcpError::UnsupportedProtocolVersion);
        }
        self.transition(AcpSessionState::Initialized)
    }
}

/// Encodes a JSON-RPC 2.0 success response with escaped `result_json`.
#[must_use]
pub fn encode_jsonrpc_result(id: u64, result_json: &str) -> String {
    format!(r#"{{"jsonrpc":"2.0","id":{id},"result":{result_json}}}"#)
}

/// Encodes a JSON-RPC 2.0 error response into a single pre-sized allocation.
#[must_use]
pub fn encode_jsonrpc_error(id: u64, code: JsonRpcErrorCode, message: &str) -> String {
    use std::fmt::Write;
    let mut out = String::with_capacity(message.len() + 64);
    let _ = write!(
        out,
        r#"{{"jsonrpc":"2.0","id":{id},"error":{{"code":{},"message":""#,
        code as i32
    );
    json_escape_into(message, &mut out);
    out.push_str(r#""}}"}"#);
    out
}

/// Encodes a JSON-RPC 2.0 server notification into a single pre-sized allocation.
#[must_use]
pub fn encode_jsonrpc_notification(method: &str, params_json: &str) -> String {
    let mut out = String::with_capacity(method.len() + params_json.len() + 40);
    out.push_str(r#"{"jsonrpc":"2.0","method":""#);
    json_escape_into(method, &mut out);
    out.push_str(r#"","params":"#);
    out.push_str(params_json);
    out.push('}');
    out
}

/// Appends RFC 8259 JSON-escaped `input` into `out` using bulk slice copies
/// for unescaped spans (zero per-character UTF-8 decoding on clean text).
pub fn json_escape_into(input: &str, out: &mut String) {
    let bytes = input.as_bytes();
    let mut span_start = 0usize;
    let mut i = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        let esc = match b {
            b'"' => Some(r#"\""#),
            b'\\' => Some(r#"\\"#),
            b'\n' => Some(r#"\n"#),
            b'\r' => Some(r#"\r"#),
            b'\t' => Some(r#"\t"#),
            _ if b < 0x20 => {
                if span_start < i {
                    out.push_str(&input[span_start..i]);
                }
                const HEX: &[u8; 16] = b"0123456789abcdef";
                let buf = [
                    b'\\',
                    b'u',
                    b'0',
                    b'0',
                    HEX[(b >> 4) as usize],
                    HEX[(b & 0x0f) as usize],
                ];
                // SAFETY-FREE: all bytes in `buf` are guaranteed ASCII hex/backslash.
                if let Ok(s) = core::str::from_utf8(&buf) {
                    out.push_str(s);
                }
                span_start = i + 1;
                i += 1;
                continue;
            }
            _ => None,
        };
        if let Some(seq) = esc {
            if span_start < i {
                out.push_str(&input[span_start..i]);
            }
            out.push_str(seq);
            span_start = i + 1;
        }
        i += 1;
    }
    if span_start < bytes.len() {
        out.push_str(&input[span_start..]);
    }
}

/// Minimal RFC 8259 JSON string escaper with zero-branch fast path for clean input.
#[must_use]
pub fn json_escape(input: &str) -> String {
    let bytes = input.as_bytes();
    if !bytes.iter().any(|&b| b == b'"' || b == b'\\' || b < 0x20) {
        return input.to_owned();
    }
    let mut out = String::with_capacity(input.len() + 8);
    json_escape_into(input, &mut out);
    out
}

#[cfg(all(test, not(loom)))]
mod tests {
    use super::*;

    #[test]
    fn session_lifecycle_and_absorbing_close() {
        let mut s = AcpSession::new("sess-1", 10);
        assert_eq!(
            s.initialize("99"),
            Err(AcpError::UnsupportedProtocolVersion)
        );
        assert_eq!(s.initialize(ACP_PROTOCOL_VERSION), Ok(()));
        assert_eq!(s.transition(AcpSessionState::Active), Ok(()));
        assert_eq!(s.transition(AcpSessionState::AwaitingApproval), Ok(()));
        assert_eq!(s.transition(AcpSessionState::Cancelled), Ok(()));
        assert_eq!(s.transition(AcpSessionState::Initialized), Ok(()));
        assert_eq!(s.transition(AcpSessionState::Closed), Ok(()));
        assert_eq!(
            s.transition(AcpSessionState::Initialized),
            Err(AcpError::InvalidSessionTransition {
                from: ACP_STATE_CLOSED,
                to: ACP_STATE_INITIALIZED,
            })
        );
    }

    #[test]
    fn jsonrpc_encoding_and_method_parsing() {
        assert_eq!(
            AcpMethod::parse("session/prompt"),
            Ok(AcpMethod::SessionPrompt)
        );
        assert_eq!(
            AcpMethod::parse("unknown/method"),
            Err(AcpError::MethodNotFound)
        );
        let err = encode_jsonrpc_error(7, JsonRpcErrorCode::VoiceBargeIn, "barge \"in\"");
        assert!(err.contains(r#""code":-32002"#));
        assert!(err.contains(r#"barge \"in\""#));
        let ok = encode_jsonrpc_result(7, r#"{"ok":true}"#);
        assert_eq!(ok, r#"{"jsonrpc":"2.0","id":7,"result":{"ok":true}}"#);
        assert_eq!(
            json_escape("a\x07b\\c\"d\ne\tf\r\u{001f}é"),
            r#"a\u0007b\\c\"d\ne\tf\r\u001fé"#
        );
        let notif = encode_jsonrpc_notification("session/update", r#"{"seq":1}"#);
        assert_eq!(
            notif,
            r#"{"jsonrpc":"2.0","method":"session/update","params":{"seq":1}}"#
        );
    }
}
