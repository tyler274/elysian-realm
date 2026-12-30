//! Native Zed-compatible Debug Adapter Protocol (DAP) `Content-Length` frame
//! codec and strict iterative request parser (`DAB-1451`).

use alloc::format;
use alloc::string::{String, ToString};

/// Maximum permitted DAP JSON payload size in bytes (16 KiB).
pub const MAX_DAP_FRAME_BYTES: usize = 16_384;

/// Supported DAP request command verbs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DapCommand {
    /// `initialize` handshake.
    Initialize,
    /// `attach` to an existing FPGA/CoreSight debug session.
    Attach,
    /// `pause` (clean clock halt).
    Pause,
    /// `continue` (resume clock).
    Continue,
    /// `next` (single glitch-free clock step).
    Next,
    /// `setBreakpoints`.
    SetBreakpoints,
    /// `threads`.
    Threads,
    /// `variables`.
    Variables,
    /// `disconnect`.
    Disconnect,
}

/// Parsed DAP request envelope.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DapRequest {
    /// Monotonic request sequence number (`seq`).
    pub seq: u64,
    /// Recognized command verb.
    pub command: DapCommand,
}

/// Errors produced by DAP framing or request parsing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DapError {
    /// Missing or malformed `Content-Length` header or CRLF separator.
    MalformedHeader,
    /// Declared payload length is zero or exceeds [`MAX_DAP_FRAME_BYTES`].
    FrameTooLarge,
    /// Frame buffer does not contain the full declared payload yet.
    IncompleteFrame,
    /// Payload contains invalid UTF-8 or disallowed control bytes.
    InvalidPayload,
    /// Request JSON lacks a valid `seq` or recognized `command`.
    UnsupportedCommand,
}

/// Encodes a JSON payload into a bounded `Content-Length: N\r\n\r\n<json>` DAP frame.
pub fn encode_dap_frame(json: &str) -> Result<String, DapError> {
    if json.is_empty() || json.len() > MAX_DAP_FRAME_BYTES {
        return Err(DapError::FrameTooLarge);
    }
    if json
        .bytes()
        .any(|b| b < 0x20 && b != b'\n' && b != b'\r' && b != b'\t')
    {
        return Err(DapError::InvalidPayload);
    }
    Ok(format!("Content-Length: {}\r\n\r\n{json}", json.len()))
}

/// Parses one `Content-Length` framed DAP message without unbounded allocation.
pub fn parse_dap_frame(raw: &[u8]) -> Result<(&str, usize), DapError> {
    let sep = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or(DapError::MalformedHeader)?;
    let header_str = core::str::from_utf8(&raw[..sep]).map_err(|_| DapError::MalformedHeader)?;
    let mut content_len: Option<usize> = None;
    for line in header_str.split("\r\n") {
        if let Some(rest) = line.strip_prefix("Content-Length:") {
            let trimmed = rest.trim();
            let parsed = trimmed
                .parse::<usize>()
                .map_err(|_| DapError::MalformedHeader)?;
            if content_len.is_some() {
                return Err(DapError::MalformedHeader);
            }
            content_len = Some(parsed);
        }
    }
    let len = content_len.ok_or(DapError::MalformedHeader)?;
    if len == 0 || len > MAX_DAP_FRAME_BYTES {
        return Err(DapError::FrameTooLarge);
    }
    let body_start = sep + 4;
    let body_end = body_start.checked_add(len).ok_or(DapError::FrameTooLarge)?;
    if raw.len() < body_end {
        return Err(DapError::IncompleteFrame);
    }
    let body = &raw[body_start..body_end];
    if body
        .iter()
        .any(|&b| (b < 0x20 && b != b'\n' && b != b'\r' && b != b'\t') || b == 0x7F)
    {
        return Err(DapError::InvalidPayload);
    }
    let body_str = core::str::from_utf8(body).map_err(|_| DapError::InvalidPayload)?;
    Ok((body_str, body_end))
}

/// Extracts `seq` and `command` from a bounded DAP request JSON object string.
pub fn parse_dap_request(json: &str) -> Result<DapRequest, DapError> {
    if json.is_empty() || json.len() > MAX_DAP_FRAME_BYTES {
        return Err(DapError::FrameTooLarge);
    }
    let seq = extract_u64_field(json, "\"seq\"").ok_or(DapError::UnsupportedCommand)?;
    let cmd_str = extract_str_field(json, "\"command\"").ok_or(DapError::UnsupportedCommand)?;
    let command = match cmd_str.as_str() {
        "initialize" => DapCommand::Initialize,
        "attach" => DapCommand::Attach,
        "pause" => DapCommand::Pause,
        "continue" => DapCommand::Continue,
        "next" => DapCommand::Next,
        "setBreakpoints" => DapCommand::SetBreakpoints,
        "threads" => DapCommand::Threads,
        "variables" => DapCommand::Variables,
        "disconnect" => DapCommand::Disconnect,
        _ => return Err(DapError::UnsupportedCommand),
    };
    Ok(DapRequest { seq, command })
}

fn extract_u64_field(json: &str, key: &str) -> Option<u64> {
    let pos = json.find(key)?;
    let rest = json[pos + key.len()..].trim_start().strip_prefix(':')?;
    let digits = rest.trim_start();
    let end = digits
        .bytes()
        .position(|b| !b.is_ascii_digit())
        .unwrap_or(digits.len());
    if end == 0 {
        return None;
    }
    digits[..end].parse::<u64>().ok()
}

fn extract_str_field(json: &str, key: &str) -> Option<String> {
    let pos = json.find(key)?;
    let rest = json[pos + key.len()..].trim_start().strip_prefix(':')?;
    let quoted = rest.trim_start().strip_prefix('"')?;
    let end = quoted.find('"')?;
    Some(quoted[..end].to_string())
}
