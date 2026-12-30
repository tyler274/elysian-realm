//! Bounded JSON-RPC 2.0 `Content-Length` framing helpers for `antt-lsp`.

use crate::AnttError;

/// Maximum JSON-RPC payload size accepted by `antt-lsp` framing (512 KiB).
pub const MAX_LSP_BODY_BYTES: usize = 524_288;
/// Maximum number of HTTP-style headers allowed before `\r\n\r\n`.
pub const MAX_LSP_HEADERS: usize = 32;
/// Maximum byte length of a single LSP header line.
pub const MAX_LSP_HEADER_LINE_BYTES: usize = 1_024;

/// Validates a raw JSON-RPC ID token (optional single `-` followed by ASCII digits).
#[must_use]
pub fn is_valid_json_rpc_id(raw: &str) -> bool {
    if raw.is_empty() || raw.len() > 20 {
        return false;
    }
    let digits = raw.strip_prefix('-').unwrap_or(raw);
    !digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit())
}

/// Escapes `s` for inclusion inside an RFC-8259 JSON double-quoted string.
#[must_use]
pub fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                use core::fmt::Write;
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out
}

/// Encodes a JSON-RPC body with a canonical `Content-Length` header.
pub fn encode_lsp_frame(body: &str) -> Result<Vec<u8>, AnttError> {
    if body.len() > MAX_LSP_BODY_BYTES {
        return Err(AnttError::LimitExceeded("LSP frame body exceeds limit"));
    }
    let header = format!("Content-Length: {}\r\n\r\n", body.len());
    let mut out = Vec::with_capacity(header.len() + body.len());
    out.extend_from_slice(header.as_bytes());
    out.extend_from_slice(body.as_bytes());
    Ok(out)
}

/// Decodes one bounded `Content-Length` JSON-RPC frame from `buf`, returning
/// `(body_str, bytes_consumed)`.
pub fn decode_lsp_frame(buf: &[u8]) -> Result<(&str, usize), AnttError> {
    let sep = buf
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or(AnttError::MalformedLsp("missing header terminator"))?;
    let header_bytes = &buf[..sep];
    let header_str = core::str::from_utf8(header_bytes)
        .map_err(|_| AnttError::MalformedLsp("header not utf8"))?;

    let mut content_len: Option<usize> = None;
    let mut count = 0usize;
    for line in header_str.split("\r\n") {
        count += 1;
        if count > MAX_LSP_HEADERS {
            return Err(AnttError::LimitExceeded("too many LSP headers"));
        }
        if line.len() > MAX_LSP_HEADER_LINE_BYTES {
            return Err(AnttError::LimitExceeded("LSP header line too long"));
        }
        let Some((name, value)) = line.split_once(':') else {
            return Err(AnttError::MalformedLsp("header line missing ':'"));
        };
        if name.trim().eq_ignore_ascii_case("content-length") {
            if content_len.is_some() {
                return Err(AnttError::MalformedLsp("duplicate Content-Length header"));
            }
            let len_s = value.trim();
            if len_s.is_empty() || !len_s.bytes().all(|b| b.is_ascii_digit()) {
                return Err(AnttError::MalformedLsp("invalid Content-Length value"));
            }
            let parsed = len_s
                .parse::<usize>()
                .map_err(|_| AnttError::MalformedLsp("Content-Length overflow"))?;
            if parsed > MAX_LSP_BODY_BYTES {
                return Err(AnttError::LimitExceeded("LSP frame body exceeds limit"));
            }
            content_len = Some(parsed);
        }
    }

    let len = content_len.ok_or(AnttError::MalformedLsp("missing Content-Length header"))?;
    let body_start = sep + 4;
    let body_end = body_start
        .checked_add(len)
        .ok_or(AnttError::MalformedLsp("frame end overflow"))?;
    if body_end > buf.len() {
        return Err(AnttError::MalformedLsp("truncated LSP frame body"));
    }
    let body = core::str::from_utf8(&buf[body_start..body_end])
        .map_err(|_| AnttError::MalformedLsp("LSP body not utf8"))?;
    Ok((body, body_end))
}
