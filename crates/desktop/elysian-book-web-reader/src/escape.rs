//! Strict XSS-safe HTML/attribute escaping and URL allowlist checks.

use elysian_book_audiobook::json::escape_xml;

/// Escapes `input` for safe embedding in HTML text nodes and quoted
/// attributes (also neutralizes backticks and strips ASCII control chars).
#[must_use]
pub fn escape_html_strict(input: &str) -> String {
    let base = escape_xml(input);
    let mut out = String::with_capacity(base.len());
    for ch in base.chars() {
        match ch {
            '`' => out.push_str("&#96;"),
            c if c.is_ascii_control() && c != '\n' && c != '\t' => {}
            c => out.push(c),
        }
    }
    out
}

/// Returns `true` iff `bytes` contains none of the raw HTML breakout bytes
/// (`<`, `>`, `"`, `'`, `` ` ``).
#[must_use]
pub fn is_escaped_html_bytes_safe(bytes: &[u8]) -> bool {
    let mut i = 0usize;
    while i < bytes.len() {
        if matches!(bytes[i], b'<' | b'>' | b'"' | b'\'' | b'`') {
            return false;
        }
        i += 1;
    }
    true
}

/// Returns `true` iff `s` contains none of the raw HTML breakout bytes
/// (`<`, `>`, `"`, `'`, `` ` ``).
#[must_use]
pub fn is_escaped_html_safe(s: &str) -> bool {
    is_escaped_html_bytes_safe(s.as_bytes())
}

fn starts_with_ignore_ascii_case(bytes: &[u8], prefix: &[u8]) -> bool {
    if bytes.len() < prefix.len() {
        return false;
    }
    let mut i = 0usize;
    while i < prefix.len() {
        if !bytes[i].eq_ignore_ascii_case(&prefix[i]) {
            return false;
        }
        i += 1;
    }
    true
}

/// Byte-slice form of [`is_safe_href`].
#[must_use]
pub fn is_safe_href_bytes(bytes: &[u8]) -> bool {
    if bytes.is_empty() {
        return false;
    }
    let mut i = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        if b <= 0x20 || b == 0x7F || matches!(b, b'"' | b'\'' | b'<' | b'>' | b'\\' | b'`') {
            return false;
        }
        i += 1;
    }
    if bytes[0] == b'#' {
        return !bytes.is_empty();
    }
    if bytes[0] == b'/' {
        return bytes.len() == 1 || bytes[1] != b'/';
    }
    starts_with_ignore_ascii_case(bytes, b"https://")
        || starts_with_ignore_ascii_case(bytes, b"http://")
}

/// Validates a hyperlink target against a strict fail-closed allowlist.
///
/// Permits only:
/// - fragment anchors (`#...`),
/// - single-slash relative paths (`/...`, rejecting protocol-relative `//...`),
/// - `https://...` and `http://...`.
///
/// Rejects `javascript:`, `data:`, `vbscript:`, whitespace, quotes, angle
/// brackets, backslashes, and ASCII control characters.
#[must_use]
pub fn is_safe_href(url: &str) -> bool {
    is_safe_href_bytes(url.as_bytes())
}

/// Sanitizes an arbitrary URL for an `href` attribute, falling back to `"#"`.
#[must_use]
pub fn sanitize_href(url: &str) -> String {
    if is_safe_href(url) {
        escape_html_strict(url)
    } else {
        "#".to_owned()
    }
}

/// Byte-slice validator for proof-citation tooltip anchor URIs.
///
/// Permits only lowercase `verus://`, `kani://`, `loom://`, and `lean://`
/// followed by a non-empty traversal-free payload without control bytes,
/// whitespace, quotes, angle brackets, backslashes, or query strings.
#[must_use]
pub fn is_safe_proof_uri_bytes(bytes: &[u8]) -> bool {
    let prefix_len = if bytes.starts_with(b"verus://") {
        8
    } else if bytes.starts_with(b"kani://")
        || bytes.starts_with(b"loom://")
        || bytes.starts_with(b"lean://")
    {
        7
    } else {
        return false;
    };
    let rest = &bytes[prefix_len..];
    if rest.is_empty() || rest.len() > 504 {
        return false;
    }
    let mut i = 0usize;
    while i < rest.len() {
        let b = rest[i];
        if b <= 0x20 || b == 0x7F || matches!(b, b'"' | b'\'' | b'<' | b'>' | b'\\' | b'`' | b'?') {
            return false;
        }
        if i + 1 < rest.len() && b == b'.' && rest[i + 1] == b'.' {
            return false;
        }
        i += 1;
    }
    true
}

/// Validates a proof-citation tooltip anchor URI (`verus://`, `kani://`,
/// `loom://`, `lean://`).
#[must_use]
pub fn is_safe_proof_uri(uri: &str) -> bool {
    is_safe_proof_uri_bytes(uri.as_bytes())
}

/// Returns `true` if `bytes` contains legacy Verus slash-zero notation
/// (ASCII digit immediately followed by `/0` not followed by another digit).
#[must_use]
pub fn has_legacy_verus_slash_zero(bytes: &[u8]) -> bool {
    let mut i = 0usize;
    while i + 2 < bytes.len() {
        if bytes[i].is_ascii_digit() && bytes[i + 1] == b'/' && bytes[i + 2] == b'0' {
            let next_is_digit = i + 3 < bytes.len() && bytes[i + 3].is_ascii_digit();
            if !next_is_digit {
                return true;
            }
        }
        i += 1;
    }
    false
}

/// String wrapper for [`has_legacy_verus_slash_zero`].
#[must_use]
pub fn has_legacy_verus_slash_zero_str(text: &str) -> bool {
    has_legacy_verus_slash_zero(text.as_bytes())
}
