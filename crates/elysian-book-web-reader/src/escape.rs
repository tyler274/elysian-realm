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
