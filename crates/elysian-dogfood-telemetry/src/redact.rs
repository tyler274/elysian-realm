//! Pure-safe secret, token, and PII redaction for Shadow Dogfood telemetry
//! (`DAB-1484`, `M29.4`).

/// Maximum accepted raw and sanitized telemetry note length in bytes.
pub const MAX_TELEMETRY_TEXT_BYTES: usize = 4096;

/// Known secret and credential token prefixes redacted unconditionally.
pub const SECRET_PREFIXES: &[&str] = &[
    "github_pat_",
    "ghp_",
    "gho_",
    "ghs_",
    "ghu_",
    "lin_api_",
    "xoxb-",
    "xoxp-",
    "AIza",
    "AKIA",
    "sk-",
];

/// Case-insensitive key names whose assigned values are always redacted.
const SENSITIVE_KEYS: &[&str] = &[
    "access_code",
    "api_key",
    "apikey",
    "authorization",
    "bearer",
    "cookie",
    "passwd",
    "password",
    "private_key",
    "secret",
    "token",
];

/// Result of sanitizing one telemetry note.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RedactedText {
    text: String,
    redactions: u32,
}

impl RedactedText {
    /// Returns the redacted UTF-8 string.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.text
    }

    /// Number of redaction replacements applied.
    #[must_use]
    pub const fn redactions(&self) -> u32 {
        self.redactions
    }
}

/// Returns `true` if `s` still contains any literal secret prefix from
/// [`SECRET_PREFIXES`].
#[must_use]
pub fn contains_secret_prefix(s: &str) -> bool {
    let bytes = s.as_bytes();
    for prefix in SECRET_PREFIXES {
        let p = prefix.as_bytes();
        if p.len() > bytes.len() {
            continue;
        }
        let mut i = 0;
        while i + p.len() <= bytes.len() {
            if &bytes[i..i + p.len()] == p {
                return true;
            }
            i += 1;
        }
    }
    false
}

/// Returns `true` if `len` fits within [`MAX_TELEMETRY_TEXT_BYTES`].
#[must_use]
pub const fn telemetry_text_len_ok(len: usize) -> bool {
    len <= MAX_TELEMETRY_TEXT_BYTES
}

fn is_token_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'+' | b'/')
}

fn is_email_local_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b'+')
}

fn is_email_domain_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-')
}

fn starts_with_ci(haystack: &[u8], needle: &[u8]) -> bool {
    if haystack.len() < needle.len() {
        return false;
    }
    haystack[..needle.len()]
        .iter()
        .zip(needle.iter())
        .all(|(a, b)| a.eq_ignore_ascii_case(b))
}

fn match_secret_prefix(bytes: &[u8]) -> bool {
    SECRET_PREFIXES
        .iter()
        .any(|p| bytes.starts_with(p.as_bytes()))
}

fn match_sensitive_key(bytes: &[u8]) -> Option<(usize, u8)> {
    for key in SENSITIVE_KEYS {
        let k = key.as_bytes();
        if !starts_with_ci(bytes, k) {
            continue;
        }
        let mut pos = k.len();
        while pos < bytes.len() && bytes[pos] == b' ' {
            pos += 1;
        }
        if pos < bytes.len() && matches!(bytes[pos], b'=' | b':') {
            return Some((pos + 1, bytes[pos]));
        }
    }
    None
}

fn is_high_entropy_token(tok: &[u8]) -> bool {
    if tok.len() < 32 {
        return false;
    }
    let all_hex = tok.iter().all(|b| b.is_ascii_hexdigit());
    if all_hex {
        return true;
    }
    let has_upper = tok.iter().any(|b| b.is_ascii_uppercase());
    let has_lower = tok.iter().any(|b| b.is_ascii_lowercase());
    let has_digit = tok.iter().any(|b| b.is_ascii_digit());
    let class_count = (has_upper as u8) + (has_lower as u8) + (has_digit as u8);
    class_count >= 2 && tok.iter().all(|&b| is_token_byte(b))
}

fn find_email_end(bytes: &[u8], start: usize) -> Option<usize> {
    let mut i = start;
    let mut local_len = 0usize;
    while i < bytes.len() && is_email_local_byte(bytes[i]) {
        local_len += 1;
        i += 1;
    }
    if local_len == 0 || i >= bytes.len() || bytes[i] != b'@' {
        return None;
    }
    i += 1;
    let domain_start = i;
    let mut saw_dot = false;
    while i < bytes.len() && is_email_domain_byte(bytes[i]) {
        if bytes[i] == b'.' {
            saw_dot = true;
        }
        i += 1;
    }
    let domain = &bytes[domain_start..i];
    if saw_dot
        && domain.len() >= 3
        && !domain.starts_with(b".")
        && !domain.ends_with(b".")
        && !domain.windows(2).any(|w| w == b"..")
    {
        Some(i)
    } else {
        None
    }
}

fn push_bounded(out: &mut String, s: &str) {
    let avail = MAX_TELEMETRY_TEXT_BYTES.saturating_sub(out.len());
    if avail == 0 {
        return;
    }
    if s.len() <= avail {
        out.push_str(s);
    } else {
        let mut end = avail;
        while end > 0 && !s.is_char_boundary(end) {
            end -= 1;
        }
        out.push_str(&s[..end]);
    }
}

/// Strips control characters/NUL bytes and redacts credentials, bearer tokens,
/// sensitive `key=value`/`key: value` fields, long high-entropy secrets, and
/// email-shaped PII. Output is always truncated on a UTF-8 boundary to
/// [`MAX_TELEMETRY_TEXT_BYTES`].
#[must_use]
pub fn strip_secrets_and_pii(raw: &str) -> RedactedText {
    // Bound input on a UTF-8 boundary before scanning.
    let mut limit = raw.len().min(MAX_TELEMETRY_TEXT_BYTES);
    while limit > 0 && !raw.is_char_boundary(limit) {
        limit -= 1;
    }
    let slice = &raw[..limit];
    let bytes = slice.as_bytes();
    let mut out = String::with_capacity(slice.len().min(256));
    let mut redactions = 0u32;
    let mut i = 0usize;

    while i < bytes.len() {
        let b = bytes[i];

        // Strip NUL and non-whitespace control characters.
        if b == 0 || (b < 0x20 && !matches!(b, b'\n' | b'\t')) || b == 0x7F {
            i += 1;
            continue;
        }

        // Case-insensitive sensitive key=value / key: value assignments.
        let at_boundary = i == 0 || !is_token_byte(bytes[i - 1]);
        if at_boundary && let Some((after_sep, sep)) = match_sensitive_key(&bytes[i..]) {
            let key_end = i + after_sep - 1;
            push_bounded(&mut out, &slice[i..key_end]);
            out.push(sep as char);
            let mut j = i + after_sep;
            while j < bytes.len() && bytes[j] == b' ' {
                push_bounded(&mut out, " ");
                j += 1;
            }
            // Skip optional quotes or "Bearer " scheme around the secret value.
            if j < bytes.len() && matches!(bytes[j], b'"' | b'\'') {
                let q = bytes[j];
                j += 1;
                while j < bytes.len() && bytes[j] != q {
                    j += 1;
                }
                if j < bytes.len() {
                    j += 1;
                }
            } else {
                // Consume auth scheme prefix (e.g. "Bearer <token>") so the credential
                // following the scheme is never leaked past a sensitive key.
                if starts_with_ci(&bytes[j..], b"Bearer ") {
                    j += 7;
                    while j < bytes.len() && bytes[j] == b' ' {
                        j += 1;
                    }
                } else if starts_with_ci(&bytes[j..], b"Basic ") {
                    j += 6;
                    while j < bytes.len() && bytes[j] == b' ' {
                        j += 1;
                    }
                }
                while j < bytes.len()
                    && !matches!(bytes[j], b' ' | b'\t' | b'\n' | b'\r' | b',' | b';' | b')')
                {
                    j += 1;
                }
            }
            push_bounded(&mut out, "[REDACTED]");
            redactions = redactions.saturating_add(1);
            i = j;
            continue;
        }

        // Known credential prefixes (Bearer <tok>, ghp_*, lin_api_*, etc.).
        if at_boundary && starts_with_ci(&bytes[i..], b"Bearer ") {
            let mut j = i + 7;
            while j < bytes.len() && !matches!(bytes[j], b' ' | b'\t' | b'\n' | b'\r' | b',' | b';')
            {
                j += 1;
            }
            push_bounded(&mut out, "Bearer [REDACTED_TOKEN]");
            redactions = redactions.saturating_add(1);
            i = j;
            continue;
        }

        if at_boundary && match_secret_prefix(&bytes[i..]) {
            let mut j = i;
            while j < bytes.len() && is_token_byte(bytes[j]) {
                j += 1;
            }
            push_bounded(&mut out, "[REDACTED_TOKEN]");
            redactions = redactions.saturating_add(1);
            i = j;
            continue;
        }

        // Email-shaped PII.
        if (i == 0 || !is_email_local_byte(bytes[i - 1]))
            && let Some(end) = find_email_end(bytes, i)
        {
            push_bounded(&mut out, "[REDACTED_EMAIL]");
            redactions = redactions.saturating_add(1);
            i = end;
            continue;
        }

        // Long high-entropy / hex tokens.
        if at_boundary && is_token_byte(b) {
            let mut j = i;
            while j < bytes.len() && is_token_byte(bytes[j]) {
                j += 1;
            }
            if is_high_entropy_token(&bytes[i..j]) {
                push_bounded(&mut out, "[REDACTED_SECRET]");
                redactions = redactions.saturating_add(1);
                i = j;
                continue;
            }
        }

        // Preserve valid UTF-8 character.
        let ch = slice[i..].chars().next().unwrap_or(' ');
        let mut buf = [0u8; 4];
        let encoded = ch.encode_utf8(&mut buf);
        push_bounded(&mut out, encoded);
        i += encoded.len();
    }

    RedactedText {
        text: out,
        redactions,
    }
}

#[cfg(all(test, not(loom)))]
mod tests {
    use super::*;

    #[test]
    fn redacts_prefixes_key_values_emails_and_controls() {
        let gh_tok = ["ghp_", "0123456789abcdefghijklmnopqrstuvwxyz"].concat();
        let lin_tok = ["lin_api_", "abcdef1234567890ABCDEF1234567890"].concat();
        let hex_tok = "0123456789abcdef0123456789abcdef";
        let raw = format!(
            "ok\x00\x07 user=dev@example.com token={gh_tok} api_key: \"secretval\" \
             lin={lin_tok} Authorization: Bearer abc.def.ghi digest={hex_tok}"
        );
        let out = strip_secrets_and_pii(&raw);
        assert!(!contains_secret_prefix(out.as_str()));
        assert!(!out.as_str().contains("dev@example.com"));
        assert!(!out.as_str().contains("secretval"));
        assert!(!out.as_str().contains("abc.def.ghi"));
        assert!(!out.as_str().contains(hex_tok));
        assert!(!out.as_str().contains('\0'));
        assert!(!out.as_str().contains('\x07'));
        assert!(out.as_str().contains("[REDACTED_EMAIL]"));
        assert!(out.as_str().contains("[REDACTED]"));
        assert!(out.as_str().contains("[REDACTED_TOKEN]"));
        assert!(out.as_str().contains("[REDACTED_SECRET]"));
        assert!(out.redactions() >= 5);
    }

    #[test]
    fn preserves_clean_notes_and_bounds_length() {
        let clean = "op=issue.list protocol=irontomb-mcp latency_us=42 parity=ok";
        let out = strip_secrets_and_pii(clean);
        assert_eq!(out.as_str(), clean);
        assert_eq!(out.redactions(), 0);

        let oversized = "a".repeat(MAX_TELEMETRY_TEXT_BYTES + 200);
        let bounded = strip_secrets_and_pii(&oversized);
        assert!(bounded.as_str().len() <= MAX_TELEMETRY_TEXT_BYTES);
    }
}
