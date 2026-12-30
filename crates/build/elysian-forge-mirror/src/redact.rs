//! Fail-closed outbound secret and private-snapshot redaction filter
//! (`DAB-1017`, `DAB-1012`).

/// Outbound payload permitted by the redaction gate.
pub const REDACT_ALLOW: u8 = 0;
/// Denied because the source is marked as a private snapshot.
pub const REDACT_DENY_PRIVATE_SNAPSHOT: u8 = 1;
/// Denied because the payload matched a credential or secret pattern.
pub const REDACT_DENY_SECRET: u8 = 2;
/// Denied because the destination URL is empty.
pub const REDACT_DENY_EMPTY_URL: u8 = 3;
/// Denied because the destination URL does not use HTTPS.
pub const REDACT_DENY_NON_HTTPS: u8 = 4;
/// Denied because the payload exceeds [`MAX_OUTBOUND_BYTES`].
pub const REDACT_DENY_OVERSIZED: u8 = 5;

/// Maximum serialized payload size allowed for a single outbound mirror call.
pub const MAX_OUTBOUND_BYTES: usize = 1_048_576;

/// High-signal secret markers rejected fail-closed before outbound mirroring.
const SECRET_MARKERS: &[&str] = &[
    "-----BEGIN OPENSSH PRIVATE KEY-----",
    "-----BEGIN RSA PRIVATE KEY-----",
    "-----BEGIN EC PRIVATE KEY-----",
    "-----BEGIN PRIVATE KEY-----",
    "-----BEGIN PGP PRIVATE KEY BLOCK-----",
    "ghp_",
    "gho_",
    "ghs_",
    "ghu_",
    "github_pat_",
    "glpat-",
    "AKIA",
    "ASIA",
    "xoxb-",
    "xoxp-",
    "Authorization: Bearer ",
    "Authorization: Basic ",
    "OBN_ACCESS_CODE=",
];

/// Case-insensitive key assignment prefixes that indicate embedded credentials.
const SECRET_KEY_PREFIXES: &[&str] = &[
    "password=",
    "access_code=",
    "api_key=",
    "apikey=",
    "client_secret=",
    "private_key=",
    "secret_key=",
];

/// Structured reason an outbound mirror payload was blocked fail-closed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RedactDeny {
    /// Refused to mirror content flagged as a private snapshot.
    PrivateSnapshot,
    /// Detected a credential or secret marker in the serialized payload.
    SecretDetected,
    /// Destination URL was empty.
    EmptyUrl,
    /// Destination URL was not `https://`.
    NonHttpsUrl,
    /// Serialized payload exceeded [`MAX_OUTBOUND_BYTES`].
    PayloadTooLarge,
}

impl RedactDeny {
    /// Returns the compact integer tag matching the formal model.
    #[must_use]
    pub const fn code(self) -> u8 {
        match self {
            Self::PrivateSnapshot => REDACT_DENY_PRIVATE_SNAPSHOT,
            Self::SecretDetected => REDACT_DENY_SECRET,
            Self::EmptyUrl => REDACT_DENY_EMPTY_URL,
            Self::NonHttpsUrl => REDACT_DENY_NON_HTTPS,
            Self::PayloadTooLarge => REDACT_DENY_OVERSIZED,
        }
    }
}

/// Pure scalar outbound redaction decision kernel matching the Verus model.
///
/// Returns [`REDACT_ALLOW`] if and only if the payload is not a private
/// snapshot, contains no secret, targets a non-empty HTTPS URL, and fits
/// within [`MAX_OUTBOUND_BYTES`].
#[must_use]
pub const fn evaluate_redaction_gate(
    is_private_snapshot: bool,
    contains_secret: bool,
    url_non_empty: bool,
    is_https: bool,
    payload_len: usize,
) -> u8 {
    if is_private_snapshot {
        return REDACT_DENY_PRIVATE_SNAPSHOT;
    }
    if !url_non_empty {
        return REDACT_DENY_EMPTY_URL;
    }
    if !is_https {
        return REDACT_DENY_NON_HTTPS;
    }
    if payload_len > MAX_OUTBOUND_BYTES {
        return REDACT_DENY_OVERSIZED;
    }
    if contains_secret {
        return REDACT_DENY_SECRET;
    }
    REDACT_ALLOW
}

/// Returns `true` when `payload` contains any recognized secret marker or
/// credential assignment.
#[must_use]
pub fn contains_secret_material(payload: &str) -> bool {
    for marker in SECRET_MARKERS {
        if payload.contains(marker) {
            return true;
        }
    }
    let lower = payload.to_ascii_lowercase();
    for prefix in SECRET_KEY_PREFIXES {
        if let Some(pos) = lower.find(prefix) {
            let value_start = pos + prefix.len();
            let rest = &lower[value_start..];
            // Reject non-empty unredacted values (ignore already-redacted placeholders).
            if !rest.is_empty()
                && !rest.starts_with("[redacted]")
                && !rest.starts_with(' ')
                && !rest.starts_with('\n')
                && !rest.starts_with('"')
            {
                return true;
            }
        }
    }
    false
}

/// Fail-closed check executed before sending any outbound mirror request.
pub fn check_outbound_payload(
    url: &str,
    payload: &str,
    is_private_snapshot: bool,
) -> Result<(), RedactDeny> {
    let url_non_empty = !url.trim().is_empty();
    let is_https = url.trim().starts_with("https://");
    let has_secret = contains_secret_material(payload) || contains_secret_material(url);
    match evaluate_redaction_gate(
        is_private_snapshot,
        has_secret,
        url_non_empty,
        is_https,
        payload.len(),
    ) {
        REDACT_ALLOW => Ok(()),
        REDACT_DENY_PRIVATE_SNAPSHOT => Err(RedactDeny::PrivateSnapshot),
        REDACT_DENY_EMPTY_URL => Err(RedactDeny::EmptyUrl),
        REDACT_DENY_NON_HTTPS => Err(RedactDeny::NonHttpsUrl),
        REDACT_DENY_OVERSIZED => Err(RedactDeny::PayloadTooLarge),
        _ => Err(RedactDeny::SecretDetected),
    }
}

/// Redacts recognized secret token prefixes from diagnostic log strings.
#[must_use]
pub fn redact_secrets_for_log(input: &str) -> String {
    let mut out = input.to_owned();
    for marker in SECRET_MARKERS {
        if out.contains(marker) {
            out = out.replace(marker, "[REDACTED]");
        }
    }
    out
}

#[cfg(all(test, not(loom)))]
mod tests {
    use super::*;

    #[test]
    fn allows_clean_https_public_payload() {
        assert_eq!(
            check_outbound_payload(
                "https://api.github.com/repos/tyler274/elysian-realm/issues",
                r#"{"title":"clean issue"}"#,
                false
            ),
            Ok(())
        );
    }

    #[test]
    fn blocks_private_snapshot_and_non_https() {
        assert_eq!(
            check_outbound_payload("https://api.github.com/x", "{}", true),
            Err(RedactDeny::PrivateSnapshot)
        );
        assert_eq!(
            check_outbound_payload("", "{}", false),
            Err(RedactDeny::EmptyUrl)
        );
        assert_eq!(
            check_outbound_payload("http://api.github.com/x", "{}", false),
            Err(RedactDeny::NonHttpsUrl)
        );
    }

    #[test]
    fn blocks_secret_markers_and_oversized_payload() {
        let fake_tok = format!("{}example123456", "ghp_");
        let body = format!(r#"{{"note":"{fake_tok}"}}"#);
        assert_eq!(
            check_outbound_payload("https://api.github.com/x", &body, false),
            Err(RedactDeny::SecretDetected)
        );
        let fake_pem = format!("{}-----BEGIN {}-----", "", "OPENSSH PRIVATE KEY");
        assert_eq!(
            check_outbound_payload("https://api.github.com/x", &fake_pem, false),
            Err(RedactDeny::SecretDetected)
        );
        let fake_pw = format!("{}hunter2", "password=");
        assert_eq!(
            check_outbound_payload("https://api.github.com/x", &fake_pw, false),
            Err(RedactDeny::SecretDetected)
        );
        assert_eq!(
            evaluate_redaction_gate(false, false, true, true, MAX_OUTBOUND_BYTES + 1),
            REDACT_DENY_OVERSIZED
        );
        #[cfg(not(miri))]
        {
            let huge = "a".repeat(MAX_OUTBOUND_BYTES + 1);
            assert_eq!(
                check_outbound_payload("https://api.github.com/x", &huge, false),
                Err(RedactDeny::PayloadTooLarge)
            );
        }
    }

    #[test]
    fn redact_log_replaces_markers() {
        let sample = format!("token={}abc", "glpat-");
        let cleaned = redact_secrets_for_log(&sample);
        assert!(cleaned.contains("[REDACTED]"));
        assert!(!cleaned.contains("glpat-"));
    }
}
