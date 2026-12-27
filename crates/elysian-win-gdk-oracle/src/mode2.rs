//! Confined Mode-2 external black-box oracle policy & SHA-256 validator.

use crate::OracleError;

/// Required isolated prefix parent root for Mode-2 black-box execution.
pub const ALLOWED_PREFIX_ROOT: &str = "/agents/elysian/host/tmp/";

/// Expected lowercase hex digest length for SHA-256 verification.
pub const SHA256_HEX_LEN: usize = 64;

/// Execution disposition of the opt-in Mode-2 external oracle.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ExternalOracleStatus {
    /// Absent external binary dir; cleanly skipped without fabricating a pass.
    ExternalOracleSkipped,
    /// Policy validated and ready for confined read-only execution.
    ValidatedForRun,
}

/// Confinement policy for an opt-in user-supplied external binary run.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ExternalOraclePolicy<'a> {
    /// Isolated prefix path (must live strictly under [`ALLOWED_PREFIX_ROOT`]).
    pub prefix_path: &'a str,
    /// Expected 64-char lowercase hex SHA-256 digest of the external binary.
    pub expected_sha256: &'a str,
    /// Must be `false` (zero network access).
    pub allow_network: bool,
    /// Must be `true` (binary directory bound read-only).
    pub read_only_bind: bool,
}

/// Returns `true` iff `hex` is exactly 64 lowercase ASCII hexadecimal bytes.
#[must_use]
pub fn is_valid_sha256_hex(hex: &str) -> bool {
    let b = hex.as_bytes();
    if b.len() != SHA256_HEX_LEN {
        return false;
    }
    for &c in b {
        if !(c.is_ascii_digit() || (b'a'..=b'f').contains(&c)) {
            return false;
        }
    }
    true
}

/// Returns `true` iff `prefix` is strictly inside [`ALLOWED_PREFIX_ROOT`] and
/// contains no traversal, double slash, backslash, or control characters.
#[must_use]
pub fn is_confined_prefix(prefix: &str) -> bool {
    if !prefix.starts_with(ALLOWED_PREFIX_ROOT) || prefix.len() <= ALLOWED_PREFIX_ROOT.len() {
        return false;
    }
    if prefix.contains("..")
        || prefix.contains("//")
        || prefix.contains("/./")
        || prefix.ends_with("/.")
        || prefix.contains('\\')
    {
        return false;
    }
    if prefix.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return false;
    }
    true
}

/// Validates a Mode-2 confinement policy fail-closed.
pub fn validate_external_policy(
    policy: &ExternalOraclePolicy<'_>,
) -> Result<ExternalOracleStatus, OracleError> {
    if !is_confined_prefix(policy.prefix_path) {
        return Err(OracleError::PrefixDenied);
    }
    if !is_valid_sha256_hex(policy.expected_sha256) {
        return Err(OracleError::InvalidSha256);
    }
    if policy.allow_network || !policy.read_only_bind {
        return Err(OracleError::IsolationViolated);
    }
    Ok(ExternalOracleStatus::ValidatedForRun)
}
