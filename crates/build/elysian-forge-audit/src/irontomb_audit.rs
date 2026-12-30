//! IronTomb SQLite/FTS5, XSS/CSRF, IPC/MCP, and `elyos-forge.nix` storage
//! hardening checks.

use crate::ForgeAuditError;

/// Canonical mount prefix required for all forge state on Cyrene.
pub const ALLOWED_FORGE_STATE_PREFIX: &str = "/agents/elysian/forge/";
/// Maximum allowed FTS5 query byte length (operator/DoS guard).
pub const MAX_FTS5_QUERY_BYTES: usize = 256;
/// Maximum allowed FTS5 boolean operator count per query.
pub const MAX_FTS5_OPERATORS: usize = 8;

/// Rejects SQLite/FTS5 queries that exceed bounds, contain raw SQL comment or
/// statement-termination markers, NUL bytes, or excessive boolean operators.
pub fn validate_fts5_query(query: &str, parameterized: bool) -> Result<(), ForgeAuditError> {
    if !parameterized {
        return Err(ForgeAuditError::UnsafeFts5Query);
    }
    if query.is_empty() || query.len() > MAX_FTS5_QUERY_BYTES {
        return Err(ForgeAuditError::UnsafeFts5Query);
    }
    if query.bytes().any(|b| b < 0x20 || b == 0x7F) {
        return Err(ForgeAuditError::UnsafeFts5Query);
    }
    if query.contains(';') || query.contains("--") || query.contains("/*") {
        return Err(ForgeAuditError::UnsafeFts5Query);
    }
    let mut ops = 0usize;
    for tok in query.split_whitespace() {
        if matches!(tok, "AND" | "OR" | "NOT" | "NEAR") {
            ops += 1;
            if ops > MAX_FTS5_OPERATORS {
                return Err(ForgeAuditError::UnsafeFts5Query);
            }
        }
    }
    Ok(())
}

/// Validates state-changing IronTomb web requests against CSRF by requiring
/// same-origin matching and a valid CSRF token.
pub const fn check_web_request_csrf(
    is_mutating: bool,
    same_origin: bool,
    csrf_token_valid: bool,
) -> Result<(), ForgeAuditError> {
    if is_mutating && (!same_origin || !csrf_token_valid) {
        return Err(ForgeAuditError::CsrfRejected);
    }
    Ok(())
}

/// Validates an `elyos-forge.nix` storage path under `/agents/elysian/forge/`
/// and confirms the backing ZFS mount guard (`findmnt`) succeeded.
pub fn check_forge_storage_mount(path: &str, mount_verified: bool) -> Result<(), ForgeAuditError> {
    if !mount_verified {
        return Err(ForgeAuditError::ForgeMountMissing);
    }
    if path.bytes().any(|b| b < 0x20 || b == 0x7F || b == b'\\') {
        return Err(ForgeAuditError::UnsafeForgePath);
    }
    if path.ends_with('/') {
        return Err(ForgeAuditError::UnsafeForgePath);
    }
    let Some(rest) = path.strip_prefix(ALLOWED_FORGE_STATE_PREFIX) else {
        return Err(ForgeAuditError::UnsafeForgePath);
    };
    if rest.is_empty() {
        return Err(ForgeAuditError::UnsafeForgePath);
    }
    for seg in rest.split('/') {
        if seg.is_empty() || seg == "." || seg == ".." {
            return Err(ForgeAuditError::UnsafeForgePath);
        }
    }
    Ok(())
}
