//! `elygit` pack/delta/traversal and ED25519/DCO 1.1 attestation checks.

use crate::ForgeAuditError;

/// Maximum objects accepted in one untrusted packfile (DoS guard).
pub const MAX_PACK_OBJECTS: u32 = 1_000_000;
/// Maximum delta resolution chain depth (stack/CPU bomb guard).
pub const MAX_DELTA_DEPTH: u32 = 50;
/// Maximum decompressed bytes per object (zip-bomb guard, 256 MiB).
pub const MAX_DECOMPRESSED_BYTES: u64 = 256 * 1024 * 1024;
/// Maximum repository-relative path byte length.
pub const MAX_REPO_PATH_BYTES: usize = 512;

/// Validates packfile object count, delta depth, and expansion ratio.
pub const fn check_pack_delta_bounds(
    object_count: u32,
    delta_depth: u32,
    compressed_len: u64,
    decompressed_len: u64,
) -> Result<(), ForgeAuditError> {
    if object_count == 0 || object_count > MAX_PACK_OBJECTS {
        return Err(ForgeAuditError::PackLimitExceeded);
    }
    if delta_depth > MAX_DELTA_DEPTH {
        return Err(ForgeAuditError::DeltaDepthExceeded);
    }
    if decompressed_len > MAX_DECOMPRESSED_BYTES {
        return Err(ForgeAuditError::ZipBombRejected);
    }
    if compressed_len == 0 && decompressed_len > 0 {
        return Err(ForgeAuditError::ZipBombRejected);
    }
    // Cap expansion ratio at 100x once compressed payload is at least 1 KiB.
    if compressed_len >= 1024 {
        match compressed_len.checked_mul(100) {
            Some(limit) if decompressed_len > limit => {
                return Err(ForgeAuditError::ZipBombRejected);
            }
            None => return Err(ForgeAuditError::ZipBombRejected),
            _ => {}
        }
    }
    Ok(())
}

/// Validates a repository-relative tree/index path against traversal, control
/// bytes, backslashes, and `.git` metadata directory injection.
pub fn validate_repo_rel_path(path: &str) -> Result<(), ForgeAuditError> {
    if path.is_empty() || path.len() > MAX_REPO_PATH_BYTES {
        return Err(ForgeAuditError::UnsafeGitPath);
    }
    let bytes = path.as_bytes();
    if bytes[0] == b'/' || bytes[bytes.len() - 1] == b'/' {
        return Err(ForgeAuditError::UnsafeGitPath);
    }
    if bytes.iter().any(|&b| b < 0x20 || b == 0x7F || b == b'\\') {
        return Err(ForgeAuditError::UnsafeGitPath);
    }
    for seg in path.split('/') {
        if seg.is_empty() || seg == "." || seg == ".." {
            return Err(ForgeAuditError::UnsafeGitPath);
        }
        if seg.eq_ignore_ascii_case(".git") || seg.starts_with(".git~") {
            return Err(ForgeAuditError::UnsafeGitPath);
        }
    }
    Ok(())
}

/// Enforces mandatory ED25519 SSH signature and DCO 1.1 `Signed-off-by:` on
/// commits entering authoritative or shadow-verified branches.
pub const fn check_commit_attestation(
    has_ssh_sig: bool,
    sig_algorithm_ed25519: bool,
    sig_verified_ok: bool,
    has_dco_signoff: bool,
) -> Result<(), ForgeAuditError> {
    if !has_ssh_sig || !sig_algorithm_ed25519 || !sig_verified_ok {
        return Err(ForgeAuditError::SignatureInvalid);
    }
    if !has_dco_signoff {
        return Err(ForgeAuditError::DcoMissing);
    }
    Ok(())
}
