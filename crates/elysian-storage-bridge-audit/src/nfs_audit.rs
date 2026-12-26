//! NFSv4.2 export-escape, `root_squash`, and `stateid` forgery auditor (`82D`).

use crate::AuditError;

/// Canonical unprivileged UID mapped by `root_squash` / `all_squash`.
pub const NFS_NOBODY_UID: u32 = 65_534;

/// NFSv4.2 state identifier tracked by the server.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NfsStateId {
    /// Server boot verifier epoch (rejects stale pre-reboot stateids).
    pub boot_epoch: u64,
    /// Strictly monotonically increasing sequence ID (`1..=u32::MAX`).
    pub seqid: u32,
    /// Unforgeable server-generated opaque state token.
    pub token: u64,
}

/// Computes effective UID under NFSv4.2 `root_squash` / `all_squash` policy.
#[must_use]
pub const fn effective_uid(client_uid: u32, root_squash: bool, all_squash: bool) -> u32 {
    if all_squash || (root_squash && client_uid == 0) {
        NFS_NOBODY_UID
    } else {
        client_uid
    }
}

/// Pure scalar NFSv4.2 `stateid` validation kernel mirrored in Verus and Kani.
#[must_use]
pub const fn is_stateid_valid(
    expected_boot_epoch: u64,
    got_boot_epoch: u64,
    current_seqid: u32,
    got_seqid: u32,
    expected_token: u64,
    got_token: u64,
) -> bool {
    got_boot_epoch == expected_boot_epoch
        && got_token == expected_token
        && current_seqid < u32::MAX
        && got_seqid == current_seqid + 1
}

/// Validates that `requested_path` stays strictly inside `export_root`.
pub fn validate_export_path(export_root: &str, requested_path: &str) -> Result<(), AuditError> {
    if export_root.is_empty() || requested_path.is_empty() {
        return Err(AuditError::InvalidPath);
    }
    if export_root.contains('\0') || requested_path.contains('\0') || requested_path.contains('\\')
    {
        return Err(AuditError::TraversalOrEscape);
    }
    let lower = requested_path.to_ascii_lowercase();
    if lower.contains("%2e")
        || lower.contains("%2f")
        || lower.contains("%5c")
        || lower.contains("%00")
    {
        return Err(AuditError::TraversalOrEscape);
    }
    if requested_path.split('/').any(|seg| seg == "..") {
        return Err(AuditError::TraversalOrEscape);
    }
    let root = export_root.trim_end_matches('/');
    if requested_path == root {
        return Ok(());
    }
    if let Some(rest) = requested_path.strip_prefix(root)
        && rest.starts_with('/')
    {
        return Ok(());
    }
    Err(AuditError::OutsideAllowedScope)
}

#[cfg(all(test, not(loom)))]
mod tests {
    use super::*;

    #[test]
    fn root_and_all_squash_enforce_nobody() {
        assert_eq!(effective_uid(0, true, false), NFS_NOBODY_UID);
        assert_eq!(effective_uid(1000, true, false), 1000);
        assert_eq!(effective_uid(1000, true, true), NFS_NOBODY_UID);
        assert_eq!(effective_uid(0, false, false), 0);
    }

    #[test]
    fn export_escape_and_stateid_forgery_rejected() {
        assert_eq!(
            validate_export_path("/agents/elysian/ci", "/agents/elysian/ci/job1"),
            Ok(())
        );
        assert_eq!(
            validate_export_path("/agents/elysian/ci", "/agents/elysian/ci2/evil"),
            Err(AuditError::OutsideAllowedScope)
        );
        assert_eq!(
            validate_export_path("/agents/elysian/ci", "/agents/elysian/ci/../../etc/shadow"),
            Err(AuditError::TraversalOrEscape)
        );
        assert!(is_stateid_valid(7, 7, 10, 11, 0xdead_beef, 0xdead_beef));
        assert!(!is_stateid_valid(7, 6, 10, 11, 0xdead_beef, 0xdead_beef));
        assert!(!is_stateid_valid(7, 7, 10, 10, 0xdead_beef, 0xdead_beef));
        assert!(!is_stateid_valid(7, 7, 10, 11, 0xdead_beef, 0xdead_babe));
        assert!(!is_stateid_valid(7, 7, u32::MAX, 0, 1, 1));
    }
}
