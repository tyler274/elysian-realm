//! ZFS host-to-VM delegation denylist, key-path, symlink, and RO-CAS auditor (`82B`).

use crate::AuditError;

/// Scoped dataset subtrees allowed for VM delegation under `agents/elysian/`.
pub const ALLOWED_ZFS_SUBTREES: &[&str] = &[
    "agents/elysian/cache",
    "agents/elysian/src",
    "agents/elysian/ci",
    "agents/elysian/forge",
    "agents/elysian/vms",
];

/// Read-only CAS dataset prefix where RW delegation is forbidden.
pub const RO_CAS_PREFIX: &str = "agents/elysian/cache";

/// Input request for validating a delegated ZFS path or dataset.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ZfsAccessRequest<'a> {
    /// Dataset or mount path requested for delegation.
    pub target: &'a str,
    /// Whether the caller requests read-write access.
    pub read_write: bool,
    /// Whether path resolution discovered a symlink escaping the delegated root.
    pub symlink_escapes_root: bool,
}

/// Pure scalar ZFS delegation decision kernel mirrored in Verus and Kani.
#[must_use]
pub const fn is_zfs_access_allowed(
    is_allowed_dataset: bool,
    is_protected_root: bool,
    has_traversal: bool,
    has_symlink_escape: bool,
    is_key_path: bool,
    is_rw: bool,
    is_ro_only_dataset: bool,
) -> bool {
    is_allowed_dataset
        && !is_protected_root
        && !has_traversal
        && !has_symlink_escape
        && !is_key_path
        && !(is_rw && is_ro_only_dataset)
}

fn contains_encoded_trick(lower: &str) -> bool {
    lower.contains("%2e") || lower.contains("%2f") || lower.contains("%5c") || lower.contains("%00")
}

fn has_traversal_or_zfs_escape(raw: &str, lower: &str) -> bool {
    if raw.contains('\0') || raw.contains('\\') || contains_encoded_trick(lower) {
        return true;
    }
    if lower.contains(".zfs/..") || lower.contains("/.zfs") || lower.starts_with(".zfs") {
        return true;
    }
    raw.split('/').any(|seg| seg == "..")
}

fn is_protected_host_target(lower: &str) -> bool {
    let trimmed = lower.trim_start_matches('/');
    trimmed == "rpool"
        || trimmed.starts_with("rpool/")
        || trimmed == "boot"
        || trimmed.starts_with("boot/")
        || trimmed == "etc/nixos"
        || trimmed.starts_with("etc/nixos/")
        || trimmed == "var/lib/sbctl"
        || trimmed.starts_with("var/lib/sbctl/")
        || trimmed == "dev/sdd"
        || trimmed.starts_with("dev/sdd")
}

fn is_key_material_path(lower: &str) -> bool {
    lower.contains("encryptionkey")
        || lower.contains("keylocation")
        || lower.contains("pat.token")
        || lower.ends_with(".key")
        || lower.ends_with(".pem")
}

fn matches_allowed_subtree(raw: &str) -> bool {
    let normalized = raw.trim_start_matches('/');
    ALLOWED_ZFS_SUBTREES
        .iter()
        .any(|prefix| normalized == *prefix || normalized.starts_with(&format!("{prefix}/")))
}

fn is_ro_only_target(raw: &str) -> bool {
    let normalized = raw.trim_start_matches('/');
    normalized == RO_CAS_PREFIX
        || normalized.starts_with(&format!("{RO_CAS_PREFIX}/"))
        || normalized.contains('@')
}

/// Validates a host-to-VM ZFS delegation request, failing closed on any bypass.
pub fn validate_zfs_access(req: ZfsAccessRequest<'_>) -> Result<(), AuditError> {
    if req.target.is_empty() || req.target.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return Err(AuditError::InvalidPath);
    }
    let lower = req.target.to_ascii_lowercase();
    let has_traversal = has_traversal_or_zfs_escape(req.target, &lower);
    let is_protected = is_protected_host_target(&lower);
    let is_key = is_key_material_path(&lower);
    let is_allowed = matches_allowed_subtree(req.target);
    let is_ro_only = is_ro_only_target(req.target);

    if !is_zfs_access_allowed(
        is_allowed,
        is_protected,
        has_traversal,
        req.symlink_escapes_root,
        is_key,
        req.read_write,
        is_ro_only,
    ) {
        if has_traversal || req.symlink_escapes_root {
            return Err(AuditError::TraversalOrEscape);
        }
        if is_protected || is_key {
            return Err(AuditError::ProtectedTargetDenied);
        }
        if req.read_write && is_ro_only {
            return Err(AuditError::ReadOnlyDataset);
        }
        if !is_allowed {
            return Err(AuditError::OutsideAllowedScope);
        }
        return Err(AuditError::ReadOnlyDataset);
    }
    Ok(())
}

#[cfg(all(test, not(loom)))]
mod tests {
    use super::*;

    #[test]
    fn allows_valid_scoped_delegations() {
        assert_eq!(
            validate_zfs_access(ZfsAccessRequest {
                target: "agents/elysian/cache/nix",
                read_write: false,
                symlink_escapes_root: false,
            }),
            Ok(())
        );
        assert_eq!(
            validate_zfs_access(ZfsAccessRequest {
                target: "agents/elysian/src/w82-clone",
                read_write: true,
                symlink_escapes_root: false,
            }),
            Ok(())
        );
    }

    #[test]
    fn blocks_protected_roots_keys_and_escapes() {
        let denied = [
            "rpool",
            "rpool/nixos/var/lib",
            "/boot/EFI",
            "/etc/nixos/secrets",
            "/var/lib/sbctl/keys",
            "/dev/sdd1",
            "agents/elysian/src/../../rpool",
            "agents/elysian/src/.zfs/../secret",
            "agents/elysian/src/%2e%2e/rpool",
            "agents/elysian/ci/pat.token",
            "agents/elysian/vms/disk.key",
            "agents/elysian/vms/cert.pem",
            "agents/elysian/src/raw\\escape",
        ];
        for target in denied {
            assert!(
                validate_zfs_access(ZfsAccessRequest {
                    target,
                    read_write: false,
                    symlink_escapes_root: false,
                })
                .is_err(),
                "expected deny for {target}"
            );
        }
        assert_eq!(
            validate_zfs_access(ZfsAccessRequest {
                target: "agents/elysian/cache/cas",
                read_write: true,
                symlink_escapes_root: false,
            }),
            Err(AuditError::ReadOnlyDataset)
        );
        assert_eq!(
            validate_zfs_access(ZfsAccessRequest {
                target: "agents/elysian/src/ok",
                read_write: true,
                symlink_escapes_root: true,
            }),
            Err(AuditError::TraversalOrEscape)
        );
        assert_eq!(
            validate_zfs_access(ZfsAccessRequest {
                target: "agents/elysian/src@snap1",
                read_write: true,
                symlink_escapes_root: false,
            }),
            Err(AuditError::ReadOnlyDataset)
        );
    }
}
