//! Cargo-ZFS CAS mount policy enforcing read-only shared caches, strict
//! dataset/path validation, and safe ephemeral snapshot naming via
//! [`elysian_forge_git::snapshot::format_snapshot_name`].

use elysian_forge_git::snapshot::format_snapshot_name;

/// Maximum byte length of a guest mount target path.
pub const MAX_MOUNT_PATH_LEN: usize = 128;
/// Maximum byte length of a ZFS dataset name.
pub const MAX_DATASET_LEN: usize = 128;

/// Access mode requested for a runner mount.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum MountAccess {
    /// Immutable read-only bind/ZFS mount.
    ReadOnly,
    /// Ephemeral per-job writable scratch dataset.
    ReadWriteScratch,
}

/// Logical classification of a Cargo-ZFS CAS mount.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CasMountKind {
    /// Shared Cargo crates.io/registry cache (must be read-only).
    CargoRegistry,
    /// Shared Cargo git checkout cache (must be read-only).
    CargoGit,
    /// Shared content-addressed build artifact cache (must be read-only).
    SccacheCas,
    /// Per-job ephemeral build `target/` scratch space (may be read-write).
    TargetScratch,
}

impl CasMountKind {
    /// Returns `true` if this mount is shared across CI jobs and must be read-only.
    #[must_use]
    pub const fn is_shared_cas(self) -> bool {
        !matches!(self, Self::TargetScratch)
    }
}

/// Mount specification validated before launching an ephemeral CI runner.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CasMountSpec {
    /// Logical mount kind.
    pub kind: CasMountKind,
    /// Source ZFS dataset name (for example `"rpool/ci/cas/registry"`).
    pub source_dataset: String,
    /// Absolute mount path inside the guest (for example `"/cas/registry"`).
    pub target_path: String,
    /// Requested access mode.
    pub access: MountAccess,
}

/// Fail-closed policy errors returned by [`validate_cas_mount`] and
/// [`plan_ephemeral_snapshot_name`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CasPolicyError {
    /// Source dataset name failed length, traversal, or character validation.
    InvalidDataset,
    /// Target path was empty, relative, too long, contained `..`, or control bytes.
    InvalidTargetPath,
    /// Shared CAS dataset requested writable access.
    SharedCasMustBeReadOnly,
    /// Target path overlapped a protected host/system prefix.
    ProtectedPathOverlap,
    /// Ephemeral snapshot name parameters failed validation.
    SnapshotFormatFailed,
}

/// Pure scalar CAS access-mode check matching the Verus and Kani proofs.
#[must_use]
pub const fn is_cas_access_allowed(is_shared_cas: bool, is_read_only: bool) -> bool {
    !is_shared_cas || is_read_only
}

/// Validates a ZFS dataset name against traversal and unsafe characters.
#[must_use]
pub fn is_valid_dataset_name(dataset: &str) -> bool {
    !dataset.is_empty()
        && dataset.len() <= MAX_DATASET_LEN
        && !dataset.starts_with('/')
        && !dataset.ends_with('/')
        && !dataset.contains("..")
        && !dataset.contains("//")
        && dataset
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'/' | b'-' | b'_' | b'.'))
}

/// Validates an absolute guest target path and rejects protected prefixes.
#[must_use]
pub fn is_valid_target_path(path: &str) -> bool {
    !path.is_empty()
        && path.len() <= MAX_MOUNT_PATH_LEN
        && path.starts_with('/')
        && path != "/"
        && !path.contains("..")
        && !path.contains("//")
        && path
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'/' | b'-' | b'_' | b'.'))
}

/// Component-aware check detecting overlap with protected system prefixes.
#[must_use]
pub fn overlaps_protected_prefix(path: &str) -> bool {
    const PROTECTED: &[&str] = &[
        "/etc",
        "/boot",
        "/var/lib/sbctl",
        "/dev",
        "/proc",
        "/sys",
        "/root",
    ];
    PROTECTED.iter().any(|prefix| {
        path == *prefix
            || path
                .strip_prefix(prefix)
                .is_some_and(|rest| rest.starts_with('/'))
    })
}

/// Validates a single [`CasMountSpec`] fail-closed before runner launch.
pub fn validate_cas_mount(spec: &CasMountSpec) -> Result<(), CasPolicyError> {
    if !is_cas_access_allowed(
        spec.kind.is_shared_cas(),
        matches!(spec.access, MountAccess::ReadOnly),
    ) {
        return Err(CasPolicyError::SharedCasMustBeReadOnly);
    }
    if !is_valid_dataset_name(&spec.source_dataset) {
        return Err(CasPolicyError::InvalidDataset);
    }
    if !is_valid_target_path(&spec.target_path) {
        return Err(CasPolicyError::InvalidTargetPath);
    }
    if overlaps_protected_prefix(&spec.target_path) {
        return Err(CasPolicyError::ProtectedPathOverlap);
    }
    Ok(())
}

/// Delegates ephemeral per-run snapshot naming to
/// [`elysian_forge_git::snapshot::format_snapshot_name`].
pub fn plan_ephemeral_snapshot_name(
    dataset: &str,
    ref_name: &str,
    commit_oid: &str,
    run_id: u64,
) -> Result<String, CasPolicyError> {
    if !is_valid_dataset_name(dataset) {
        return Err(CasPolicyError::InvalidDataset);
    }
    format_snapshot_name(dataset, ref_name, commit_oid, run_id)
        .ok_or(CasPolicyError::SnapshotFormatFailed)
}

#[cfg(all(test, not(loom)))]
mod tests {
    use super::*;

    #[test]
    fn enforces_read_only_shared_cas_and_safe_paths() {
        let ro_registry = CasMountSpec {
            kind: CasMountKind::CargoRegistry,
            source_dataset: "rpool/ci/cas/registry".to_owned(),
            target_path: "/cas/registry".to_owned(),
            access: MountAccess::ReadOnly,
        };
        assert_eq!(validate_cas_mount(&ro_registry), Ok(()));

        let rw_registry = CasMountSpec {
            access: MountAccess::ReadWriteScratch,
            ..ro_registry.clone()
        };
        assert_eq!(
            validate_cas_mount(&rw_registry),
            Err(CasPolicyError::SharedCasMustBeReadOnly)
        );

        let rw_scratch = CasMountSpec {
            kind: CasMountKind::TargetScratch,
            source_dataset: "rpool/ci/runs/42".to_owned(),
            target_path: "/work/target".to_owned(),
            access: MountAccess::ReadWriteScratch,
        };
        assert_eq!(validate_cas_mount(&rw_scratch), Ok(()));

        let protected = CasMountSpec {
            target_path: "/etc/nixos".to_owned(),
            ..rw_scratch.clone()
        };
        assert_eq!(
            validate_cas_mount(&protected),
            Err(CasPolicyError::ProtectedPathOverlap)
        );

        let traversal = CasMountSpec {
            source_dataset: "rpool/../etc".to_owned(),
            ..ro_registry
        };
        assert_eq!(
            validate_cas_mount(&traversal),
            Err(CasPolicyError::InvalidDataset)
        );
    }

    #[test]
    fn delegates_snapshot_naming_to_forge_git() {
        let snap = plan_ephemeral_snapshot_name(
            "rpool/ci/cas/registry",
            "refs/heads/main",
            "abcdef0123456789",
            7,
        )
        .expect("valid snapshot");
        assert_eq!(
            snap,
            "rpool/ci/cas/registry@push-refs-heads-main-abcdef01-7"
        );
        assert_eq!(
            plan_ephemeral_snapshot_name("rpool/ci/cas/registry", "refs/heads/main", "not-hex", 7),
            Err(CasPolicyError::SnapshotFormatFailed)
        );
    }
}
