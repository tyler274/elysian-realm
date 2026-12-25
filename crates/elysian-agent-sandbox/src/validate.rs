//! Strict allowlisted validation for `worker-id`, snapshot labels, profile
//! names, ZFS dataset paths under `agents/elysian/`, and relative subpaths.
//!
//! Blocks shell metacharacters, NUL/control bytes, absolute paths, `..`
//! traversal, and `.zfs` / `.zfs/snapshot` escapes.

use crate::SandboxError;

/// Maximum length in bytes for a worker identifier.
pub const MAX_WORKER_ID_LEN: usize = 48;
/// Maximum length in bytes for a snapshot label.
pub const MAX_SNAPSHOT_LABEL_LEN: usize = 64;
/// Maximum length in bytes for a sandbox profile name.
pub const MAX_PROFILE_LEN: usize = 48;
/// Maximum length in bytes for a ZFS dataset path.
pub const MAX_DATASET_LEN: usize = 192;
/// Maximum length in bytes for a relative subpath.
pub const MAX_SUBPATH_LEN: usize = 256;
/// Required ZFS dataset prefix for all Elysian agent sandbox datasets.
pub const AGENTS_ROOT_DATASET: &str = "agents/elysian";
const AGENTS_ROOT_PREFIX: &str = "agents/elysian/";

#[inline]
const fn is_lower_alnum(b: u8) -> bool {
    b.is_ascii_lowercase() || b.is_ascii_digit()
}

#[inline]
const fn is_label_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'.' || b == b'_' || b == b'-'
}

/// Validates a worker identifier byte slice without heap allocation.
///
/// Rules:
/// - Length `1..=48`.
/// - First and last byte must be `[a-z0-9]`.
/// - Interior bytes must be `[a-z0-9_-]`.
/// - Consecutive `--` is rejected (prevents option-like tokens).
pub const fn is_valid_worker_id_bytes(bytes: &[u8]) -> bool {
    let len = bytes.len();
    if len == 0 || len > MAX_WORKER_ID_LEN {
        return false;
    }
    if !is_lower_alnum(bytes[0]) || !is_lower_alnum(bytes[len - 1]) {
        return false;
    }
    let mut i = 0;
    while i < len {
        let b = bytes[i];
        if !(is_lower_alnum(b) || b == b'-' || b == b'_') {
            return false;
        }
        if i > 0 && b == b'-' && bytes[i - 1] == b'-' {
            return false;
        }
        i += 1;
    }
    true
}

/// Validates a worker identifier string.
pub fn validate_worker_id(id: &str) -> Result<&str, SandboxError> {
    if is_valid_worker_id_bytes(id.as_bytes()) {
        Ok(id)
    } else {
        Err(SandboxError::InvalidWorkerId)
    }
}

/// Validates a sandbox profile name (`[a-z0-9]`, internal `-`, len `1..=48`).
pub const fn is_valid_profile_bytes(bytes: &[u8]) -> bool {
    let len = bytes.len();
    if len == 0 || len > MAX_PROFILE_LEN {
        return false;
    }
    if !is_lower_alnum(bytes[0]) || !is_lower_alnum(bytes[len - 1]) {
        return false;
    }
    let mut i = 0;
    while i < len {
        let b = bytes[i];
        if !(is_lower_alnum(b) || b == b'-') {
            return false;
        }
        if i > 0 && b == b'-' && bytes[i - 1] == b'-' {
            return false;
        }
        i += 1;
    }
    true
}

/// Validates a sandbox profile name string.
pub fn validate_profile_name(name: &str) -> Result<&str, SandboxError> {
    if is_valid_profile_bytes(name.as_bytes()) {
        Ok(name)
    } else {
        Err(SandboxError::InvalidProfileName)
    }
}

#[inline]
fn contains_zfs_segment_ci(seg: &[u8]) -> bool {
    seg.eq_ignore_ascii_case(b".zfs")
}

/// Validates a ZFS snapshot label.
///
/// Rejects empty strings, `> 64` bytes, leading `.` or `-`, `..`, `.zfs`
/// (case-insensitive), `/`, `@`, whitespace, and shell metacharacters.
pub fn validate_snapshot_label(label: &str) -> Result<&str, SandboxError> {
    let bytes = label.as_bytes();
    let len = bytes.len();
    if len == 0 || len > MAX_SNAPSHOT_LABEL_LEN {
        return Err(SandboxError::InvalidSnapshotLabel);
    }
    if bytes[0] == b'.' || bytes[0] == b'-' {
        return Err(SandboxError::InvalidSnapshotLabel);
    }
    if bytes.windows(2).any(|w| w == b"..") {
        return Err(SandboxError::InvalidSnapshotLabel);
    }
    if !bytes.iter().copied().all(is_label_char) {
        return Err(SandboxError::InvalidSnapshotLabel);
    }
    if contains_zfs_segment_ci(bytes) {
        return Err(SandboxError::InvalidSnapshotLabel);
    }
    Ok(label)
}

/// Pure check confirming whether a path segment is forbidden (empty, `.`, `..`,
/// `.zfs` case-insensitive, or contains non-allowlisted characters).
pub fn is_safe_path_segment(seg: &[u8]) -> bool {
    if seg.is_empty() || seg == b"." || seg == b".." || contains_zfs_segment_ci(seg) {
        return false;
    }
    if seg[0] == b'-' {
        return false;
    }
    seg.iter().copied().all(is_label_char)
}

/// Validates a ZFS dataset name under `agents/elysian/`.
///
/// Accepts either `agents/elysian` exactly or `agents/elysian/<seg>[/<seg>...]`
/// where every segment satisfies [`is_safe_path_segment`]. Blocks `.zfs`,
/// `..`, `//`, trailing `/`, `@snapshot`, shell metacharacters, and escapes
/// outside `agents/elysian/`.
pub fn validate_dataset_name(dataset: &str) -> Result<&str, SandboxError> {
    if dataset.len() > MAX_DATASET_LEN {
        return Err(SandboxError::InvalidDatasetName);
    }
    if dataset == AGENTS_ROOT_DATASET {
        return Ok(dataset);
    }
    let Some(rest) = dataset.strip_prefix(AGENTS_ROOT_PREFIX) else {
        return Err(SandboxError::InvalidDatasetName);
    };
    if rest.is_empty() {
        return Err(SandboxError::InvalidDatasetName);
    }
    for seg in rest.split('/') {
        if !is_safe_path_segment(seg.as_bytes()) {
            return Err(SandboxError::InvalidDatasetName);
        }
    }
    Ok(dataset)
}

/// Validates a relative subpath inside a worker sandbox or cache directory.
pub fn validate_relative_subpath(subpath: &str) -> Result<&str, SandboxError> {
    if subpath.is_empty() || subpath.len() > MAX_SUBPATH_LEN {
        return Err(SandboxError::InvalidSubpath);
    }
    if subpath.starts_with('/') || subpath.ends_with('/') {
        return Err(SandboxError::InvalidSubpath);
    }
    if subpath.contains('\\') || subpath.contains('\0') {
        return Err(SandboxError::InvalidSubpath);
    }
    for seg in subpath.split('/') {
        if !is_safe_path_segment(seg.as_bytes()) {
            return Err(SandboxError::InvalidSubpath);
        }
    }
    Ok(subpath)
}

/// Builds a canonical worker dataset path `agents/elysian/workers/<worker-id>`.
pub fn worker_dataset(root: &str, worker_id: &str) -> Result<String, SandboxError> {
    let root = validate_dataset_name(root)?;
    let worker_id = validate_worker_id(worker_id)?;
    let full = format!("{root}/workers/{worker_id}");
    validate_dataset_name(&full)?;
    Ok(full)
}

/// Builds a canonical ZFS snapshot specification `<dataset>@<label>`.
pub fn snapshot_spec(dataset: &str, label: &str) -> Result<String, SandboxError> {
    let dataset = validate_dataset_name(dataset)?;
    let label = validate_snapshot_label(label)?;
    Ok(format!("{dataset}@{label}"))
}

/// Rejects any candidate path that escapes `root` via prefix mismatch, `..`,
/// `.zfs`, NUL bytes, or non-allowlisted segments.
pub fn validate_contained_dataset(root: &str, candidate: &str) -> Result<(), SandboxError> {
    let root = validate_dataset_name(root)?;
    let candidate = validate_dataset_name(candidate)?;
    if candidate == root {
        return Ok(());
    }
    let Some(rest) = candidate.strip_prefix(root) else {
        return Err(SandboxError::InvalidDatasetName);
    };
    if !rest.starts_with('/') {
        return Err(SandboxError::InvalidDatasetName);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn worker_id_allowlist() {
        assert!(validate_worker_id("worker-1").is_ok());
        assert!(validate_worker_id("elysia_dev0").is_ok());
        assert!(validate_worker_id("a").is_ok());

        for bad in [
            "",
            "-lead",
            "trail-",
            "double--dash",
            "Upper",
            "a/b",
            "../x",
            "w;id",
            "w$(id)",
            "w`id`",
            "w space",
            "w.dot",
            "w\0x",
        ] {
            assert!(validate_worker_id(bad).is_err(), "should reject {bad:?}");
        }
        assert!(validate_worker_id(&"a".repeat(MAX_WORKER_ID_LEN + 1)).is_err());
    }

    #[test]
    fn snapshot_label_blocks_escape_and_shell() {
        assert!(validate_snapshot_label("pre-edit_01.ok").is_ok());
        for bad in [
            "",
            ".hidden",
            "-flag",
            "a..b",
            "a/b",
            "a@b",
            ".zfs",
            ".ZFS",
            "snap;rm",
            "snap$(x)",
            "snap name",
        ] {
            assert!(
                validate_snapshot_label(bad).is_err(),
                "should reject {bad:?}"
            );
        }
    }

    #[test]
    fn dataset_name_blocks_prefix_and_zfs_traversal() {
        assert!(validate_dataset_name("agents/elysian").is_ok());
        assert!(validate_dataset_name("agents/elysian/workers/w1").is_ok());
        assert!(validate_dataset_name("agents/elysian/cache/sccache").is_ok());
        for bad in [
            "",
            "rpool/root",
            "agents/legacy/other/base",
            "agents/elysian/",
            "agents/elysian-evil/workers/w1",
            "agents/elysian/workers/../audit",
            "agents/elysian/workers/w1/.zfs/snapshot/s1",
            "agents/elysian/workers/w1/.ZFS/snapshot/s1",
            "agents/elysian/workers/w1@snap",
            "agents/elysian//workers/w1",
            "agents/elysian/workers/-bad",
            "agents/elysian/workers/w1;id",
        ] {
            assert!(validate_dataset_name(bad).is_err(), "should reject {bad:?}");
        }
    }

    #[test]
    fn contained_dataset_blocks_sibling_prefix() {
        assert!(
            validate_contained_dataset("agents/elysian/workers", "agents/elysian/workers/a1")
                .is_ok()
        );
        assert!(
            validate_contained_dataset("agents/elysian/workers", "agents/elysian/workers2/a1")
                .is_err()
        );
        assert!(
            validate_contained_dataset("agents/elysian/workers", "agents/elysian/audit").is_err()
        );
    }
}
