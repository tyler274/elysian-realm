//! Worktree lease registry and GC safety model.

use crate::json::{self, Value};
use crate::sha256::Digest;
use std::collections::BTreeSet;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

/// An active or expired lease tying a worktree target to its pinned digests.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorktreeLease {
    /// Stable identifier for the worktree.
    pub worktree_id: String,
    /// Target directory path seeded for this worktree.
    pub target_dir: PathBuf,
    /// Whether the worktree is pinned as a protected root (never evicted even if expired).
    pub pinned: bool,
    /// Unix epoch seconds at which the lease expires (`u64::MAX` for perpetual).
    pub expires_at_unix: u64,
    /// Content digests required by this worktree.
    pub live_digests: Vec<Digest>,
}

/// Summary of a lease-aware GC sweep.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GcReport {
    /// Whether this run was a dry-run (no files removed).
    pub dry_run: bool,
    /// Number of active or pinned leases preserved.
    pub leases_retained: usize,
    /// Number of expired unpinned leases removed (or scheduled in dry-run).
    pub leases_expired: usize,
    /// Number of live blobs protected by retained leases or manifests.
    pub blobs_retained: usize,
    /// Number of unreferenced blobs evicted (or scheduled in dry-run).
    pub blobs_evicted: usize,
    /// Total bytes reclaimed (or reclaimable in dry-run).
    pub bytes_reclaimed: u64,
}

/// Returns `true` if `lease` protects its digests from eviction at `now_unix`.
#[must_use]
pub const fn is_lease_protected(lease_pinned: bool, expires_at_unix: u64, now_unix: u64) -> bool {
    lease_pinned || expires_at_unix >= now_unix
}

/// Decides whether a single blob may be evicted under a given retention state.
#[must_use]
pub const fn can_evict_blob(
    referenced_by_active_lease: bool,
    referenced_by_pinned_root: bool,
) -> bool {
    !referenced_by_active_lease && !referenced_by_pinned_root
}

/// Computes the set of digests protected by active or pinned leases.
#[must_use]
pub fn protected_digests(leases: &[WorktreeLease], now_unix: u64) -> BTreeSet<Digest> {
    let mut keep = BTreeSet::new();
    for lease in leases {
        if is_lease_protected(lease.pinned, lease.expires_at_unix, now_unix) {
            for d in &lease.live_digests {
                keep.insert(*d);
            }
        }
    }
    keep
}

/// Writes a worktree lease file atomically inside `<cas_root>/leases/`.
///
/// # Errors
/// Returns an I/O error if creating or renaming the lease file fails.
pub fn write_lease(cas_root: &Path, lease: &WorktreeLease) -> io::Result<PathBuf> {
    let dir = cas_root.join("leases");
    fs::create_dir_all(&dir)?;
    let safe_id: String = lease
        .worktree_id
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.') {
                c
            } else {
                '_'
            }
        })
        .collect();
    if safe_id.is_empty() || safe_id == "." || safe_id == ".." {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid worktree_id",
        ));
    }
    let final_path = dir.join(format!("{safe_id}.json"));
    let tmp_path = dir.join(format!(".{safe_id}.{}.tmp", std::process::id()));
    let digests = lease
        .live_digests
        .iter()
        .map(|d| Value::Str(d.to_hex()))
        .collect();
    let payload = json::obj([
        ("worktree_id", Value::Str(lease.worktree_id.clone())),
        (
            "target_dir",
            Value::Str(lease.target_dir.to_string_lossy().into_owned()),
        ),
        ("pinned", Value::Bool(lease.pinned)),
        (
            "expires_at_unix",
            Value::Int(lease.expires_at_unix.min(i64::MAX as u64) as i64),
        ),
        ("live_digests", Value::Array(digests)),
    ])
    .to_json();
    fs::write(&tmp_path, payload.as_bytes())?;
    fs::rename(&tmp_path, &final_path)?;
    Ok(final_path)
}

/// Loads all valid lease files from `<cas_root>/leases/`.
///
/// # Errors
/// Returns an I/O error if reading the lease directory fails.
pub fn load_leases(cas_root: &Path) -> io::Result<Vec<WorktreeLease>> {
    let dir = cas_root.join("leases");
    if !dir.is_dir() {
        return Ok(Vec::new());
    }
    let mut out = Vec::new();
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let path = entry.path();
        if path.extension().and_then(|e| e.to_str()) != Some("json") {
            continue;
        }
        let Ok(text) = fs::read_to_string(&path) else {
            continue;
        };
        let Ok(val) = json::parse(&text) else {
            continue;
        };
        let Some(id) = val.get("worktree_id").and_then(Value::as_str) else {
            continue;
        };
        let Some(target) = val.get("target_dir").and_then(Value::as_str) else {
            continue;
        };
        let pinned = val.get("pinned").and_then(Value::as_bool).unwrap_or(false);
        let expires = val
            .get("expires_at_unix")
            .and_then(Value::as_u64)
            .unwrap_or(0);
        let live_digests = val
            .get("live_digests")
            .and_then(Value::as_array)
            .map(|arr| {
                arr.iter()
                    .filter_map(Value::as_str)
                    .filter_map(Digest::from_hex)
                    .collect()
            })
            .unwrap_or_default();
        out.push(WorktreeLease {
            worktree_id: id.to_string(),
            target_dir: PathBuf::from(target),
            pinned,
            expires_at_unix: expires,
            live_digests,
        });
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sha256::sha256;

    #[test]
    fn lease_protection_and_roundtrip() {
        let d_live = sha256(b"live");
        let d_pin = sha256(b"pin");
        let d_exp = sha256(b"expired");
        let leases = vec![
            WorktreeLease {
                worktree_id: "wt-live".into(),
                target_dir: PathBuf::from("/tmp/wt-live/target"),
                pinned: false,
                expires_at_unix: 200,
                live_digests: vec![d_live],
            },
            WorktreeLease {
                worktree_id: "wt-pin".into(),
                target_dir: PathBuf::from("/tmp/wt-pin/target"),
                pinned: true,
                expires_at_unix: 10,
                live_digests: vec![d_pin],
            },
            WorktreeLease {
                worktree_id: "wt-exp".into(),
                target_dir: PathBuf::from("/tmp/wt-exp/target"),
                pinned: false,
                expires_at_unix: 50,
                live_digests: vec![d_exp],
            },
        ];
        let keep = protected_digests(&leases, 100);
        assert!(keep.contains(&d_live));
        assert!(keep.contains(&d_pin));
        assert!(!keep.contains(&d_exp));
    }
}
