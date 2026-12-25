//! Post-push ZFS dataset snapshot hook with graceful non-ZFS fallback
//! (`DAB-1014`).

use std::process::Command;

/// Configures whether accepted pushes emit a ZFS snapshot or skip gracefully.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SnapshotMode {
    /// Invoke `zfs snapshot <dataset>@push-<sanitized_ref>-<short_oid>-<seq>`.
    Zfs {
        /// Target ZFS dataset name (for example `"rpool/forge/repos"`).
        dataset: String,
    },
    /// Graceful no-op fallback for non-ZFS filesystems and local tests.
    FallbackNoOp,
}

/// Structured outcome of executing the post-push snapshot hook.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SnapshotOutcome {
    /// Snapshot created successfully.
    Created {
        /// Full `<dataset>@<snap>` name.
        snapshot_name: String,
    },
    /// Snapshot skipped because ZFS is disabled or unavailable on this host.
    SkippedNonZfs {
        /// Human-readable reason.
        reason: String,
    },
    /// Snapshot creation attempted on an available ZFS binary and failed.
    Failed {
        /// Error detail.
        error: String,
    },
}

/// Validates and formats a deterministic ZFS snapshot name.
///
/// Returns `None` if `dataset`, `ref_name`, or `oid` is empty or contains
/// unsafe characters.
#[must_use]
pub fn format_snapshot_name(dataset: &str, ref_name: &str, oid: &str, seq: u64) -> Option<String> {
    if dataset.is_empty()
        || dataset.len() > 128
        || dataset.contains("..")
        || !dataset
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'/' | b'-' | b'_' | b'.'))
    {
        return None;
    }
    if oid.len() < 7 || !oid.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let short_oid = &oid[..8.min(oid.len())];
    let sanitized_ref: String = ref_name
        .chars()
        .take(48)
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.') {
                c
            } else {
                '-'
            }
        })
        .collect();
    if sanitized_ref.is_empty() {
        return None;
    }
    Some(format!("{dataset}@push-{sanitized_ref}-{short_oid}-{seq}"))
}

/// Executes the post-push snapshot hook according to `mode`.
#[must_use]
pub fn trigger_post_push_snapshot(
    mode: &SnapshotMode,
    ref_name: &str,
    oid: &str,
    seq: u64,
) -> SnapshotOutcome {
    let dataset = match mode {
        SnapshotMode::FallbackNoOp => {
            return SnapshotOutcome::SkippedNonZfs {
                reason: "fallback mode configured".to_owned(),
            };
        }
        SnapshotMode::Zfs { dataset } => dataset,
    };

    let Some(snapshot_name) = format_snapshot_name(dataset, ref_name, oid, seq) else {
        return SnapshotOutcome::Failed {
            error: "invalid snapshot naming parameters".to_owned(),
        };
    };

    match Command::new("zfs")
        .args(["snapshot", &snapshot_name])
        .output()
    {
        Ok(out) if out.status.success() => SnapshotOutcome::Created { snapshot_name },
        Ok(out) => {
            let stderr = String::from_utf8_lossy(&out.stderr).trim().to_owned();
            if stderr.contains("dataset does not exist")
                || stderr.contains("not a ZFS")
                || stderr.contains("no such pool")
            {
                SnapshotOutcome::SkippedNonZfs { reason: stderr }
            } else {
                SnapshotOutcome::Failed { error: stderr }
            }
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => SnapshotOutcome::SkippedNonZfs {
            reason: "zfs binary not found".to_owned(),
        },
        Err(err) => SnapshotOutcome::Failed {
            error: err.to_string(),
        },
    }
}

#[cfg(all(test, not(loom)))]
mod tests {
    use super::*;

    #[test]
    fn formats_valid_snapshot_names_and_rejects_bad_inputs() {
        let name = format_snapshot_name(
            "rpool/forge/demo",
            "refs/heads/main",
            "0123456789abcdef",
            42,
        )
        .expect("valid snapshot name");
        assert_eq!(name, "rpool/forge/demo@push-refs-heads-main-01234567-42");
        assert!(format_snapshot_name("../bad", "refs/heads/main", "01234567", 1).is_none());
        assert!(format_snapshot_name("rpool/forge", "refs/heads/main", "xyz", 1).is_none());
    }

    #[test]
    fn fallback_mode_skips_gracefully() {
        let out = trigger_post_push_snapshot(
            &SnapshotMode::FallbackNoOp,
            "refs/heads/main",
            "0123456789abcdef",
            1,
        );
        assert!(matches!(out, SnapshotOutcome::SkippedNonZfs { .. }));
    }
}
