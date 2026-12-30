//! BuildKit DAG cycle validator and OCI manifest / layer path validator
//! blocking zip-slip, `.zfs` escape, invalid digests, and duplicate layers.

use alloc::vec;
use alloc::vec::Vec;

use crate::CriError;

/// Maximum allowed nodes in a BuildKit build DAG.
pub const MAX_DAG_NODES: usize = 128;
/// Maximum allowed layers in an OCI image manifest.
pub const MAX_LAYERS: usize = 128;
/// Maximum byte length of a relative OCI archive path.
pub const MAX_OCI_PATH_LEN: usize = 256;

/// Validates a relative OCI archive/layer path (blocks zip-slip and `.zfs`).
pub fn is_safe_oci_rel_path(path: &str) -> bool {
    let bytes = path.as_bytes();
    if bytes.is_empty() || bytes.len() > MAX_OCI_PATH_LEN {
        return false;
    }
    if bytes[0] == b'/' || bytes[bytes.len() - 1] == b'/' {
        return false;
    }
    if bytes.iter().any(|&b| b == b'\\' || b < 0x20 || b == 0x7F) {
        return false;
    }
    for seg in path.split('/') {
        if seg.is_empty()
            || seg == "."
            || seg == ".."
            || seg.as_bytes().eq_ignore_ascii_case(b".zfs")
        {
            return false;
        }
    }
    true
}

/// Fallible wrapper around [`is_safe_oci_rel_path`].
pub fn validate_oci_rel_path(path: &str) -> Result<&str, CriError> {
    if is_safe_oci_rel_path(path) {
        Ok(path)
    } else {
        Err(CriError::InvalidOciPath)
    }
}

/// Validates a strict lowercase `sha256:<64 hex>` OCI digest string.
pub fn is_valid_oci_digest(digest: &str) -> bool {
    let Some(hex) = digest.strip_prefix("sha256:") else {
        return false;
    };
    if hex.len() != 64 {
        return false;
    }
    hex.bytes()
        .all(|b| b.is_ascii_digit() || matches!(b, b'a'..=b'f'))
}

/// OCI manifest layer entry.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct OciLayer<'a> {
    /// Strict `sha256:<64 lowercase hex>` layer digest.
    pub digest: &'a str,
    /// Uncompressed layer size in bytes (`> 0`).
    pub size_bytes: u64,
}

/// Validates an OCI manifest: non-empty, `<= MAX_LAYERS`, valid digests,
/// non-zero sizes, and zero duplicate layer digests.
pub fn validate_oci_manifest(layers: &[OciLayer<'_>]) -> Result<(), CriError> {
    if layers.is_empty() || layers.len() > MAX_LAYERS {
        return Err(CriError::InvalidManifest);
    }
    let mut i = 0;
    while i < layers.len() {
        let layer = layers[i];
        if !is_valid_oci_digest(layer.digest) {
            return Err(CriError::InvalidOciDigest);
        }
        if layer.size_bytes == 0 {
            return Err(CriError::InvalidManifest);
        }
        let mut j = i + 1;
        while j < layers.len() {
            if layers[j].digest == layer.digest {
                return Err(CriError::InvalidManifest);
            }
            j += 1;
        }
        i += 1;
    }
    Ok(())
}

/// BuildKit DAG node listing indices of its direct dependencies.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DagNode<'a> {
    /// Dependency node indices (must be `< nodes.len()` and acyclic).
    pub deps: &'a [usize],
}

/// Validates a BuildKit DAG using iterative 3-color DFS (zero recursion stack DoS).
///
/// Rejects empty DAGs, `> MAX_DAG_NODES`, out-of-range dependency indices,
/// self-loops, and cycles.
pub fn validate_buildkit_dag(nodes: &[DagNode<'_>]) -> Result<(), CriError> {
    let n = nodes.len();
    if n == 0 || n > MAX_DAG_NODES {
        return Err(CriError::InvalidDag);
    }
    for (idx, node) in nodes.iter().enumerate() {
        for &dep in node.deps {
            if dep >= n || dep == idx {
                return Err(CriError::InvalidDag);
            }
        }
    }
    // 0 = unvisited, 1 = visiting (on active stack), 2 = done.
    let mut color = vec![0u8; n];
    let mut stack: Vec<(usize, usize)> = Vec::new();
    for start in 0..n {
        if color[start] != 0 {
            continue;
        }
        color[start] = 1;
        stack.push((start, 0));
        while let Some((node_idx, next_dep_pos)) = stack.pop() {
            let deps = nodes[node_idx].deps;
            if next_dep_pos < deps.len() {
                stack.push((node_idx, next_dep_pos + 1));
                let dep = deps[next_dep_pos];
                match color[dep] {
                    1 => return Err(CriError::InvalidDag),
                    0 => {
                        color[dep] = 1;
                        stack.push((dep, 0));
                    }
                    _ => {}
                }
            } else {
                color[node_idx] = 2;
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const D1: &str = "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    const D2: &str = "sha256:fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210";

    #[test]
    fn oci_path_and_manifest_validation() {
        assert!(validate_oci_rel_path("usr/bin/app").is_ok());
        for bad in [
            "",
            "/etc/passwd",
            "dir/",
            "a//b",
            "../escape",
            "a/../../b",
            "a/./b",
            "a/.zfs/snapshot/s1",
            "a/.ZFS/snapshot/s1",
            "a\\b",
            "a\nb",
        ] {
            assert_eq!(validate_oci_rel_path(bad), Err(CriError::InvalidOciPath));
        }

        let good = [
            OciLayer {
                digest: D1,
                size_bytes: 4096,
            },
            OciLayer {
                digest: D2,
                size_bytes: 8192,
            },
        ];
        assert!(validate_oci_manifest(&good).is_ok());
        let dup = [good[0], good[0]];
        assert_eq!(validate_oci_manifest(&dup), Err(CriError::InvalidManifest));
        assert!(!is_valid_oci_digest(
            "sha256:0123456789ABCDEF0123456789abcdef0123456789abcdef0123456789abcdef"
        ));
    }

    #[test]
    fn buildkit_dag_rejects_cycles_and_self_loops() {
        let acyclic = [
            DagNode { deps: &[] },
            DagNode { deps: &[0] },
            DagNode { deps: &[0, 1] },
        ];
        assert!(validate_buildkit_dag(&acyclic).is_ok());

        let cyclic = [DagNode { deps: &[1] }, DagNode { deps: &[0] }];
        assert_eq!(validate_buildkit_dag(&cyclic), Err(CriError::InvalidDag));

        let self_loop = [DagNode { deps: &[0] }];
        assert_eq!(validate_buildkit_dag(&self_loop), Err(CriError::InvalidDag));

        let oob = [DagNode { deps: &[5] }];
        assert_eq!(validate_buildkit_dag(&oob), Err(CriError::InvalidDag));
    }
}
