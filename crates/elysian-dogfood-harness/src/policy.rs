//! Storage-root isolation, ambient-secret rejection, and nested-virt
//! composition with `elysian-nested-virt-oracle`.

use elysian_nested_virt_oracle::{
    NestedCaps, OracleError, PhysRange, check_l1_l2_dma_isolation, negotiate_l2_caps,
};

use crate::DogfoodError;

/// Base dataset prefix for host-side dogfood clones, caches, and temp files.
pub const AGENTS_HOST_PREFIX: &str = "/agents/elysian/host";
/// Required root prefix for ephemeral L1 dogfood clones.
pub const AGENTS_WORK_PREFIX: &str = "/agents/elysian/host/work";
/// Required root prefix for dogfood `TMPDIR`.
pub const AGENTS_TMP_PREFIX: &str = "/agents/elysian/host/tmp";
/// Required root prefix for dogfood `CARGO_TARGET_DIR`.
pub const AGENTS_CACHE_PREFIX: &str = "/agents/elysian/host/cache";
/// Required root prefix for L1/L2 VM disk images.
pub const AGENTS_VMS_PREFIX: &str = "/agents/elysian/vms";
/// Maximum allowed path byte length.
pub const MAX_PATH_LEN: usize = 256;

/// Forbidden host roots that L1 dogfood environments must never mount or target.
pub const FORBIDDEN_HOST_PREFIXES: [&str; 7] = [
    "/tmp",
    "/rpool",
    "/etc/nixos",
    "/boot",
    "/efi",
    "/var/lib/sbctl",
    "/dev/sdd",
];

/// Forbidden credential/key path fragments rejected unconditionally.
pub const FORBIDDEN_SECRET_FRAGMENTS: [&str; 5] = [
    ".cargo/credentials",
    ".ssh/id_",
    "pat.token",
    "slicer_key.pem",
    "slicer_cert.pem",
];

/// Complete L1 sub-host dogfood environment specification.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DogfoodEnvConfig<'a> {
    /// Ephemeral repository clone directory under [`AGENTS_WORK_PREFIX`].
    pub work_dir: &'a str,
    /// Temporary directory under [`AGENTS_TMP_PREFIX`].
    pub tmp_dir: &'a str,
    /// Cargo target directory under [`AGENTS_CACHE_PREFIX`].
    pub cargo_target_dir: &'a str,
    /// L1/L2 VM disk directory under [`AGENTS_VMS_PREFIX`].
    pub vm_disk_dir: &'a str,
    /// `L0` host hypervisor capability vector.
    pub l0_caps: NestedCaps,
    /// `L1` sub-host hypervisor capability vector.
    pub l1_caps: NestedCaps,
    /// Requested nested virtualization depth (`1` or `2`).
    pub requested_depth: u8,
    /// `L0` host physical memory range.
    pub l0_host_range: PhysRange,
    /// `L1` sub-host physical memory range (disjoint from `l0_host_range`).
    pub l1_range: PhysRange,
    /// `L2` nested guest physical memory range (disjoint from `L0`/`L1`).
    pub l2_range: PhysRange,
    /// `L2` DMA mapping range (contained strictly within `l2_range`).
    pub l2_dma_mapping: PhysRange,
}

/// Returns `true` when `path` equals `prefix` or sits strictly beneath `prefix/`.
/// Prevents sibling prefix confusion such as `/agents/elysian/host-evil`.
#[must_use]
pub fn has_path_prefix_boundary(path: &str, prefix: &str) -> bool {
    let pb = path.as_bytes();
    let pr = prefix.as_bytes();
    if pb.len() < pr.len() {
        return false;
    }
    let mut i = 0usize;
    while i < pr.len() {
        if pb[i] != pr[i] {
            return false;
        }
        i += 1;
    }
    pb.len() == pr.len() || pb[pr.len()] == b'/'
}

fn contains_bytes(haystack: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() {
        return true;
    }
    if haystack.len() < needle.len() {
        return false;
    }
    let mut i = 0usize;
    while i + needle.len() <= haystack.len() {
        let mut j = 0usize;
        while j < needle.len() && haystack[i + j] == needle[j] {
            j += 1;
        }
        if j == needle.len() {
            return true;
        }
        i += 1;
    }
    false
}

/// Validates a POSIX absolute path against length, character, traversal,
/// forbidden-host, secret-fragment, and segment-boundary prefix rules.
pub fn validate_storage_path(path: &str, required_prefix: &str) -> Result<(), DogfoodError> {
    let bytes = path.as_bytes();
    if bytes.is_empty() || required_prefix.is_empty() {
        return Err(DogfoodError::EmptyInput);
    }
    if bytes.len() > MAX_PATH_LEN {
        return Err(DogfoodError::PathTooLong);
    }
    if bytes[0] != b'/' {
        return Err(DogfoodError::OutsideAllowedPrefix);
    }

    let mut seg_start = 1usize;
    let mut i = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        if b <= 0x20
            || b == 0x7F
            || matches!(
                b,
                b'\\' | b'"' | b'\'' | b'`' | b'$' | b';' | b'|' | b'&' | b'<' | b'>'
            )
        {
            return Err(DogfoodError::InvalidPathChars);
        }
        if b == b'/' && i > 0 {
            let seg = &bytes[seg_start..i];
            if seg.is_empty() || seg == b"." || seg == b".." {
                return Err(DogfoodError::PathTraversal);
            }
            seg_start = i + 1;
        }
        i += 1;
    }
    let tail = &bytes[seg_start..];
    if tail == b"." || tail == b".." {
        return Err(DogfoodError::PathTraversal);
    }

    for forbidden in FORBIDDEN_HOST_PREFIXES {
        if has_path_prefix_boundary(path, forbidden) {
            return Err(DogfoodError::ForbiddenHostPath);
        }
    }
    for secret in FORBIDDEN_SECRET_FRAGMENTS {
        if contains_bytes(bytes, secret.as_bytes()) {
            return Err(DogfoodError::SecretPathForbidden);
        }
    }
    if !has_path_prefix_boundary(path, required_prefix) {
        return Err(DogfoodError::OutsideAllowedPrefix);
    }
    Ok(())
}

/// Validates a full [`DogfoodEnvConfig`], delegating nested-virt capability
/// negotiation and `L1`/`L2` DMA disjointness to `elysian-nested-virt-oracle`.
pub fn validate_dogfood_env(cfg: &DogfoodEnvConfig<'_>) -> Result<NestedCaps, DogfoodError> {
    validate_storage_path(cfg.work_dir, AGENTS_WORK_PREFIX)?;
    validate_storage_path(cfg.tmp_dir, AGENTS_TMP_PREFIX)?;
    validate_storage_path(cfg.cargo_target_dir, AGENTS_CACHE_PREFIX)?;
    validate_storage_path(cfg.vm_disk_dir, AGENTS_VMS_PREFIX)?;

    let negotiated = negotiate_l2_caps(cfg.l0_caps, cfg.l1_caps, cfg.requested_depth)
        .map_err(|_: OracleError| DogfoodError::NestedIsolationViolation)?;
    check_l1_l2_dma_isolation(
        cfg.l0_host_range,
        cfg.l1_range,
        cfg.l2_range,
        cfg.l2_dma_mapping,
    )
    .map_err(|_: OracleError| DogfoodError::NestedIsolationViolation)?;
    Ok(negotiated)
}

#[cfg(all(test, not(loom)))]
mod tests {
    use elysian_nested_virt_oracle::HypervisorBackend;

    use super::*;

    fn valid_caps() -> NestedCaps {
        NestedCaps {
            backend: HypervisorBackend::AmdSvm,
            nested_paging: true,
            iommu_passthrough: true,
            virtual_irq_accel: true,
            tso_mode: false,
            cet_shadow_stack_virt: false,
            confidential_vm: false,
            max_depth: 2,
        }
    }

    #[test]
    fn validates_storage_paths_and_blocks_escapes_and_secrets() {
        assert!(
            validate_storage_path("/agents/elysian/host/work/w80d", AGENTS_WORK_PREFIX).is_ok()
        );
        assert_eq!(
            validate_storage_path("/agents/elysian/host/work-evil/x", AGENTS_WORK_PREFIX),
            Err(DogfoodError::OutsideAllowedPrefix)
        );
        assert_eq!(
            validate_storage_path("/tmp/w80d", AGENTS_WORK_PREFIX),
            Err(DogfoodError::ForbiddenHostPath)
        );
        assert_eq!(
            validate_storage_path("/rpool/nixos/tmp", AGENTS_TMP_PREFIX),
            Err(DogfoodError::ForbiddenHostPath)
        );
        assert_eq!(
            validate_storage_path("/etc/nixos/flake.nix", AGENTS_HOST_PREFIX),
            Err(DogfoodError::ForbiddenHostPath)
        );
        assert_eq!(
            validate_storage_path(
                "/agents/elysian/host/work/../cache/target",
                AGENTS_WORK_PREFIX
            ),
            Err(DogfoodError::PathTraversal)
        );
        assert_eq!(
            validate_storage_path(
                "/agents/elysian/host/work/.cargo/credentials.toml",
                AGENTS_WORK_PREFIX
            ),
            Err(DogfoodError::SecretPathForbidden)
        );
        assert_eq!(
            validate_storage_path("/agents/elysian/host/work/a;rm", AGENTS_WORK_PREFIX),
            Err(DogfoodError::InvalidPathChars)
        );
    }

    #[test]
    fn composes_nested_virt_oracle_caps_and_dma_isolation() {
        let caps = valid_caps();
        let ok = DogfoodEnvConfig {
            work_dir: "/agents/elysian/host/work/w80d",
            tmp_dir: "/agents/elysian/host/tmp",
            cargo_target_dir: "/agents/elysian/host/cache/target",
            vm_disk_dir: "/agents/elysian/vms/l1-dogfood",
            l0_caps: caps,
            l1_caps: caps,
            requested_depth: 2,
            l0_host_range: PhysRange {
                start: 0x0000_1000,
                end: 0x1000_0000,
            },
            l1_range: PhysRange {
                start: 0x1000_0000,
                end: 0x2000_0000,
            },
            l2_range: PhysRange {
                start: 0x2000_0000,
                end: 0x3000_0000,
            },
            l2_dma_mapping: PhysRange {
                start: 0x2100_0000,
                end: 0x2200_0000,
            },
        };
        assert!(validate_dogfood_env(&ok).is_ok());

        // Overlapping L1/L2 ranges must fail closed.
        let overlap = DogfoodEnvConfig {
            l2_range: PhysRange {
                start: 0x1800_0000,
                end: 0x2800_0000,
            },
            ..ok
        };
        assert_eq!(
            validate_dogfood_env(&overlap),
            Err(DogfoodError::NestedIsolationViolation)
        );
    }
}
