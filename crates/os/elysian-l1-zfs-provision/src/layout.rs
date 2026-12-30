//! Encrypted `l1agents/elysian` OpenZFS pool and dataset layout definitions
//! (`DAB-1489`, `M30.3`).

/// Canonical L1 pool name (isolated from host `rpool` and `agents`).
pub const L1_POOL_NAME: &str = "l1agents";
/// Canonical encrypted L1 root dataset.
pub const L1_ROOT_DATASET: &str = "l1agents/elysian";
/// Mandatory minimum `ashift` for NVMe 4 KiB sector alignment (`2^12 = 4096`).
pub const L1_ASHIFT: u8 = 12;
/// Minimum allowed `ashift` constant for validation bounds.
pub const MIN_ASHIFT: u8 = 9;
/// Maximum allowed `ashift` constant for validation bounds.
pub const MAX_ASHIFT: u8 = 16;
/// Minimum virtual NVMe image size (64 MiB).
pub const MIN_VIRTUAL_IMAGE_BYTES: u64 = 64 * 1024 * 1024;
/// Maximum virtual NVMe image size (4 TiB).
pub const MAX_VIRTUAL_IMAGE_BYTES: u64 = 4 * 1024 * 1024 * 1024 * 1024;
/// Exact count of required child datasets under `l1agents/elysian`.
pub const REQUIRED_CHILD_COUNT: usize = 7;
/// Mandatory directory prefix for virtual NVMe images on the host `agents` pool.
pub const VM_DISK_DIR_PREFIX: &str = "/agents/elysian/vms/";
/// Default OpenZFS native encryption cipher.
pub const DEFAULT_ENCRYPTION_CIPHER: &str = "aes-256-gcm";
/// Default OpenZFS key format.
pub const DEFAULT_KEY_FORMAT: &str = "raw";
/// Explicit operator sentinel required before provisioning a real `0bda:9210` target.
pub const PROVISION_SENTINEL: &str = "ALLOW-L1-0BDA-9210-PROVISION";
/// Canonical 4 KiB sector size mask (`4095`).
pub const SECTOR_4K_MASK: u64 = 4095;

/// Declarative OpenZFS child dataset specification under `l1agents/elysian`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DatasetSpec {
    /// Child dataset name suffix (for example `"work"`).
    pub name: &'static str,
    /// Full dataset path (`l1agents/elysian/<name>`).
    pub full_name: &'static str,
    /// ZFS compression algorithm property.
    pub compression: &'static str,
    /// ZFS `atime` flag (`false` -> `atime=off`).
    pub atime: bool,
    /// ZFS `recordsize` property.
    pub recordsize: &'static str,
    /// ZFS `exec` flag (`false` -> `exec=off`).
    pub exec: bool,
    /// ZFS `setuid` flag (`false` -> `setuid=off`).
    pub setuid: bool,
}

/// All 7 required encrypted child datasets under `l1agents/elysian`.
pub const L1_CHILD_SPECS: [DatasetSpec; REQUIRED_CHILD_COUNT] = [
    DatasetSpec {
        name: "work",
        full_name: "l1agents/elysian/work",
        compression: "zstd",
        atime: false,
        recordsize: "128K",
        exec: true,
        setuid: false,
    },
    DatasetSpec {
        name: "cache",
        full_name: "l1agents/elysian/cache",
        compression: "lz4",
        atime: false,
        recordsize: "128K",
        exec: true,
        setuid: false,
    },
    DatasetSpec {
        name: "build",
        full_name: "l1agents/elysian/build",
        compression: "lz4",
        atime: false,
        recordsize: "128K",
        exec: true,
        setuid: false,
    },
    DatasetSpec {
        name: "forge",
        full_name: "l1agents/elysian/forge",
        compression: "zstd",
        atime: false,
        recordsize: "128K",
        exec: false,
        setuid: false,
    },
    DatasetSpec {
        name: "vms",
        full_name: "l1agents/elysian/vms",
        compression: "lz4",
        atime: false,
        recordsize: "64K",
        exec: false,
        setuid: false,
    },
    DatasetSpec {
        name: "ci",
        full_name: "l1agents/elysian/ci",
        compression: "lz4",
        atime: false,
        recordsize: "128K",
        exec: true,
        setuid: false,
    },
    DatasetSpec {
        name: "audit",
        full_name: "l1agents/elysian/audit",
        compression: "zstd",
        atime: false,
        recordsize: "128K",
        exec: false,
        setuid: false,
    },
];

/// Returns `true` iff `name` collides with a protected host ZFS pool or boot role.
#[inline]
#[must_use]
pub fn is_protected_host_pool_name(name: &str) -> bool {
    name.eq_ignore_ascii_case("rpool")
        || name.eq_ignore_ascii_case("agents")
        || name.eq_ignore_ascii_case("bpool")
        || name.eq_ignore_ascii_case("boot")
        || name.eq_ignore_ascii_case("recovery")
}

fn has_bad_bytes(s: &str) -> bool {
    for b in s.bytes() {
        if b < 0x20 || b == 0x7f || b == b'\\' {
            return true;
        }
    }
    false
}

/// Validates a relative or slash-separated ZFS dataset name against traversal,
/// `.zfs` snapshots, control bytes, empty segments, and leading/trailing slashes.
#[must_use]
pub fn validate_dataset_name(name: &str) -> bool {
    if name.is_empty()
        || has_bad_bytes(name)
        || name.starts_with('/')
        || name.ends_with('/')
        || name.contains("//")
    {
        return false;
    }
    for seg in name.split('/') {
        if seg.is_empty() || seg == "." || seg == ".." || seg.eq_ignore_ascii_case(".zfs") {
            return false;
        }
        for b in seg.bytes() {
            if !(b.is_ascii_alphanumeric() || b == b'_' || b == b'-' || b == b'.') {
                return false;
            }
        }
    }
    true
}

/// Validates an OpenZFS `keylocation` property value (`prompt` or safe `file:///run/keys/...`).
#[must_use]
pub fn validate_keylocation(keylocation: &str) -> bool {
    if keylocation == "prompt" {
        return true;
    }
    if has_bad_bytes(keylocation)
        || keylocation.contains("//") && !keylocation.starts_with("file:///")
    {
        return false;
    }
    if let Some(rest) = keylocation.strip_prefix("file:///run/keys/") {
        if rest.is_empty() || rest.ends_with('/') || rest.contains("//") {
            return false;
        }
        for seg in rest.split('/') {
            if seg.is_empty() || seg == "." || seg == ".." || seg.eq_ignore_ascii_case(".zfs") {
                return false;
            }
        }
        return true;
    }
    false
}

/// Validates pool-level invariants: non-host pool name, `ashift` in `12..=16`,
/// mandatory encryption, and valid `keylocation`.
#[must_use]
pub fn validate_pool_config(
    pool_name: &str,
    ashift: u8,
    encrypted: bool,
    keylocation: &str,
) -> bool {
    !pool_name.is_empty()
        && !pool_name.contains('/')
        && validate_dataset_name(pool_name)
        && !is_protected_host_pool_name(pool_name)
        && (L1_ASHIFT..=MAX_ASHIFT).contains(&ashift)
        && encrypted
        && validate_keylocation(keylocation)
}

#[cfg(all(test, not(loom)))]
mod tests {
    use super::*;

    #[test]
    fn layout_child_specs_and_pool_config_valid() {
        assert_eq!(L1_CHILD_SPECS.len(), REQUIRED_CHILD_COUNT);
        for spec in L1_CHILD_SPECS {
            assert!(validate_dataset_name(spec.full_name));
            assert!(!spec.atime);
            assert!(!spec.setuid);
        }
        assert!(validate_pool_config(
            L1_POOL_NAME,
            L1_ASHIFT,
            true,
            "file:///run/keys/l1agents.key"
        ));
        assert!(validate_pool_config(
            L1_POOL_NAME,
            L1_ASHIFT,
            true,
            "prompt"
        ));
        assert!(!validate_pool_config("rpool", L1_ASHIFT, true, "prompt"));
        assert!(!validate_pool_config("agents", L1_ASHIFT, true, "prompt"));
        assert!(!validate_pool_config(L1_POOL_NAME, 9, true, "prompt"));
        assert!(!validate_pool_config(
            L1_POOL_NAME,
            L1_ASHIFT,
            false,
            "prompt"
        ));
        assert!(!validate_pool_config(
            L1_POOL_NAME,
            L1_ASHIFT,
            true,
            "file:///tmp/bad.key"
        ));
        assert!(!validate_pool_config(
            L1_POOL_NAME,
            L1_ASHIFT,
            true,
            "file:///run/keys/../sbctl/key"
        ));
        assert!(!validate_dataset_name("l1agents/elysian/.ZFS/snap"));
        assert!(!validate_dataset_name("l1agents/../rpool"));
        assert!(!validate_dataset_name("l1agents/elysian\nwork"));
    }
}
