//! Scoped ZFS `agents/` dataset, host-path, and `virtiofs`/`NFSv4.2` transport
//! delegation validators (`DAB-1488`, `DAB-1213`).

/// Maximum byte length of a Linux `virtiofs` mount tag.
pub const MAX_VIRTIOFS_TAG_LEN: usize = 36;

/// Allowlisted top-level `agents/elysian/*` dataset scopes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DatasetScope {
    /// Content-addressed build/cargo/sccache store (`agents/elysian/cache`).
    Cache,
    /// Shared source mirrors (`agents/elysian/src`).
    Src,
    /// CI runner workspaces (`agents/elysian/ci`).
    Ci,
    /// Forge storage (`agents/elysian/forge`).
    Forge,
    /// Nested VM disks and CoW clones (`agents/elysian/vms`).
    Vms,
}

impl DatasetScope {
    /// Returns the canonical ZFS dataset prefix for this scope.
    #[inline]
    #[must_use]
    pub const fn dataset_prefix(self) -> &'static str {
        match self {
            Self::Cache => "agents/elysian/cache",
            Self::Src => "agents/elysian/src",
            Self::Ci => "agents/elysian/ci",
            Self::Forge => "agents/elysian/forge",
            Self::Vms => "agents/elysian/vms",
        }
    }

    /// Returns the canonical host mount prefix for this scope.
    #[inline]
    #[must_use]
    pub const fn mount_prefix(self) -> &'static str {
        match self {
            Self::Cache => "/agents/elysian/cache",
            Self::Src => "/agents/elysian/src",
            Self::Ci => "/agents/elysian/ci",
            Self::Forge => "/agents/elysian/forge",
            Self::Vms => "/agents/elysian/vms",
        }
    }

    /// Returns `true` for base scopes that must be exported read-only unless
    /// backed by a per-session CoW child clone.
    #[inline]
    #[must_use]
    pub const fn is_cas_readonly_base(self) -> bool {
        matches!(self, Self::Cache | Self::Src)
    }
}

/// Access mode requested for a delegated ZFS dataset or export.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AccessMode {
    /// Read-only content-addressed store or mirror.
    ReadOnlyCas,
    /// Read-write per-session CoW clone or workspace.
    ReadWriteClone,
}

/// Host-to-VM delegation transport backend.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TransportKind {
    /// `virtiofs` shared directory tag.
    Virtiofs,
    /// `NFSv4.2` export options string.
    NfsV42,
}

/// Fail-closed error returned by `elysian-zfs-delegate` validators and state machines.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DelegateError {
    /// Dataset is outside the `agents/elysian/{cache,src,ci,forge,vms}` allowlist or denied.
    DeniedDataset,
    /// Host path escapes allowed mounts or hits `/boot`, `/efi`, `/etc/nixos`, `/var/lib/sbctl`, or `.zfs`.
    DeniedHostPath,
    /// Reference to ZFS encryption key material or key metadata was blocked.
    DeniedKeyExposure,
    /// Direct read-write delegation of a base read-only CAS/source dataset is forbidden.
    CasWriteForbidden,
    /// `NFSv4.2` export attempted `no_root_squash` or omitted `root_squash`.
    NoRootSquashForbidden,
    /// `NFSv4.2` export options attempted `rw` on a read-only CAS delegation.
    TransportModeMismatch,
    /// `virtiofs` tag is empty, too long, or contains disallowed characters.
    InvalidVirtiofsTag,
    /// Session name is invalid or uses a reserved token.
    InvalidSessionName,
    /// Invalid session lifecycle transition or mismatched epoch tag.
    InvalidTransition,
    /// Session epoch counter reached `MAX_SESSION_EPOCH`.
    EpochExhausted,
    /// Concurrent active CoW clone limit (`MAX_CONCURRENT_SESSIONS`) reached.
    TooManySessions,
}

fn has_control_or_backslash(s: &str) -> bool {
    s.bytes().any(|b| b < 0x20 || b == 0x7F || b == b'\\')
}

/// Pure byte predicate matching safe ZFS dataset and host delegation path
/// characters (`[A-Za-z0-9._/-]`). Rejects whitespace, control bytes, shell
/// and `/etc/exports` metacharacters (`(`, `)`, `,`, quotes, `#`), `%`, `@`,
/// and backslashes.
#[inline]
#[must_use]
pub const fn is_safe_path_or_dataset_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'/' | b'-')
}

/// Pure byte predicate matching safe `NFSv4.2` export option characters
/// (`[a-z0-9_=-]`). Rejects whitespace, parens, commas, quotes, `#`, and
/// control bytes.
#[inline]
#[must_use]
pub const fn is_safe_nfs_option_byte(b: u8) -> bool {
    b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'_' | b'-' | b'=')
}

/// Pure scalar predicate enforcing read-only base `cache`/`src` CAS datasets.
#[inline]
#[must_use]
pub const fn is_cas_write_forbidden(scope: DatasetScope, is_child: bool, mode: AccessMode) -> bool {
    scope.is_cas_readonly_base() && !is_child && matches!(mode, AccessMode::ReadWriteClone)
}

/// Pure scalar predicate enforcing `NFSv4.2` `root_squash` and mode rules.
#[inline]
#[must_use]
pub const fn is_nfs_options_valid(
    has_root_squash: bool,
    has_no_root_squash: bool,
    has_ro: bool,
    has_rw: bool,
    mode: AccessMode,
) -> bool {
    if !has_root_squash || has_no_root_squash || (has_ro && has_rw) {
        return false;
    }
    if matches!(mode, AccessMode::ReadOnlyCas) && (has_rw || !has_ro) {
        return false;
    }
    true
}

/// Pure byte predicate matching valid `virtiofs` mount tag characters.
#[inline]
#[must_use]
pub const fn is_valid_virtiofs_tag_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'-' || b == b'_'
}

fn segment_is_key_material(seg: &str) -> bool {
    let bytes = seg.as_bytes();
    seg == "keylocation"
        || seg == "raw-key"
        || seg == "wrap-key"
        || seg == "master.key"
        || (bytes.len() >= 4 && &bytes[bytes.len() - 4..] == b".key")
        || seg == "zfs-keys"
}

/// Checks whether a slash-separated relative tail has any empty, `.`, `..`,
/// `.zfs`, or key-material segment.
fn tail_is_clean(tail: &str) -> Result<(), DelegateError> {
    if tail.is_empty() {
        return Ok(());
    }
    if tail.ends_with('/') {
        return Err(DelegateError::DeniedHostPath);
    }
    for seg in tail.split('/') {
        if seg.is_empty() || seg == "." || seg == ".." || seg == ".zfs" {
            return Err(DelegateError::DeniedHostPath);
        }
        if segment_is_key_material(seg) {
            return Err(DelegateError::DeniedKeyExposure);
        }
    }
    Ok(())
}

/// Matches a dataset name against the 5 allowlisted scopes, returning
/// `(scope, is_child_clone)`.
fn match_dataset_scope(ds: &str) -> Option<(DatasetScope, bool)> {
    let scopes = [
        DatasetScope::Cache,
        DatasetScope::Src,
        DatasetScope::Ci,
        DatasetScope::Forge,
        DatasetScope::Vms,
    ];
    for scope in scopes {
        let prefix = scope.dataset_prefix();
        if ds == prefix {
            return Some((scope, false));
        }
        if let Some(rest) = ds.strip_prefix(prefix)
            && let Some(tail) = rest.strip_prefix('/')
        {
            if tail_is_clean(tail).is_ok() && !tail.is_empty() {
                return Some((scope, true));
            }
            return None;
        }
    }
    None
}

/// Validates a ZFS dataset name and access mode fail-closed.
///
/// Rejects `rpool`, control bytes, backslashes, `.zfs`, `..`, encryption key
/// tokens, and direct `ReadWriteClone` access to base `cache`/`src` datasets.
pub fn validate_dataset_name(ds: &str, mode: AccessMode) -> Result<DatasetScope, DelegateError> {
    if ds.is_empty() || !ds.bytes().all(is_safe_path_or_dataset_byte) || ds.ends_with('/') {
        return Err(DelegateError::DeniedDataset);
    }
    if ds == "rpool" || ds.starts_with("rpool/") {
        return Err(DelegateError::DeniedDataset);
    }
    for seg in ds.split('/') {
        if segment_is_key_material(seg) {
            return Err(DelegateError::DeniedKeyExposure);
        }
        if seg == ".zfs" || seg == "." || seg == ".." || seg.is_empty() {
            return Err(DelegateError::DeniedDataset);
        }
    }
    let (scope, is_child) = match_dataset_scope(ds).ok_or(DelegateError::DeniedDataset)?;
    if is_cas_write_forbidden(scope, is_child, mode) {
        return Err(DelegateError::CasWriteForbidden);
    }
    Ok(scope)
}

/// Validates a host filesystem path for VM delegation fail-closed.
///
/// Strictly requires `/agents/elysian/{cache,src,ci,forge,vms}` and rejects
/// `rpool` paths, `/boot`, `/efi`, `/etc/nixos`, `/var/lib/sbctl`, `/dev/`,
/// `/tmp/`, `.zfs`, `..`, control bytes, backslashes, and encryption keys.
pub fn validate_host_path(path: &str) -> Result<DatasetScope, DelegateError> {
    if path.is_empty() || !path.bytes().all(is_safe_path_or_dataset_byte) || path.ends_with('/') {
        return Err(DelegateError::DeniedHostPath);
    }
    let scopes = [
        DatasetScope::Cache,
        DatasetScope::Src,
        DatasetScope::Ci,
        DatasetScope::Forge,
        DatasetScope::Vms,
    ];
    for scope in scopes {
        let prefix = scope.mount_prefix();
        if path == prefix {
            return Ok(scope);
        }
        if let Some(rest) = path.strip_prefix(prefix)
            && let Some(tail) = rest.strip_prefix('/')
        {
            if tail.is_empty() {
                return Err(DelegateError::DeniedHostPath);
            }
            tail_is_clean(tail)?;
            return Ok(scope);
        }
    }
    Err(DelegateError::DeniedHostPath)
}

/// Validates a `virtiofs` mount tag (`1..=36` ASCII `[A-Za-z0-9_-]`) or an
/// `NFSv4.2` export options string (requires `root_squash`, forbids
/// `no_root_squash`, enforces `ro` for [`AccessMode::ReadOnlyCas`]).
pub fn validate_transport(
    kind: TransportKind,
    tag_or_opts: &str,
    mode: AccessMode,
) -> Result<(), DelegateError> {
    if tag_or_opts.is_empty() || has_control_or_backslash(tag_or_opts) {
        return match kind {
            TransportKind::Virtiofs => Err(DelegateError::InvalidVirtiofsTag),
            TransportKind::NfsV42 => Err(DelegateError::TransportModeMismatch),
        };
    }
    match kind {
        TransportKind::Virtiofs => {
            if tag_or_opts.len() > MAX_VIRTIOFS_TAG_LEN {
                return Err(DelegateError::InvalidVirtiofsTag);
            }
            if !tag_or_opts.bytes().all(is_valid_virtiofs_tag_byte) {
                return Err(DelegateError::InvalidVirtiofsTag);
            }
            Ok(())
        }
        TransportKind::NfsV42 => {
            let mut saw_root_squash = false;
            let mut saw_ro = false;
            let mut saw_rw = false;
            for opt in tag_or_opts.split(',') {
                if opt.is_empty() || !opt.bytes().all(is_safe_nfs_option_byte) {
                    return Err(DelegateError::TransportModeMismatch);
                }
                match opt {
                    "no_root_squash" => return Err(DelegateError::NoRootSquashForbidden),
                    "root_squash" => saw_root_squash = true,
                    "ro" => saw_ro = true,
                    "rw" => saw_rw = true,
                    _ => {
                        if let Some(val) = opt
                            .strip_prefix("anonuid=")
                            .or_else(|| opt.strip_prefix("anongid="))
                            && !val.is_empty()
                            && val.bytes().all(|b| b == b'0')
                        {
                            return Err(DelegateError::NoRootSquashForbidden);
                        }
                    }
                }
            }
            if !is_nfs_options_valid(saw_root_squash, false, saw_ro, saw_rw, mode) {
                if !saw_root_squash {
                    return Err(DelegateError::NoRootSquashForbidden);
                }
                return Err(DelegateError::TransportModeMismatch);
            }
            Ok(())
        }
    }
}

#[cfg(all(test, not(loom)))]
mod tests {
    use super::*;

    #[test]
    fn dataset_path_and_transport_policies_fail_closed() {
        assert_eq!(
            validate_dataset_name("agents/elysian/cache", AccessMode::ReadOnlyCas),
            Ok(DatasetScope::Cache)
        );
        assert_eq!(
            validate_dataset_name("agents/elysian/cache", AccessMode::ReadWriteClone),
            Err(DelegateError::CasWriteForbidden)
        );
        assert_eq!(
            validate_dataset_name("agents/elysian/cache/sess-1", AccessMode::ReadWriteClone),
            Ok(DatasetScope::Cache)
        );
        assert_eq!(
            validate_dataset_name("rpool/nixos/var/lib", AccessMode::ReadOnlyCas),
            Err(DelegateError::DeniedDataset)
        );
        assert_eq!(
            validate_dataset_name("agents/elysian/vms/master.key", AccessMode::ReadOnlyCas),
            Err(DelegateError::DeniedKeyExposure)
        );
        assert_eq!(
            validate_dataset_name("agents/elysian/vms/.zfs/snapshot", AccessMode::ReadOnlyCas),
            Err(DelegateError::DeniedDataset)
        );

        assert_eq!(
            validate_host_path("/agents/elysian/ci/runner-1"),
            Ok(DatasetScope::Ci)
        );
        for bad in [
            "/boot/efi",
            "/etc/nixos/configuration.nix",
            "/var/lib/sbctl/keys",
            "/agents/elysian/vms/.zfs/../secret",
            "/agents/elysian/cache/../boot",
            "/agents/elysian/vms/pool.key",
            "/agents/elysian/vms/bad\nname",
            "/tmp/escape",
            "/dev/sdd",
        ] {
            assert!(validate_host_path(bad).is_err(), "expected deny for {bad}");
        }

        assert_eq!(
            validate_transport(
                TransportKind::Virtiofs,
                "elysian_cache_ro",
                AccessMode::ReadOnlyCas
            ),
            Ok(())
        );
        assert_eq!(
            validate_transport(TransportKind::Virtiofs, "../bad", AccessMode::ReadOnlyCas),
            Err(DelegateError::InvalidVirtiofsTag)
        );
        assert_eq!(
            validate_transport(
                TransportKind::NfsV42,
                "ro,sync,root_squash,no_subtree_check",
                AccessMode::ReadOnlyCas
            ),
            Ok(())
        );
        assert_eq!(
            validate_transport(
                TransportKind::NfsV42,
                "rw,no_root_squash",
                AccessMode::ReadWriteClone
            ),
            Err(DelegateError::NoRootSquashForbidden)
        );
        assert_eq!(
            validate_transport(
                TransportKind::NfsV42,
                "rw,root_squash",
                AccessMode::ReadOnlyCas
            ),
            Err(DelegateError::TransportModeMismatch)
        );
        for bad_ds in [
            "agents/elysian/ci/x 0.0.0.0/0(rw,no_root_squash) #",
            "agents/elysian/ci/./x",
            "agents/elysian/ci//x",
            "agents/elysian/ci/x/",
            "agents/elysian/ci/%2e%2e/boot",
            "agents/elysian/ci/x(rw)",
            "agents/elysian/ci/x#comment",
            "agents/elysian/ci/x@snap",
            "agents/elysian/ci/x\"quote",
        ] {
            assert!(
                validate_dataset_name(bad_ds, AccessMode::ReadOnlyCas).is_err(),
                "expected deny for dataset {bad_ds}"
            );
        }
        for bad_path in [
            "/agents/elysian/ci/x 0.0.0.0/0(rw,no_root_squash) #",
            "/agents/elysian/ci/./x",
            "/agents/elysian/ci//x",
            "/agents/elysian/ci/x/",
            "/agents/elysian/ci/%2e%2e/boot",
            "/agents/elysian/ci/x,y",
            "/agents/elysian/ci/x(rw)",
            "/agents/elysian/ci/x#comment",
            "/agents/elysian/ci/x'quote",
        ] {
            assert!(
                validate_host_path(bad_path).is_err(),
                "expected deny for host path {bad_path}"
            );
        }
        assert_eq!(
            validate_transport(
                TransportKind::NfsV42,
                "ro,sync,root_squash,anonuid=1000,anongid=1000",
                AccessMode::ReadOnlyCas
            ),
            Ok(())
        );
        for bad_anon in [
            "ro,root_squash,anonuid=0",
            "ro,root_squash,anongid=0",
            "ro,root_squash,anonuid=00",
            "ro,root_squash,anongid=000",
            "rw,root_squash,anonuid=0,anongid=1000",
        ] {
            let mode = if bad_anon.starts_with("rw,") {
                AccessMode::ReadWriteClone
            } else {
                AccessMode::ReadOnlyCas
            };
            assert_eq!(
                validate_transport(TransportKind::NfsV42, bad_anon, mode),
                Err(DelegateError::NoRootSquashForbidden),
                "expected deny for {bad_anon}"
            );
        }
        for bad_opts in [
            "ro,root_squash,x) 0.0.0.0/0(rw,no_root_squash) #",
            "ro, root_squash",
            "ro,root_squash ",
            "ro,root_squash,sync\n#bad",
            "ro,root_squash,fsid=0;bad",
            "ro,root_squash,,sync",
        ] {
            assert!(
                validate_transport(TransportKind::NfsV42, bad_opts, AccessMode::ReadOnlyCas)
                    .is_err(),
                "expected deny for nfs opts {bad_opts}"
            );
        }
    }
}
