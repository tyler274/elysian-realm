//! NFSv4.2 export confinement, `root_squash` credential mapping, and
//! monotonic `stateid` validation matching Elysia `crates/fs/fs-nfs` (`DAB-1490`).

use crate::topology::TransportError;

/// NFS major protocol version (`NFSv4`).
pub const NFS_V4: u32 = 4;
/// Required NFSv4 minor version (`NFSv4.2`, RFC 7862).
pub const NFS_MINOR_V4_2: u32 = 2;
/// Default IANA port for `NFSoRDMA` (`rpcrdma`, RFC 8166).
pub const NFS_RDMA_DEFAULT_PORT: u16 = 20_049;
/// Anonymous `nobody`/`nogroup` UID/GID matching `fs_nfs::SQUASH_NOBODY_ID`.
pub const SQUASH_NOBODY_ID: u32 = 65_534;
/// Required export path prefix keeping `rpool` and host OS trees unexported.
pub const ALLOWED_EXPORT_PREFIX: &str = "/agents/elysian/";
/// Maximum allowed export path length in bytes.
pub const MAX_EXPORT_PATH_LEN: usize = 256;

/// Credential squashing mode enforced on NFSv4.2 exports.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SquashMode {
    /// Map `uid == 0` and `gid == 0` to `SQUASH_NOBODY_ID` (`root_squash`).
    RootSquash,
    /// Map every UID and GID to `SQUASH_NOBODY_ID` (`all_squash`).
    AllSquash,
    /// Unsquashed root access (forbidden on untrusted or VM-facing exports).
    NoRootSquash,
}

/// Declarative NFSv4.2 export configuration validated before activation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NfsExportSpec<'a> {
    /// Exported directory path (must lie strictly under `/agents/elysian/`).
    pub export_path: &'a str,
    /// Peer subnet CIDR (wildcards such as `0.0.0.0/0` or `::/0` are rejected).
    pub allowed_cidr: &'a str,
    /// True for read-only exports (mandatory for `.zfs/snapshot` trees).
    pub read_only: bool,
    /// Credential squashing policy (`NoRootSquash` is always rejected).
    pub squash_mode: SquashMode,
    /// NFSv4 minor version (must equal `NFS_MINOR_V4_2`).
    pub minor_version: u32,
    /// Listening transport port (`>= 1024`).
    pub port: u16,
}

/// NFSv4.2 state identifier (`seqid`, opaque 12-byte `other`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NfsStateId {
    /// Strictly increasing state sequence identifier (`1..u32::MAX-1`).
    pub seqid: u32,
    /// Opaque server-issued 96-bit state token.
    pub other: [u8; 12],
}

/// Maps caller `(uid, gid)` according to `mode`, matching `fs_nfs::squash_credentials`.
#[must_use]
pub const fn squash_credentials(uid: u32, gid: u32, mode: SquashMode) -> (u32, u32) {
    match mode {
        SquashMode::RootSquash => {
            let out_uid = if uid == 0 { SQUASH_NOBODY_ID } else { uid };
            let out_gid = if gid == 0 { SQUASH_NOBODY_ID } else { gid };
            (out_uid, out_gid)
        }
        SquashMode::AllSquash => (SQUASH_NOBODY_ID, SQUASH_NOBODY_ID),
        // Defense in depth: callers must reject NoRootSquash via validate_export_spec.
        SquashMode::NoRootSquash => (SQUASH_NOBODY_ID, SQUASH_NOBODY_ID),
    }
}

/// Validates an NFSv4.2 export path against `/agents/elysian/` confinement,
/// protected host paths, traversal segments, control bytes, and RW snapshots.
pub fn validate_export_path(path: &str, read_only: bool) -> Result<(), TransportError> {
    if path.is_empty() || path.len() > MAX_EXPORT_PATH_LEN {
        return Err(TransportError::InvalidExportPath);
    }
    if path.bytes().any(|b| b < 0x20 || b == 0x7F || b == b'\\') {
        return Err(TransportError::InvalidExportPath);
    }
    if !path.starts_with(ALLOWED_EXPORT_PREFIX) || path == ALLOWED_EXPORT_PREFIX {
        return Err(TransportError::ForbiddenExport);
    }
    if path.ends_with('/') {
        return Err(TransportError::InvalidExportPath);
    }
    let suffix = &path[ALLOWED_EXPORT_PREFIX.len()..];
    let mut saw_zfs_dir = false;
    for seg in suffix.split('/') {
        if seg == ".." {
            return Err(TransportError::ForbiddenExport);
        }
        if seg.is_empty() || seg == "." {
            return Err(TransportError::InvalidExportPath);
        }
        if seg == ".zfs" {
            saw_zfs_dir = true;
        }
    }
    if saw_zfs_dir && !read_only {
        return Err(TransportError::ReadOnlySnapshotRequired);
    }
    Ok(())
}

/// Validates a full [`NfsExportSpec`] before emitting or applying export config.
pub fn validate_export_spec(spec: &NfsExportSpec<'_>) -> Result<(), TransportError> {
    validate_export_path(spec.export_path, spec.read_only)?;
    if spec.minor_version != NFS_MINOR_V4_2 {
        return Err(TransportError::UnsupportedNfsVersion);
    }
    if spec.port < 1024 {
        return Err(TransportError::InvalidPort);
    }
    if matches!(spec.squash_mode, SquashMode::NoRootSquash) {
        return Err(TransportError::RootSquashRequired);
    }
    if spec.allowed_cidr.is_empty()
        || spec.allowed_cidr.bytes().any(|b| b < 0x20 || b == 0x7F)
        || spec.allowed_cidr == "0.0.0.0/0"
        || spec.allowed_cidr == "::/0"
        || spec.allowed_cidr.ends_with("/0")
        || !spec.allowed_cidr.contains('/')
    {
        return Err(TransportError::ForbiddenCidr);
    }
    Ok(())
}

/// Validates a presented NFSv4.2 `stateid` against the expected opaque token
/// and previous monotonic `seqid` (rejects forgery, `0`, `u32::MAX`, and replay).
pub fn validate_stateid(
    presented: NfsStateId,
    expected_other: [u8; 12],
    last_seqid: u32,
) -> Result<u32, TransportError> {
    if presented.other != expected_other {
        return Err(TransportError::ForgedStateId);
    }
    if presented.seqid == 0 || presented.seqid == u32::MAX || presented.seqid <= last_seqid {
        return Err(TransportError::StaleStateId);
    }
    Ok(presented.seqid)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn valid_spec<'a>() -> NfsExportSpec<'a> {
        NfsExportSpec {
            export_path: "/agents/elysian/ci/nfs",
            allowed_cidr: "10.28.0.0/24",
            read_only: false,
            squash_mode: SquashMode::RootSquash,
            minor_version: NFS_MINOR_V4_2,
            port: NFS_RDMA_DEFAULT_PORT,
        }
    }

    #[test]
    fn export_policy_confines_paths_and_enforces_root_squash() {
        assert_eq!(validate_export_spec(&valid_spec()), Ok(()));

        for bad_path in [
            "/",
            "/rpool/nixos",
            "/etc/nixos",
            "/boot",
            "/tmp/nfs",
            "/agents/elysian/",
            "/agents/elysian/ci/../rpool",
            "/agents/elysian/ci/./nfs",
            "/agents/elysian/ci//nfs",
            "/agents/elysian/ci/nfs/",
            "/agents/elysian/ci\nnfs",
        ] {
            let mut s = valid_spec();
            s.export_path = bad_path;
            assert!(validate_export_spec(&s).is_err(), "accepted {bad_path:?}");
        }

        let mut snap_rw = valid_spec();
        snap_rw.export_path = "/agents/elysian/vms/.zfs/snapshot/base";
        assert_eq!(
            validate_export_spec(&snap_rw),
            Err(TransportError::ReadOnlySnapshotRequired)
        );
        snap_rw.read_only = true;
        assert_eq!(validate_export_spec(&snap_rw), Ok(()));

        let mut no_squash = valid_spec();
        no_squash.squash_mode = SquashMode::NoRootSquash;
        assert_eq!(
            validate_export_spec(&no_squash),
            Err(TransportError::RootSquashRequired)
        );

        let mut wildcard = valid_spec();
        wildcard.allowed_cidr = "0.0.0.0/0";
        assert_eq!(
            validate_export_spec(&wildcard),
            Err(TransportError::ForbiddenCidr)
        );

        let mut old_ver = valid_spec();
        old_ver.minor_version = 1;
        assert_eq!(
            validate_export_spec(&old_ver),
            Err(TransportError::UnsupportedNfsVersion)
        );

        assert_eq!(
            squash_credentials(0, 0, SquashMode::RootSquash),
            (SQUASH_NOBODY_ID, SQUASH_NOBODY_ID)
        );
        assert_eq!(
            squash_credentials(1000, 100, SquashMode::RootSquash),
            (1000, 100)
        );
        assert_eq!(
            squash_credentials(1000, 100, SquashMode::AllSquash),
            (SQUASH_NOBODY_ID, SQUASH_NOBODY_ID)
        );
    }

    #[test]
    fn stateid_rejects_forgery_extremes_and_replay() {
        let other = [0x11u8; 12];
        let bad_other = [0x22u8; 12];
        assert_eq!(
            validate_stateid(
                NfsStateId {
                    seqid: 1,
                    other: bad_other
                },
                other,
                0
            ),
            Err(TransportError::ForgedStateId)
        );
        assert_eq!(
            validate_stateid(NfsStateId { seqid: 0, other }, other, 0),
            Err(TransportError::StaleStateId)
        );
        assert_eq!(
            validate_stateid(
                NfsStateId {
                    seqid: u32::MAX,
                    other
                },
                other,
                0
            ),
            Err(TransportError::StaleStateId)
        );
        assert_eq!(
            validate_stateid(NfsStateId { seqid: 5, other }, other, 0),
            Ok(5)
        );
        assert_eq!(
            validate_stateid(NfsStateId { seqid: 5, other }, other, 5),
            Err(TransportError::StaleStateId)
        );
    }
}
