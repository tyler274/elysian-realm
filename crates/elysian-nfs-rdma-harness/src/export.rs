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

/// Returns `true` when `b` is permitted in an NFSv4.2 export path.
/// Restricting to `[A-Za-z0-9._/-]` blocks whitespace, control bytes,
/// `/etc/exports` metacharacters (`(`, `)`, `,`, `#`, quotes), backslashes,
/// and percent-encoded escapes (`%2e`, `%2f`, `%5c`, `%00`).
const fn is_safe_export_path_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'/' | b'-')
}

/// Parses an ASCII decimal integer with no leading zeros (except `"0"`).
fn parse_decimal_no_leading_zero(s: &str) -> Option<u32> {
    let bytes = s.as_bytes();
    if bytes.is_empty() || (bytes.len() > 1 && bytes[0] == b'0') {
        return None;
    }
    let mut acc: u32 = 0;
    for &b in bytes {
        if !b.is_ascii_digit() {
            return None;
        }
        acc = acc.checked_mul(10)?.checked_add(u32::from(b - b'0'))?;
    }
    Some(acc)
}

/// Validates a dotted-quad IPv4 address string (`0.0.0.0`..`255.255.255.255`).
fn is_valid_ipv4(addr: &str) -> bool {
    let mut count = 0usize;
    for octet in addr.split('.') {
        count += 1;
        if count > 4 {
            return false;
        }
        match parse_decimal_no_leading_zero(octet) {
            Some(v) if v <= 255 => {}
            _ => return false,
        }
    }
    count == 4
}

/// Validates a compressed or full IPv6 address string (no zone ID or IPv4 tail).
fn is_valid_ipv6(addr: &str) -> bool {
    if addr.is_empty() || !addr.contains(':') {
        return false;
    }
    if !addr.bytes().all(|b| b.is_ascii_hexdigit() || b == b':') {
        return false;
    }
    let mut parts = addr.split("::");
    let left = parts.next().unwrap_or("");
    let right = parts.next();
    if parts.next().is_some() {
        return false;
    }
    let valid_groups = |side: &str| -> Option<usize> {
        if side.is_empty() {
            return Some(0);
        }
        let mut n = 0usize;
        for g in side.split(':') {
            if g.is_empty() || g.len() > 4 {
                return None;
            }
            n += 1;
        }
        Some(n)
    };
    let Some(left_n) = valid_groups(left) else {
        return false;
    };
    match right {
        None => left_n == 8,
        Some(r) => {
            let Some(right_n) = valid_groups(r) else {
                return false;
            };
            left_n + right_n < 8
        }
    }
}

/// Validates a single strict IPv4 (`1..=32`) or IPv6 (`1..=128`) CIDR string
/// with zero whitespace, parentheses, commas, quotes, `#`, or wildcard `/0`.
pub fn validate_allowed_cidr(cidr: &str) -> Result<(), TransportError> {
    if cidr.is_empty()
        || !cidr
            .bytes()
            .all(|b| b.is_ascii_hexdigit() || matches!(b, b'.' | b':' | b'/'))
    {
        return Err(TransportError::ForbiddenCidr);
    }
    let Some((addr, prefix_str)) = cidr.split_once('/') else {
        return Err(TransportError::ForbiddenCidr);
    };
    if prefix_str.contains('/') {
        return Err(TransportError::ForbiddenCidr);
    }
    let Some(prefix) = parse_decimal_no_leading_zero(prefix_str) else {
        return Err(TransportError::ForbiddenCidr);
    };
    if is_valid_ipv4(addr) && (1..=32).contains(&prefix) {
        return Ok(());
    }
    if is_valid_ipv6(addr) && (1..=128).contains(&prefix) {
        return Ok(());
    }
    Err(TransportError::ForbiddenCidr)
}

/// Validates an NFSv4.2 export path against `/agents/elysian/` confinement,
/// safe path characters, traversal segments, and RW snapshots.
pub fn validate_export_path(path: &str, read_only: bool) -> Result<(), TransportError> {
    if path.is_empty() || path.len() > MAX_EXPORT_PATH_LEN {
        return Err(TransportError::InvalidExportPath);
    }
    if !path.bytes().all(is_safe_export_path_byte) {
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
    validate_allowed_cidr(spec.allowed_cidr)?;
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
            "/agents/elysian/ci/.",
            "/agents/elysian/ci/..",
            "/agents/elysian/ci//nfs",
            "/agents/elysian/ci/nfs/",
            "/agents/elysian/ci\nnfs",
            "/agents/elysian/ci\tnfs",
            "/agents/elysian/ci/x 0.0.0.0/0(rw,no_root_squash) #",
            "/agents/elysian/ci/x(rw,no_root_squash)",
            "/agents/elysian/ci/x,y",
            "/agents/elysian/ci/x#comment",
            "/agents/elysian/ci/x\"y",
            "/agents/elysian/ci/x'y",
            "/agents/elysian/ci/%2e%2e/rpool",
            "/agents/elysian/ci/%2fnfs",
            "/agents/elysian/ci/%5cnfs",
            "/agents/elysian/ci/%00nfs",
        ] {
            let mut s = valid_spec();
            s.export_path = bad_path;
            assert!(validate_export_spec(&s).is_err(), "accepted {bad_path:?}");
        }

        for good_cidr in [
            "10.28.0.0/24",
            "192.168.1.10/32",
            "fd00:28::/64",
            "2001:db8::1/128",
            "2001:0db8:0000:0000:0000:0000:0000:0001/128",
        ] {
            let mut s = valid_spec();
            s.allowed_cidr = good_cidr;
            assert_eq!(validate_export_spec(&s), Ok(()), "rejected {good_cidr:?}");
        }

        for bad_cidr in [
            "",
            "0.0.0.0/0",
            "::/0",
            "10.28.0.0/0",
            "10.28.0.0/00",
            "10.28.0.0/08",
            "10.28.0.0/33",
            "256.0.0.1/24",
            "10.28.0.0/24/32",
            "10.28.0.0/24(rw,no_root_squash) 0.0.0.0/0 #",
            "10.28.0.0/24 ",
            " 10.28.0.0/24",
            "10.28.0.0/24\n0.0.0.0/0",
            "10.28.0.0/24,0.0.0.0/0",
            "fd00::/0",
            "fd00::/129",
            "fd00:::1/64",
            "1::2::3/64",
            "fe80::1/64,0.0.0.0/0",
            "1:2:3:4:5:6:7/64",
            "1:2:3:4:5:6:7:8:9/64",
            "1:2:3:4::5:6:7:8/64",
            "not-an-ip/24",
        ] {
            let mut s = valid_spec();
            s.allowed_cidr = bad_cidr;
            assert_eq!(
                validate_export_spec(&s),
                Err(TransportError::ForbiddenCidr),
                "accepted {bad_cidr:?}"
            );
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
