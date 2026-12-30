//! Strict policy validators for synthesized read-only seed disks (`M46.1`,
//! `DAB-1943`): `ssh-ed25519`-only `authorized_keys`, zero control bytes,
//! zero forced options, symlink rejection, and bounded 8.3 DOS short names.

use alloc::vec::Vec;

/// Hard upper bound on `authorized_keys` payload bytes.
pub const MAX_AUTHORIZED_KEYS_BYTES: usize = 65_536;

/// Hard upper bound on any single regular file stored in the seed image.
pub const MAX_ENTRY_BYTES: usize = 65_536;

/// Hard upper bound on entries in one synthesized seed disk image.
///
/// The single 512-byte root directory sector holds 16 x 32-byte slots; slot 0
/// stores the FAT32 volume label, leaving 15 slots for regular files.
pub const MAX_SEED_ENTRIES: usize = 15;

/// Hard upper bound on materialized seed disk image bytes (`128 MiB`).
pub const MAX_IMAGE_BYTES: usize = 128 * 1024 * 1024;

/// Minimum data cluster count required by the Microsoft FAT32 specification.
pub const MIN_FAT32_DATA_CLUSTERS: u32 = 65_525;

/// Exact decoded byte length of an OpenSSH `ssh-ed25519` public key wire blob:
/// `u32(11) + b"ssh-ed25519" + u32(32) + <32-byte key>`.
const ED25519_BLOB_LEN: usize = 4 + 11 + 4 + 32;

/// Prefix required on every non-empty `authorized_keys` line.
const ED25519_PREFIX: &str = "ssh-ed25519 ";

/// Errors returned by seed-disk policy validation and synthesis.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SeedError {
    /// `authorized_keys` input was empty or contained zero valid keys.
    EmptyKeys,
    /// `authorized_keys` exceeded [`MAX_AUTHORIZED_KEYS_BYTES`].
    KeysTooLarge,
    /// Input contained an ASCII control byte or non-ASCII byte.
    ControlByte,
    /// Line did not match strict `ssh-ed25519 <base64>[ <comment>]` format.
    InvalidSshKeyLine,
    /// Line carried a key type other than `ssh-ed25519`.
    NonEd25519Key,
    /// Line started with forced OpenSSH options (such as `command=` or `from=`).
    ForcedOptionsPresent,
    /// Symlink entries are unconditionally forbidden in synthesized seed disks.
    SymlinkRejected,
    /// Seed entry count exceeded [`MAX_SEED_ENTRIES`].
    TooManyEntries,
    /// Entry name was not a valid uppercase 8.3 DOS short name.
    InvalidEntryName,
    /// Duplicate 8.3 DOS entry name was provided.
    DuplicateEntryName,
    /// Entry payload exceeded [`MAX_ENTRY_BYTES`].
    EntryTooLarge,
    /// Synthesized image exceeded [`MAX_IMAGE_BYTES`].
    ImageTooLarge,
    /// Atomic seed seal rejected the transition or access after retire.
    InvalidSealState,
}

/// Entry classification accepted by the seed disk validator.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SeedEntryKind {
    /// Regular read-only file.
    RegularFile,
    /// Symbolic link (always rejected with [`SeedError::SymlinkRejected`]).
    Symlink,
}

/// Validated seed-disk file entry with uppercase 8.3 DOS short name.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SeedEntry {
    pub(crate) dos_name: [u8; 11],
    pub(crate) data: Vec<u8>,
}

impl SeedEntry {
    /// Validates and constructs a regular-file seed entry.
    ///
    /// Rejects symlinks, invalid 8.3 names, and payloads larger than
    /// [`MAX_ENTRY_BYTES`].
    pub fn new(kind: SeedEntryKind, dos_name: &str, data: Vec<u8>) -> Result<Self, SeedError> {
        if kind != SeedEntryKind::RegularFile {
            return Err(SeedError::SymlinkRejected);
        }
        if data.len() > MAX_ENTRY_BYTES {
            return Err(SeedError::EntryTooLarge);
        }
        let encoded = validate_dos_short_name(dos_name)?;
        Ok(Self {
            dos_name: encoded,
            data,
        })
    }

    /// Validates an `authorized_keys` payload and constructs an `AUTHKEYS`
    /// regular-file entry.
    pub fn authorized_keys(bytes: Vec<u8>) -> Result<Self, SeedError> {
        let _ = validate_authorized_keys(&bytes)?;
        Self::new(SeedEntryKind::RegularFile, "AUTHKEYS", bytes)
    }

    /// Returns the encoded 11-byte uppercase 8.3 DOS directory entry name.
    #[must_use]
    pub const fn dos_name(&self) -> [u8; 11] {
        self.dos_name
    }

    /// Returns the immutable file payload bytes.
    #[must_use]
    pub fn data(&self) -> &[u8] {
        &self.data
    }
}

/// Validates an OpenSSH `authorized_keys` payload:
/// - non-empty and `<= MAX_AUTHORIZED_KEYS_BYTES` (`65_536`)
/// - printable ASCII (`0x20..=0x7E`) plus LF (`\n`) only (zero control bytes)
/// - every non-empty line begins literally with `"ssh-ed25519 "` (zero forced
///   options such as `command=`, `from=`, `environment=`, `permitopen=`)
/// - valid base64 decoding to an exact 51-byte `ssh-ed25519` wire blob
///
/// Returns the count of validated keys on success.
pub fn validate_authorized_keys(bytes: &[u8]) -> Result<usize, SeedError> {
    if bytes.is_empty() {
        return Err(SeedError::EmptyKeys);
    }
    if bytes.len() > MAX_AUTHORIZED_KEYS_BYTES {
        return Err(SeedError::KeysTooLarge);
    }
    for &b in bytes {
        if b != b'\n' && !(0x20..=0x7E).contains(&b) {
            return Err(SeedError::ControlByte);
        }
    }
    let text = core::str::from_utf8(bytes).map_err(|_| SeedError::ControlByte)?;
    let mut key_count = 0usize;
    for raw_line in text.split('\n') {
        if raw_line.is_empty() {
            continue;
        }
        if raw_line.starts_with(' ') || raw_line.ends_with(' ') {
            return Err(SeedError::InvalidSshKeyLine);
        }
        let Some(rest) = raw_line.strip_prefix(ED25519_PREFIX) else {
            // Distinguish forced options from other key algorithms.
            if raw_line.contains('=')
                || raw_line.starts_with("no-")
                || raw_line.starts_with("cert-authority")
                || raw_line.starts_with("agent-forwarding")
                || raw_line.starts_with("port-forwarding")
                || raw_line.starts_with("pty")
                || raw_line.starts_with("restrict")
            {
                return Err(SeedError::ForcedOptionsPresent);
            }
            return Err(SeedError::NonEd25519Key);
        };
        let (b64, comment) = match rest.split_once(' ') {
            Some((k, c)) => (k, Some(c)),
            None => (rest, None),
        };
        if b64.is_empty() {
            return Err(SeedError::InvalidSshKeyLine);
        }
        if let Some(c) = comment
            && (c.is_empty() || !c.bytes().all(|b| (0x20..=0x7E).contains(&b)))
        {
            return Err(SeedError::InvalidSshKeyLine);
        }
        verify_ed25519_wire_blob(b64)?;
        key_count += 1;
    }
    if key_count == 0 {
        return Err(SeedError::EmptyKeys);
    }
    Ok(key_count)
}

fn decode_b64_char(b: u8) -> Option<u8> {
    match b {
        b'A'..=b'Z' => Some(b - b'A'),
        b'a'..=b'z' => Some(b - b'a' + 26),
        b'0'..=b'9' => Some(b - b'0' + 52),
        b'+' => Some(62),
        b'/' => Some(63),
        _ => None,
    }
}

fn verify_ed25519_wire_blob(b64: &str) -> Result<(), SeedError> {
    let raw = b64.as_bytes();
    if !raw.len().is_multiple_of(4) || raw.len() != 68 {
        return Err(SeedError::InvalidSshKeyLine);
    }
    let mut out = [0u8; ED25519_BLOB_LEN];
    let mut out_idx = 0usize;
    let mut i = 0usize;
    while i < raw.len() {
        let c0 = decode_b64_char(raw[i]).ok_or(SeedError::InvalidSshKeyLine)?;
        let c1 = decode_b64_char(raw[i + 1]).ok_or(SeedError::InvalidSshKeyLine)?;
        let p2 = raw[i + 2] == b'=';
        let p3 = raw[i + 3] == b'=';
        if p2 && !p3 {
            return Err(SeedError::InvalidSshKeyLine);
        }
        if (p2 || p3) && i + 4 != raw.len() {
            return Err(SeedError::InvalidSshKeyLine);
        }
        let b0 = (c0 << 2) | (c1 >> 4);
        if out_idx >= ED25519_BLOB_LEN {
            return Err(SeedError::InvalidSshKeyLine);
        }
        out[out_idx] = b0;
        out_idx += 1;
        if !p2 {
            let c2 = decode_b64_char(raw[i + 2]).ok_or(SeedError::InvalidSshKeyLine)?;
            if out_idx >= ED25519_BLOB_LEN {
                return Err(SeedError::InvalidSshKeyLine);
            }
            out[out_idx] = (c1 << 4) | (c2 >> 2);
            out_idx += 1;
            if !p3 {
                let c3 = decode_b64_char(raw[i + 3]).ok_or(SeedError::InvalidSshKeyLine)?;
                if out_idx >= ED25519_BLOB_LEN {
                    return Err(SeedError::InvalidSshKeyLine);
                }
                out[out_idx] = (c2 << 6) | c3;
                out_idx += 1;
            }
        }
        i += 4;
    }
    if out_idx != ED25519_BLOB_LEN {
        return Err(SeedError::InvalidSshKeyLine);
    }
    // Check SSH wire format: u32_be(11) + "ssh-ed25519" + u32_be(32) + <32-byte key>
    if &out[0..4] != b"\x00\x00\x00\x0b"
        || &out[4..15] != b"ssh-ed25519"
        || &out[15..19] != b"\x00\x00\x00\x20"
    {
        return Err(SeedError::NonEd25519Key);
    }
    Ok(())
}

/// Validates and encodes an uppercase 8.3 DOS short filename into 11 ASCII bytes
/// padded with spaces (`0x20`).
pub fn validate_dos_short_name(name: &str) -> Result<[u8; 11], SeedError> {
    if name.is_empty() || name.len() > 12 {
        return Err(SeedError::InvalidEntryName);
    }
    let (base, ext) = match name.split_once('.') {
        Some((b, e)) => {
            if e.contains('.') || e.is_empty() {
                return Err(SeedError::InvalidEntryName);
            }
            (b, e)
        }
        None => (name, ""),
    };
    if base.is_empty() || base.len() > 8 || ext.len() > 3 {
        return Err(SeedError::InvalidEntryName);
    }
    if !is_dos_chars(base) || !is_dos_chars(ext) {
        return Err(SeedError::InvalidEntryName);
    }
    let mut out = [b' '; 11];
    out[..base.len()].copy_from_slice(base.as_bytes());
    out[8..8 + ext.len()].copy_from_slice(ext.as_bytes());
    Ok(out)
}

#[inline]
pub(crate) const fn is_dos_chars(s: &str) -> bool {
    is_dos_bytes(s.as_bytes())
}

#[inline]
pub(crate) const fn is_dos_bytes(bytes: &[u8]) -> bool {
    let mut i = 0;
    while i < bytes.len() {
        let b = bytes[i];
        let ok = (b >= b'A' && b <= b'Z') || (b >= b'0' && b <= b'9') || b == b'_' || b == b'-';
        if !ok {
            return false;
        }
        i += 1;
    }
    true
}

#[cfg(all(test, not(loom)))]
pub(crate) const TEST_KEY_LINE: &str =
    "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA test@lab\n";

#[cfg(all(test, not(loom)))]
mod tests {
    use super::*;

    #[test]
    fn accepts_valid_ed25519_key() {
        assert_eq!(validate_authorized_keys(TEST_KEY_LINE.as_bytes()), Ok(1));
    }

    #[test]
    fn rejects_forced_options_and_other_types_and_control_bytes() {
        let forced = b"command=\"/bin/sh\" ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\n";
        assert_eq!(
            validate_authorized_keys(forced),
            Err(SeedError::ForcedOptionsPresent)
        );
        let rsa = b"ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAAAgQ\n";
        assert_eq!(validate_authorized_keys(rsa), Err(SeedError::NonEd25519Key));
        let ctrl =
            b"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\r\n";
        assert_eq!(validate_authorized_keys(ctrl), Err(SeedError::ControlByte));
        let too_big = alloc::vec![b'A'; MAX_AUTHORIZED_KEYS_BYTES + 1];
        assert_eq!(
            validate_authorized_keys(&too_big),
            Err(SeedError::KeysTooLarge)
        );
    }

    #[test]
    fn rejects_symlinks_and_bad_dos_names() {
        assert_eq!(
            SeedEntry::new(SeedEntryKind::Symlink, "LINK", alloc::vec![]),
            Err(SeedError::SymlinkRejected)
        );
        assert_eq!(
            validate_dos_short_name("bad/name"),
            Err(SeedError::InvalidEntryName)
        );
        assert_eq!(
            validate_dos_short_name("lower"),
            Err(SeedError::InvalidEntryName)
        );
        assert_eq!(
            validate_dos_short_name("AUTHKEYS.TXT").unwrap(),
            *b"AUTHKEYSTXT"
        );
    }
}
