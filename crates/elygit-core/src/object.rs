// SPDX-FileCopyrightText: Copyright 2026 Tyler Port
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Git object identifiers (SHA-1 20B / SHA-256 32B) and overflow-free object
//! header parsing (`blob`, `tree`, `commit`, `tag`).

use crate::GitError;
use alloc::string::String;
use alloc::vec::Vec;

/// SHA-1 object ID length in bytes.
pub const SHA1_LEN: usize = 20;
/// SHA-256 object ID length in bytes.
pub const SHA256_LEN: usize = 32;

/// Hash algorithm format used by a Git repository.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum HashAlgo {
    /// Legacy 20-byte SHA-1 object format.
    Sha1,
    /// 32-byte SHA-256 object format.
    Sha256,
}

impl HashAlgo {
    /// Digest length in raw bytes.
    #[must_use]
    pub const fn digest_len(self) -> usize {
        match self {
            Self::Sha1 => SHA1_LEN,
            Self::Sha256 => SHA256_LEN,
        }
    }

    /// Digest length in hexadecimal characters.
    #[must_use]
    pub const fn hex_len(self) -> usize {
        self.digest_len() * 2
    }
}

/// Typed Git object identifier supporting both SHA-1 (20B) and SHA-256 (32B).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ObjectId {
    /// 20-byte SHA-1 object ID.
    Sha1([u8; SHA1_LEN]),
    /// 32-byte SHA-256 object ID.
    Sha256([u8; SHA256_LEN]),
}

const fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

const HEX_LOWER: &[u8; 16] = b"0123456789abcdef";

impl ObjectId {
    /// Returns the all-zero null object ID for `algo`.
    #[must_use]
    pub const fn zero(algo: HashAlgo) -> Self {
        match algo {
            HashAlgo::Sha1 => Self::Sha1([0u8; SHA1_LEN]),
            HashAlgo::Sha256 => Self::Sha256([0u8; SHA256_LEN]),
        }
    }

    /// Returns the hash algorithm of this object ID.
    #[must_use]
    pub const fn algo(self) -> HashAlgo {
        match self {
            Self::Sha1(_) => HashAlgo::Sha1,
            Self::Sha256(_) => HashAlgo::Sha256,
        }
    }

    /// Returns the raw digest bytes.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8] {
        match self {
            Self::Sha1(b) => b,
            Self::Sha256(b) => b,
        }
    }

    /// True if every byte of this digest is zero.
    #[must_use]
    pub fn is_zero(&self) -> bool {
        self.as_bytes().iter().all(|&b| b == 0)
    }

    /// Constructs an [`ObjectId`] from raw digest bytes (length must be 20 or 32).
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, GitError> {
        match bytes.len() {
            SHA1_LEN => {
                let mut out = [0u8; SHA1_LEN];
                out.copy_from_slice(bytes);
                Ok(Self::Sha1(out))
            }
            SHA256_LEN => {
                let mut out = [0u8; SHA256_LEN];
                out.copy_from_slice(bytes);
                Ok(Self::Sha256(out))
            }
            _ => Err(GitError::InvalidObjectId),
        }
    }

    /// Parses a 40-char (SHA-1) or 64-char (SHA-256) lowercase hex string.
    ///
    /// Strictly requires lowercase hex matching canonical Git object names.
    pub fn from_hex(hex: &[u8]) -> Result<Self, GitError> {
        match hex.len() {
            40 => {
                let mut out = [0u8; SHA1_LEN];
                decode_hex_into(hex, &mut out)?;
                Ok(Self::Sha1(out))
            }
            64 => {
                let mut out = [0u8; SHA256_LEN];
                decode_hex_into(hex, &mut out)?;
                Ok(Self::Sha256(out))
            }
            _ => Err(GitError::InvalidObjectId),
        }
    }

    /// Writes lowercase hexadecimal digits for this object ID into `out` without
    /// heap allocation, returning the exact byte length written (`40` or `64`).
    #[must_use]
    pub fn to_hex_into(&self, out: &mut [u8; SHA256_LEN * 2]) -> usize {
        encode_hex_into(self.as_bytes(), out)
    }

    /// Formats this object ID as a lowercase hexadecimal string.
    #[must_use]
    pub fn to_hex_string(&self) -> String {
        let mut buf = [0u8; SHA256_LEN * 2];
        let n = self.to_hex_into(&mut buf);
        // `HEX_LOWER` contains only valid ASCII bytes.
        let s = core::str::from_utf8(&buf[..n]).expect("HEX_LOWER is valid ASCII");
        String::from(s)
    }
}

fn encode_hex_into(bytes: &[u8], out: &mut [u8]) -> usize {
    let mut i = 0;
    while i < bytes.len() {
        let b = bytes[i];
        out[i * 2] = HEX_LOWER[(b >> 4) as usize];
        out[i * 2 + 1] = HEX_LOWER[(b & 0x0f) as usize];
        i += 1;
    }
    bytes.len() * 2
}

fn decode_hex_into(hex: &[u8], out: &mut [u8]) -> Result<(), GitError> {
    if hex.len() != out.len() * 2 {
        return Err(GitError::InvalidObjectId);
    }
    let mut i = 0;
    while i < out.len() {
        let hi_b = hex[i * 2];
        let lo_b = hex[i * 2 + 1];
        if hi_b.is_ascii_uppercase() || lo_b.is_ascii_uppercase() {
            return Err(GitError::InvalidObjectId);
        }
        let hi = hex_val(hi_b).ok_or(GitError::InvalidObjectId)?;
        let lo = hex_val(lo_b).ok_or(GitError::InvalidObjectId)?;
        out[i] = (hi << 4) | lo;
        i += 1;
    }
    Ok(())
}

/// Core Git object kinds.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ObjectKind {
    /// File contents (`blob`).
    Blob,
    /// Directory listing (`tree`).
    Tree,
    /// Commit graph node (`commit`).
    Commit,
    /// Annotated tag (`tag`).
    Tag,
}

impl ObjectKind {
    /// Canonical lowercase Git header token.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Blob => "blob",
            Self::Tree => "tree",
            Self::Commit => "commit",
            Self::Tag => "tag",
        }
    }

    /// Decodes a canonical lowercase object type token.
    #[must_use]
    pub const fn from_bytes(raw: &[u8]) -> Option<Self> {
        match raw {
            b"blob" => Some(Self::Blob),
            b"tree" => Some(Self::Tree),
            b"commit" => Some(Self::Commit),
            b"tag" => Some(Self::Tag),
            _ => None,
        }
    }
}

/// Parsed Git loose/decompressed object header (`"<kind> <decimal-size>\0"`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ObjectHeader {
    /// Object kind (`blob`, `tree`, `commit`, or `tag`).
    pub kind: ObjectKind,
    /// Payload size in bytes.
    pub size: u64,
    /// Exact header byte length including the terminating `\0`.
    pub header_len: usize,
}

fn find_byte(bytes: &[u8], needle: u8) -> Option<usize> {
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == needle {
            return Some(i);
        }
        i += 1;
    }
    None
}

/// Parses a Git object header with strict canonical decimal size and overflow checking.
pub fn parse_object_header(bytes: &[u8]) -> Result<ObjectHeader, GitError> {
    let nul_pos = find_byte(bytes, 0).ok_or(GitError::InvalidObjectHeader)?;
    let hdr = &bytes[..nul_pos];
    let sp_pos = find_byte(hdr, b' ').ok_or(GitError::InvalidObjectHeader)?;
    let kind = ObjectKind::from_bytes(&hdr[..sp_pos]).ok_or(GitError::InvalidObjectHeader)?;
    let size_bytes = &hdr[sp_pos + 1..];
    if size_bytes.is_empty() {
        return Err(GitError::InvalidObjectHeader);
    }
    // Git forbids leading zeros except for exact "0".
    if size_bytes.len() > 1 && size_bytes[0] == b'0' {
        return Err(GitError::InvalidObjectHeader);
    }
    let mut size: u64 = 0;
    let mut i = 0;
    while i < size_bytes.len() {
        let b = size_bytes[i];
        if !b.is_ascii_digit() {
            return Err(GitError::InvalidObjectHeader);
        }
        let digit = u64::from(b - b'0');
        size = size
            .checked_mul(10)
            .and_then(|v| v.checked_add(digit))
            .ok_or(GitError::Overflow)?;
        i += 1;
    }
    Ok(ObjectHeader {
        kind,
        size,
        header_len: nul_pos + 1,
    })
}

/// Formats a canonical Git object header (`"<kind> <decimal-size>\0"`) into `out`
/// without heap allocation, returning the exact byte length written.
#[must_use]
pub fn format_object_header_into(kind: ObjectKind, mut size: u64, out: &mut [u8; 32]) -> usize {
    let tag = kind.as_str().as_bytes();
    out[..tag.len()].copy_from_slice(tag);
    let mut pos = tag.len();
    out[pos] = b' ';
    pos += 1;
    if size == 0 {
        out[pos] = b'0';
        pos += 1;
    } else {
        let mut digits = [0u8; 20];
        let mut idx = digits.len();
        while size > 0 {
            idx -= 1;
            digits[idx] = b'0' + (size % 10) as u8;
            size /= 10;
        }
        let digit_len = digits.len() - idx;
        out[pos..pos + digit_len].copy_from_slice(&digits[idx..]);
        pos += digit_len;
    }
    out[pos] = 0;
    pos + 1
}

/// Formats a canonical Git object header (`"<kind> <decimal-size>\0"`).
#[must_use]
pub fn format_object_header(kind: ObjectKind, size: u64) -> Vec<u8> {
    let mut buf = [0u8; 32];
    let n = format_object_header_into(kind, size, &mut buf);
    buf[..n].to_vec()
}

/// Parses a complete object frame and verifies payload length equals `header.size`.
pub fn parse_object_frame(bytes: &[u8]) -> Result<(ObjectHeader, &[u8]), GitError> {
    let hdr = parse_object_header(bytes)?;
    let payload = &bytes[hdr.header_len..];
    if (payload.len() as u64) != hdr.size {
        return Err(GitError::ObjectSizeMismatch);
    }
    Ok((hdr, payload))
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    #[kani::proof]
    #[kani::unwind(12)]
    fn kani_object_header_roundtrip_exact() {
        let kind_sel: u8 = kani::any();
        let kind = match kind_sel & 3 {
            0 => ObjectKind::Blob,
            1 => ObjectKind::Tree,
            2 => ObjectKind::Commit,
            _ => ObjectKind::Tag,
        };
        let r0: u8 = kani::any::<u8>() & 0x0f;
        let r1: u8 = kani::any::<u8>() & 0x0f;
        let d0: u8 = if r0 == 0 {
            1
        } else if r0 <= 9 {
            r0
        } else {
            9
        };
        let d1: u8 = if r1 <= 9 { r1 } else { 9 };
        let expected = u64::from(d0) * 10 + u64::from(d1);
        let raw = match kind {
            ObjectKind::Blob => [b'b', b'l', b'o', b'b', b' ', b'0' + d0, b'0' + d1, 0, 0, 0],
            ObjectKind::Tree => [b't', b'r', b'e', b'e', b' ', b'0' + d0, b'0' + d1, 0, 0, 0],
            ObjectKind::Commit => [
                b'c',
                b'o',
                b'm',
                b'm',
                b'i',
                b't',
                b' ',
                b'0' + d0,
                b'0' + d1,
                0,
            ],
            ObjectKind::Tag => [b't', b'a', b'g', b' ', b'0' + d0, b'0' + d1, 0, 0, 0, 0],
        };
        let expected_len = match kind {
            ObjectKind::Blob | ObjectKind::Tree => 8,
            ObjectKind::Commit => 10,
            ObjectKind::Tag => 7,
        };
        let parsed =
            parse_object_header(&raw[..expected_len]).expect("canonical header always parses");
        assert_eq!(parsed.kind, kind);
        assert_eq!(parsed.size, expected);
        assert_eq!(parsed.header_len, expected_len);
    }

    #[kani::proof]
    #[kani::unwind(24)]
    fn kani_object_id_sha1_roundtrip_exact() {
        let bytes: [u8; SHA1_LEN] = kani::any();
        let id = ObjectId::Sha1(bytes);
        let mut hex = [0u8; SHA1_LEN * 2];
        let n = encode_hex_into(id.as_bytes(), &mut hex);
        assert_eq!(n, SHA1_LEN * 2);
        let decoded = ObjectId::from_hex(&hex).expect("hex always decodes");
        assert_eq!(decoded, id);
    }
}

#[cfg(all(test, not(loom)))]
mod tests {
    use super::*;

    #[test]
    fn oid_sha1_and_sha256_roundtrip_and_reject_bad() {
        let sha1_hex = b"e69de29bb2d1d6434b8b29ae775ad8c2e48c5391";
        let id1 = ObjectId::from_hex(sha1_hex).unwrap();
        assert_eq!(id1.algo(), HashAlgo::Sha1);
        assert_eq!(id1.to_hex_string().as_bytes(), sha1_hex);
        assert!(!id1.is_zero());
        assert!(ObjectId::zero(HashAlgo::Sha1).is_zero());

        let sha256_hex = b"473a0f4c3be8a93681a267e3b1e9a7dcda1185436fe141f7749120a303721813";
        let id2 = ObjectId::from_hex(sha256_hex).unwrap();
        assert_eq!(id2.algo(), HashAlgo::Sha256);
        assert_eq!(id2.to_hex_string().as_bytes(), sha256_hex);

        // Uppercase and wrong length rejected.
        assert_eq!(
            ObjectId::from_hex(b"E69DE29BB2D1D6434B8B29AE775AD8C2E48C5391"),
            Err(GitError::InvalidObjectId)
        );
        assert_eq!(ObjectId::from_hex(b"abcd"), Err(GitError::InvalidObjectId));
        assert_eq!(
            ObjectId::from_bytes(&[0u8; 19]),
            Err(GitError::InvalidObjectId)
        );
    }

    #[test]
    fn object_header_validation_and_overflow_rejection() {
        let mut frame = format_object_header(ObjectKind::Blob, 5);
        frame.extend_from_slice(b"hello");
        let (hdr, payload) = parse_object_frame(&frame).unwrap();
        assert_eq!(hdr.kind, ObjectKind::Blob);
        assert_eq!(hdr.size, 5);
        assert_eq!(payload, b"hello");

        assert_eq!(
            parse_object_header(b"blob 05\0"),
            Err(GitError::InvalidObjectHeader)
        );
        assert_eq!(
            parse_object_header(b"blob 00\0"),
            Err(GitError::InvalidObjectHeader)
        );
        assert_eq!(
            parse_object_header(b"blob \0"),
            Err(GitError::InvalidObjectHeader)
        );
        assert_eq!(
            parse_object_header(b"bogus 1\0"),
            Err(GitError::InvalidObjectHeader)
        );
        assert_eq!(
            parse_object_header(b"blob 12"),
            Err(GitError::InvalidObjectHeader)
        );
        assert_eq!(
            parse_object_header(b"commit 99999999999999999999999\0"),
            Err(GitError::Overflow)
        );
        assert_eq!(
            parse_object_frame(b"blob 6\0hello"),
            Err(GitError::ObjectSizeMismatch)
        );
        assert_eq!(parse_object_header(b"tree 0\0").unwrap().size, 0);
    }
}
