//! Strict Nix store-path parsing, validation, and output hash derivation.

use std::fmt;

use crate::base32::{NIX_BASE32_ALPHABET, is_nix_base32_char};
use crate::sha256::Sha256;

/// Default Nix store directory prefix.
pub const DEFAULT_STORE_DIR: &str = "/nix/store";

/// Maximum byte length of a store-path name component (after the `-`).
pub const MAX_STORE_PATH_NAME_LEN: usize = 211;

/// Exact character length of a store-path digest prefix.
pub const STORE_PATH_HASH_LEN: usize = 32;

/// Errors returned while parsing or constructing a [`StorePath`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StorePathError {
    /// The path does not start with the expected store directory prefix.
    WrongStoreDir,
    /// The base name is too short to hold a 32-char hash, `-`, and non-empty name.
    TooShort,
    /// The 32-character digest prefix contains an invalid Nix-Base32 byte.
    InvalidHashChar {
        /// Offset inside the digest prefix.
        offset: usize,
        /// The rejected byte.
        byte: u8,
    },
    /// The separator after the 32-character digest prefix is not `-`.
    MissingSeparator,
    /// The name component is empty or exceeds [`MAX_STORE_PATH_NAME_LEN`].
    InvalidNameLength,
    /// The name component starts with `.`, equals `.` or `..`, or contains `..` traversal.
    InvalidNamePrefix,
    /// The name component contains a disallowed byte (such as `/`, NUL, or whitespace).
    InvalidNameChar {
        /// Offset inside the name component.
        offset: usize,
        /// The rejected byte.
        byte: u8,
    },
}

impl fmt::Display for StorePathError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::WrongStoreDir => write!(f, "path does not reside in expected store dir"),
            Self::TooShort => write!(f, "store path base name is too short"),
            Self::InvalidHashChar { offset, byte } => {
                write!(f, "invalid Nix-Base32 hash byte 0x{byte:02x} at {offset}")
            }
            Self::MissingSeparator => write!(f, "missing '-' separator after store-path hash"),
            Self::InvalidNameLength => write!(f, "invalid store-path name length"),
            Self::InvalidNamePrefix => write!(f, "store-path name may not start with '.'"),
            Self::InvalidNameChar { offset, byte } => {
                write!(f, "invalid store-path name byte 0x{byte:02x} at {offset}")
            }
        }
    }
}

impl std::error::Error for StorePathError {}

/// Validated Nix store path (`<store_dir>/<32-char-hash>-<name>`).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct StorePath {
    store_dir: String,
    hash_part: String,
    name: String,
}

impl StorePath {
    /// Validate a full store path under `store_dir` without allocating.
    pub fn validate_in(store_dir: &str, full_path: &str) -> Result<(), StorePathError> {
        let prefix = store_dir.trim_end_matches('/');
        let rest = full_path
            .strip_prefix(prefix)
            .and_then(|s| s.strip_prefix('/'))
            .ok_or(StorePathError::WrongStoreDir)?;
        Self::validate_base_name(rest)
    }

    /// Validate a store-path base name (`<32-char-hash>-<name>`) without allocating.
    pub fn validate_base_name(base_name: &str) -> Result<(), StorePathError> {
        let bytes = base_name.as_bytes();
        if bytes.len() < STORE_PATH_HASH_LEN + 2 {
            return Err(StorePathError::TooShort);
        }
        for (i, &b) in bytes[..STORE_PATH_HASH_LEN].iter().enumerate() {
            if !is_nix_base32_char(b) {
                return Err(StorePathError::InvalidHashChar { offset: i, byte: b });
            }
        }
        if bytes[STORE_PATH_HASH_LEN] != b'-' {
            return Err(StorePathError::MissingSeparator);
        }
        validate_store_name(&base_name[STORE_PATH_HASH_LEN + 1..])
    }

    /// Parse a full store path under `store_dir` (e.g. `/nix/store/<hash>-<name>`).
    pub fn parse_in(store_dir: &str, full_path: &str) -> Result<Self, StorePathError> {
        let prefix = store_dir.trim_end_matches('/');
        let rest = full_path
            .strip_prefix(prefix)
            .and_then(|s| s.strip_prefix('/'))
            .ok_or(StorePathError::WrongStoreDir)?;
        Self::parse_base_name_in(prefix, rest)
    }

    /// Parse a full store path under [`DEFAULT_STORE_DIR`].
    pub fn parse(full_path: &str) -> Result<Self, StorePathError> {
        Self::parse_in(DEFAULT_STORE_DIR, full_path)
    }

    /// Parse a store-path base name (`<32-char-hash>-<name>`) inside `store_dir`.
    pub fn parse_base_name_in(store_dir: &str, base_name: &str) -> Result<Self, StorePathError> {
        Self::validate_base_name(base_name)?;
        let name = &base_name[STORE_PATH_HASH_LEN + 1..];
        Ok(Self {
            store_dir: store_dir.trim_end_matches('/').to_owned(),
            hash_part: base_name[..STORE_PATH_HASH_LEN].to_owned(),
            name: name.to_owned(),
        })
    }

    /// Parse a store-path base name under [`DEFAULT_STORE_DIR`].
    pub fn parse_base_name(base_name: &str) -> Result<Self, StorePathError> {
        Self::parse_base_name_in(DEFAULT_STORE_DIR, base_name)
    }

    /// Return the store directory (without trailing slash).
    #[must_use]
    pub fn store_dir(&self) -> &str {
        &self.store_dir
    }

    /// Return the 32-character Nix-Base32 hash prefix.
    #[must_use]
    pub fn hash_part(&self) -> &str {
        &self.hash_part
    }

    /// Return the validated name suffix.
    #[must_use]
    pub fn name(&self) -> &str {
        &self.name
    }

    /// Return the base name `<hash>-<name>`.
    #[must_use]
    pub fn to_base_name(&self) -> String {
        format!("{}-{}", self.hash_part, self.name)
    }

    /// Return the full path `<store_dir>/<hash>-<name>`.
    #[must_use]
    pub fn to_full_path(&self) -> String {
        format!("{}/{}-{}", self.store_dir, self.hash_part, self.name)
    }
}

impl fmt::Display for StorePath {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_full_path())
    }
}

const fn build_store_name_lut() -> [bool; 256] {
    let mut lut = [false; 256];
    let mut b = 0usize;
    while b < 256 {
        let c = b as u8;
        lut[b] = c.is_ascii_alphanumeric() || matches!(c, b'+' | b'-' | b'.' | b'_' | b'?' | b'=');
        b += 1;
    }
    lut
}

const STORE_NAME_BYTE_LUT: [bool; 256] = build_store_name_lut();

/// Return `true` if `b` is allowed inside a Nix store-path name suffix.
#[must_use]
pub const fn is_valid_store_name_byte(b: u8) -> bool {
    STORE_NAME_BYTE_LUT[b as usize]
}

fn encode_hex_32(digest: &[u8; 32]) -> [u8; 64] {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = [0u8; 64];
    for (i, &b) in digest.iter().enumerate() {
        out[i * 2] = HEX[(b >> 4) as usize];
        out[i * 2 + 1] = HEX[(b & 0x0f) as usize];
    }
    out
}

fn encode_nix_base32_20(input: &[u8; 20]) -> [u8; STORE_PATH_HASH_LEN] {
    let mut out = [0u8; STORE_PATH_HASH_LEN];
    for (idx, slot) in out.iter_mut().enumerate() {
        let n = (STORE_PATH_HASH_LEN - 1) - idx;
        let b = n * 5;
        let i = b / 8;
        let j = b % 8;
        let mut c = input[i] >> j;
        if i + 1 < 20 && j > 3 {
            c |= input[i + 1] << (8 - j);
        }
        *slot = NIX_BASE32_ALPHABET[(c & 0x1f) as usize];
    }
    out
}

/// Validate a store-path name according to published Nix rules.
pub fn validate_store_name(name: &str) -> Result<(), StorePathError> {
    let bytes = name.as_bytes();
    if bytes.is_empty() || bytes.len() > MAX_STORE_PATH_NAME_LEN {
        return Err(StorePathError::InvalidNameLength);
    }
    if bytes[0] == b'.' {
        return Err(StorePathError::InvalidNamePrefix);
    }
    for (i, &b) in bytes.iter().enumerate() {
        if !is_valid_store_name_byte(b) {
            return Err(StorePathError::InvalidNameChar { offset: i, byte: b });
        }
    }
    Ok(())
}

/// XOR-fold a SHA-256 digest into Nix's 20-byte store-path digest (`compressHash`).
#[must_use]
pub fn compress_hash(digest: &[u8]) -> [u8; 20] {
    let mut out = [0u8; 20];
    for (i, &b) in digest.iter().enumerate() {
        out[i % 20] ^= b;
    }
    out
}

/// Construct a [`StorePath`] from a hash type tag (e.g. `"text"`, `"source"`) and inner digest.
pub fn make_store_path(
    store_dir: &str,
    tag: &str,
    inner_sha256: &[u8; 32],
    name: &str,
) -> Result<StorePath, StorePathError> {
    validate_store_name(name)?;
    let prefix = store_dir.trim_end_matches('/');
    let hex = encode_hex_32(inner_sha256);
    let mut h = Sha256::new();
    h.update(tag.as_bytes());
    h.update(b":sha256:");
    h.update(&hex);
    h.update(b":");
    h.update(prefix.as_bytes());
    h.update(b":");
    h.update(name.as_bytes());
    let compressed = compress_hash(&h.finalize());
    let hash_bytes = encode_nix_base32_20(&compressed);
    let hash_part = std::str::from_utf8(&hash_bytes)
        .map_err(|_| StorePathError::TooShort)?
        .to_owned();
    Ok(StorePath {
        store_dir: prefix.to_owned(),
        hash_part,
        name: name.to_owned(),
    })
}

/// Compute a `text` store path (as used by `builtins.toFile` and `.drv` files).
pub fn text_store_path(
    store_dir: &str,
    name: &str,
    content: &[u8],
    references: &[&str],
) -> Result<StorePath, StorePathError> {
    validate_store_name(name)?;
    let prefix = store_dir.trim_end_matches('/');
    let content_hash = Sha256::digest(content);
    let hex = encode_hex_32(&content_hash);
    let mut h = Sha256::new();
    h.update(b"text");
    for r in references {
        h.update(b":");
        h.update(r.as_bytes());
    }
    h.update(b":sha256:");
    h.update(&hex);
    h.update(b":");
    h.update(prefix.as_bytes());
    h.update(b":");
    h.update(name.as_bytes());
    let compressed = compress_hash(&h.finalize());
    let hash_bytes = encode_nix_base32_20(&compressed);
    let hash_part = std::str::from_utf8(&hash_bytes)
        .map_err(|_| StorePathError::TooShort)?
        .to_owned();
    Ok(StorePath {
        store_dir: prefix.to_owned(),
        hash_part,
        name: name.to_owned(),
    })
}

/// Compute a recursive `source` store path from a NAR SHA-256 digest.
pub fn source_store_path(
    store_dir: &str,
    name: &str,
    nar_sha256: &[u8; 32],
) -> Result<StorePath, StorePathError> {
    make_store_path(store_dir, "source", nar_sha256, name)
}

/// Compute a fixed-output store path (`fixed` flat file or `fixed:r` recursive NAR).
pub fn fixed_output_store_path(
    store_dir: &str,
    name: &str,
    sha256_digest: &[u8; 32],
    recursive: bool,
) -> Result<StorePath, StorePathError> {
    if recursive {
        return source_store_path(store_dir, name, sha256_digest);
    }
    let hex = encode_hex_32(sha256_digest);
    let mut inner_h = Sha256::new();
    inner_h.update(b"fixed:out:sha256:");
    inner_h.update(&hex);
    inner_h.update(b":");
    let inner = inner_h.finalize();
    make_store_path(store_dir, "output:out", &inner, name)
}

/// Compute a derivation output store path from `hashDerivationModulo` SHA-256 digest.
pub fn output_store_path(
    store_dir: &str,
    output_name: &str,
    drv_modulo_sha256: &[u8; 32],
    target_name: &str,
) -> Result<StorePath, StorePathError> {
    let tag = format!("output:{output_name}");
    make_store_path(store_dir, &tag, drv_modulo_sha256, target_name)
}
