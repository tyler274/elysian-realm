//! Nix `.narinfo` parser, fingerprint canonicalizer, and fail-closed Ed25519 verifier.

use std::fmt;

use elynix_compat::{DEFAULT_STORE_DIR, StorePath, decode_base64, decode_nix_base32};

use crate::ed25519::verify_ed25519;

/// Errors returned while parsing or verifying a `.narinfo` record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NarInfoError {
    /// A line did not contain a `Key: Value` separator.
    MalformedLine(String),
    /// A required field was missing from the `.narinfo`.
    MissingField(&'static str),
    /// A numeric field could not be parsed.
    InvalidNumber(&'static str),
    /// A store path or reference failed validation.
    InvalidStorePath(String),
    /// A hash field did not match `sha256:<52-char nix-base32>`.
    InvalidHash(&'static str),
    /// A `Sig:` entry or trusted key was malformed.
    InvalidSignature(String),
    /// Signature verification failed (no trusted key matched or signature invalid).
    UntrustedOrInvalidSignature,
}

impl fmt::Display for NarInfoError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MalformedLine(l) => write!(f, "malformed .narinfo line: {l}"),
            Self::MissingField(field) => write!(f, "missing required .narinfo field: {field}"),
            Self::InvalidNumber(field) => write!(f, "invalid numeric .narinfo field: {field}"),
            Self::InvalidStorePath(p) => write!(f, "invalid store path in .narinfo: {p}"),
            Self::InvalidHash(field) => write!(f, "invalid hash in .narinfo field: {field}"),
            Self::InvalidSignature(s) => write!(f, "invalid signature/key encoding: {s}"),
            Self::UntrustedOrInvalidSignature => {
                write!(f, "narinfo signature verification failed")
            }
        }
    }
}

impl std::error::Error for NarInfoError {}

/// Parsed Nix Ed25519 signature (`<key-name>:<base64(64 bytes)>`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Signature {
    /// Key identifier before the `:`.
    pub name: String,
    /// Raw 64-byte Ed25519 signature.
    pub sig: [u8; 64],
}

/// Trusted Nix Ed25519 public key (`<key-name>:<base64(32 bytes)>`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrustedKey {
    /// Key identifier before the `:`.
    pub name: String,
    /// Raw 32-byte Ed25519 public key.
    pub pubkey: [u8; 32],
}

/// Parsed `.narinfo` metadata record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NarInfo {
    /// Store path (`StorePath:`).
    pub store_path: StorePath,
    /// Relative archive download path (`URL:`).
    pub url: String,
    /// Archive compression format (`Compression:`).
    pub compression: String,
    /// Compressed archive SHA-256 digest (`FileHash:`), if present.
    pub file_hash: Option<[u8; 32]>,
    /// Compressed archive byte size (`FileSize:`), if present.
    pub file_size: Option<u64>,
    /// Uncompressed NAR SHA-256 digest (`NarHash:`).
    pub nar_hash: [u8; 32],
    /// Raw `NarHash:` string preserved for exact fingerprint canonicalization.
    pub nar_hash_raw: String,
    /// Uncompressed NAR byte size (`NarSize:`).
    pub nar_size: u64,
    /// Referenced store-path base names (`References:`).
    pub references: Vec<String>,
    /// Optional deriver base name (`Deriver:`).
    pub deriver: Option<String>,
    /// Attached Ed25519 signatures (`Sig:`).
    pub sigs: Vec<Signature>,
    /// Optional content-addressed assertion (`CA:`).
    pub ca: Option<String>,
}

impl NarInfo {
    /// Construct the canonical Nix signing fingerprint string.
    ///
    /// Format: `1;<StorePath>;<NarHash>;<NarSize>;<comma-joined full reference paths>`.
    #[must_use]
    pub fn fingerprint(&self) -> String {
        let store_dir = self.store_path.store_dir();
        let refs: Vec<String> = self
            .references
            .iter()
            .map(|r| format!("{store_dir}/{r}"))
            .collect();
        format!(
            "1;{};{};{};{}",
            self.store_path.to_full_path(),
            self.nar_hash_raw,
            self.nar_size,
            refs.join(",")
        )
    }

    /// Fail-closed Ed25519 signature verification against `trusted_keys`.
    pub fn verify_signature(&self, trusted_keys: &[TrustedKey]) -> Result<(), NarInfoError> {
        if trusted_keys.is_empty() || self.sigs.is_empty() {
            return Err(NarInfoError::UntrustedOrInvalidSignature);
        }
        let fp = self.fingerprint();
        for sig in &self.sigs {
            for key in trusted_keys {
                if sig.name == key.name && verify_ed25519(&key.pubkey, fp.as_bytes(), &sig.sig) {
                    return Ok(());
                }
            }
        }
        Err(NarInfoError::UntrustedOrInvalidSignature)
    }
}

/// Parse a `sha256:<52-char nix-base32>` hash string into 32 raw bytes.
pub fn parse_nix_sha256(raw: &str, field: &'static str) -> Result<[u8; 32], NarInfoError> {
    let encoded = raw
        .strip_prefix("sha256:")
        .ok_or(NarInfoError::InvalidHash(field))?;
    if encoded.len() != 52 {
        return Err(NarInfoError::InvalidHash(field));
    }
    let decoded = decode_nix_base32(encoded).map_err(|_| NarInfoError::InvalidHash(field))?;
    let arr: [u8; 32] = decoded
        .try_into()
        .map_err(|_| NarInfoError::InvalidHash(field))?;
    Ok(arr)
}

/// Parse a Nix trusted public key (`<name>:<base64(32 bytes)>`).
pub fn parse_trusted_key(raw: &str) -> Result<TrustedKey, NarInfoError> {
    let (name, b64) = raw
        .split_once(':')
        .ok_or_else(|| NarInfoError::InvalidSignature(raw.to_owned()))?;
    if name.is_empty() {
        return Err(NarInfoError::InvalidSignature(raw.to_owned()));
    }
    let bytes = decode_base64(b64).map_err(|_| NarInfoError::InvalidSignature(raw.to_owned()))?;
    let pubkey: [u8; 32] = bytes
        .try_into()
        .map_err(|_| NarInfoError::InvalidSignature(raw.to_owned()))?;
    Ok(TrustedKey {
        name: name.to_owned(),
        pubkey,
    })
}

fn parse_sig(raw: &str) -> Result<Signature, NarInfoError> {
    let (name, b64) = raw
        .split_once(':')
        .ok_or_else(|| NarInfoError::InvalidSignature(raw.to_owned()))?;
    if name.is_empty() {
        return Err(NarInfoError::InvalidSignature(raw.to_owned()));
    }
    let bytes = decode_base64(b64).map_err(|_| NarInfoError::InvalidSignature(raw.to_owned()))?;
    let sig: [u8; 64] = bytes
        .try_into()
        .map_err(|_| NarInfoError::InvalidSignature(raw.to_owned()))?;
    Ok(Signature {
        name: name.to_owned(),
        sig,
    })
}

/// Parse a `.narinfo` document strictly.
pub fn parse_narinfo(text: &str) -> Result<NarInfo, NarInfoError> {
    let mut store_path: Option<StorePath> = None;
    let mut url: Option<String> = None;
    let mut compression: Option<String> = None;
    let mut file_hash: Option<[u8; 32]> = None;
    let mut file_size: Option<u64> = None;
    let mut nar_hash: Option<[u8; 32]> = None;
    let mut nar_hash_raw: Option<String> = None;
    let mut nar_size: Option<u64> = None;
    let mut references: Vec<String> = Vec::new();
    let mut deriver: Option<String> = None;
    let mut sigs: Vec<Signature> = Vec::new();
    let mut ca: Option<String> = None;

    for line in text.lines() {
        if line.is_empty() {
            continue;
        }
        let (key, val) = line
            .split_once(": ")
            .ok_or_else(|| NarInfoError::MalformedLine(line.to_owned()))?;
        match key {
            "StorePath" => {
                let sp = StorePath::parse(val)
                    .map_err(|_| NarInfoError::InvalidStorePath(val.to_owned()))?;
                store_path = Some(sp);
            }
            "URL" => url = Some(val.to_owned()),
            "Compression" => compression = Some(val.to_owned()),
            "FileHash" => file_hash = Some(parse_nix_sha256(val, "FileHash")?),
            "FileSize" => {
                file_size = Some(
                    val.parse::<u64>()
                        .map_err(|_| NarInfoError::InvalidNumber("FileSize"))?,
                );
            }
            "NarHash" => {
                nar_hash = Some(parse_nix_sha256(val, "NarHash")?);
                nar_hash_raw = Some(val.to_owned());
            }
            "NarSize" => {
                nar_size = Some(
                    val.parse::<u64>()
                        .map_err(|_| NarInfoError::InvalidNumber("NarSize"))?,
                );
            }
            "References" => {
                references.clear();
                for item in val.split_whitespace() {
                    StorePath::parse_base_name_in(DEFAULT_STORE_DIR, item)
                        .map_err(|_| NarInfoError::InvalidStorePath(item.to_owned()))?;
                    references.push(item.to_owned());
                }
            }
            "Deriver" => deriver = Some(val.to_owned()),
            "Sig" => sigs.push(parse_sig(val)?),
            "CA" => ca = Some(val.to_owned()),
            _ => {}
        }
    }

    Ok(NarInfo {
        store_path: store_path.ok_or(NarInfoError::MissingField("StorePath"))?,
        url: url.ok_or(NarInfoError::MissingField("URL"))?,
        compression: compression.unwrap_or_else(|| "none".to_owned()),
        file_hash,
        file_size,
        nar_hash: nar_hash.ok_or(NarInfoError::MissingField("NarHash"))?,
        nar_hash_raw: nar_hash_raw.ok_or(NarInfoError::MissingField("NarHash"))?,
        nar_size: nar_size.ok_or(NarInfoError::MissingField("NarSize"))?,
        references,
        deriver,
        sigs,
        ca,
    })
}
