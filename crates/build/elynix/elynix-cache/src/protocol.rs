//! Binary cache metadata codec, traversal guard, and fail-closed NAR verifier.

use std::collections::BTreeMap;
use std::fmt;

use elynix_compat::{DEFAULT_STORE_DIR, Sha256};
use elynix_nar::decode_nar;
use elynix_narinfo::{NarInfo, NarInfoError, TrustedKey, parse_narinfo};

/// Errors returned by binary cache protocol parsing and verification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CacheError {
    /// `nix-cache-info` was malformed or contained invalid fields.
    InvalidCacheInfo(&'static str),
    /// Cache URL/object path attempted traversal or used forbidden characters.
    InvalidCachePath,
    /// `.narinfo` parse or Ed25519 signature check failed.
    NarInfo(NarInfoError),
    /// Downloaded NAR byte length did not match `NarSize`.
    NarSizeMismatch {
        /// Expected byte length from `.narinfo`.
        expected: u64,
        /// Observed byte length received.
        actual: u64,
    },
    /// Downloaded NAR SHA-256 did not match `NarHash`.
    NarHashMismatch,
    /// Downloaded NAR failed structural decoding (truncated or corrupted).
    CorruptNar(String),
    /// Requested object was not found in the cache.
    NotFound,
}

impl fmt::Display for CacheError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidCacheInfo(msg) => write!(f, "invalid nix-cache-info: {msg}"),
            Self::InvalidCachePath => write!(f, "invalid or unsafe cache relative path"),
            Self::NarInfo(e) => write!(f, "narinfo error: {e}"),
            Self::NarSizeMismatch { expected, actual } => {
                write!(f, "NAR size mismatch: expected {expected}, got {actual}")
            }
            Self::NarHashMismatch => write!(f, "NAR SHA-256 digest mismatch"),
            Self::CorruptNar(e) => write!(f, "corrupt NAR archive: {e}"),
            Self::NotFound => write!(f, "cache object not found"),
        }
    }
}

impl std::error::Error for CacheError {}

/// Parsed `nix-cache-info` response.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CacheInfo {
    /// Store prefix served by this cache (e.g. `/nix/store`).
    pub store_dir: String,
    /// Whether mass-querying `.narinfo` records is supported.
    pub want_mass_query: bool,
    /// Substituter priority (lower = preferred; `0..=1000`).
    pub priority: u32,
}

impl Default for CacheInfo {
    fn default() -> Self {
        Self {
            store_dir: DEFAULT_STORE_DIR.to_string(),
            want_mass_query: true,
            priority: 40,
        }
    }
}

impl CacheInfo {
    /// Render canonical `nix-cache-info` text.
    #[must_use]
    pub fn render(&self) -> String {
        format!(
            "StoreDir: {}\nWantMassQuery: {}\nPriority: {}\n",
            self.store_dir,
            if self.want_mass_query { 1 } else { 0 },
            self.priority
        )
    }

    /// Parse `nix-cache-info` text with strict store-dir and priority bounds.
    pub fn parse(text: &str) -> Result<Self, CacheError> {
        let mut store_dir: Option<String> = None;
        let mut want_mass_query = false;
        let mut priority: Option<u32> = None;

        for line in text.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            let Some((k, v)) = trimmed.split_once(':') else {
                return Err(CacheError::InvalidCacheInfo("missing colon"));
            };
            let val = v.trim();
            match k.trim() {
                "StoreDir" => {
                    if !is_valid_store_dir(val) {
                        return Err(CacheError::InvalidCacheInfo("invalid StoreDir"));
                    }
                    store_dir = Some(val.to_string());
                }
                "WantMassQuery" => {
                    want_mass_query = match val {
                        "1" => true,
                        "0" => false,
                        _ => return Err(CacheError::InvalidCacheInfo("invalid WantMassQuery")),
                    };
                }
                "Priority" => {
                    let p: u32 = val
                        .parse()
                        .map_err(|_| CacheError::InvalidCacheInfo("invalid Priority"))?;
                    if !is_valid_priority(p) {
                        return Err(CacheError::InvalidCacheInfo("Priority out of bounds"));
                    }
                    priority = Some(p);
                }
                _ => {}
            }
        }

        Ok(Self {
            store_dir: store_dir.ok_or(CacheError::InvalidCacheInfo("missing StoreDir"))?,
            want_mass_query,
            priority: priority.unwrap_or(40),
        })
    }
}

/// Returns `true` iff `p` is within the accepted cache priority range (`0..=1000`).
#[must_use]
pub const fn is_valid_priority(p: u32) -> bool {
    p <= 1000
}

/// Returns `true` iff `store_dir` is an absolute path without `..` or NUL bytes.
#[must_use]
pub fn is_valid_store_dir(store_dir: &str) -> bool {
    let b = store_dir.as_bytes();
    if b.is_empty() || b[0] != b'/' {
        return false;
    }
    let mut i = 0usize;
    while i < b.len() {
        if b[i] == 0 {
            return false;
        }
        if i + 1 < b.len() && b[i] == b'.' && b[i + 1] == b'.' {
            return false;
        }
        i += 1;
    }
    true
}

/// Strict relative cache path validator blocking traversal, backslashes, NULs,
/// query/fragment injection, and percent-encoded dot/slash escapes.
pub fn validate_cache_rel_path(path: &str) -> Result<(), CacheError> {
    if path.is_empty() || path.starts_with('/') || path.len() > 256 {
        return Err(CacheError::InvalidCachePath);
    }
    let bytes = path.as_bytes();
    for i in 0..bytes.len() {
        let b = bytes[i];
        if b == 0 || b == b'\\' || b == b'?' || b == b'#' || b < 0x20 || b == 0x7f {
            return Err(CacheError::InvalidCachePath);
        }
        // Reject percent-encoded traversal characters (%2e, %2f, %5c, case-insensitive).
        if b == b'%' {
            if i + 2 >= bytes.len() {
                return Err(CacheError::InvalidCachePath);
            }
            let h1 = bytes[i + 1].to_ascii_lowercase();
            let h2 = bytes[i + 2].to_ascii_lowercase();
            if (h1 == b'2' && (h2 == b'e' || h2 == b'f')) || (h1 == b'5' && h2 == b'c') {
                return Err(CacheError::InvalidCachePath);
            }
        }
    }
    let mut seg_start = 0usize;
    let mut i = 0usize;
    while i <= bytes.len() {
        if i == bytes.len() || bytes[i] == b'/' {
            let seg = &bytes[seg_start..i];
            if seg.is_empty() || seg == b"." || seg == b".." {
                return Err(CacheError::InvalidCachePath);
            }
            seg_start = i + 1;
        }
        i += 1;
    }
    Ok(())
}

/// Serialize a [`NarInfo`] record into canonical `.narinfo` response text.
#[must_use]
pub fn serve_narinfo(info: &NarInfo) -> String {
    let mut out = format!(
        "StorePath: {}\nURL: {}\nCompression: {}\nNarHash: {}\nNarSize: {}\n",
        info.store_path.to_full_path(),
        info.url,
        info.compression,
        info.nar_hash_raw,
        info.nar_size
    );
    if !info.references.is_empty() {
        out.push_str(&format!("References: {}\n", info.references.join(" ")));
    }
    if let Some(d) = &info.deriver {
        out.push_str(&format!("Deriver: {d}\n"));
    }
    if let Some(ca) = &info.ca {
        out.push_str(&format!("CA: {ca}\n"));
    }
    for sig in &info.sigs {
        out.push_str(&format!(
            "Sig: {}:{}\n",
            sig.name,
            elynix_compat::encode_base64(&sig.sig)
        ));
    }
    out
}

/// Parse and verify a fetched `.narinfo` document (fails closed if unsigned or untrusted).
pub fn fetch_and_verify_narinfo(
    text: &str,
    trusted_keys: &[TrustedKey],
) -> Result<NarInfo, CacheError> {
    let info = parse_narinfo(text).map_err(CacheError::NarInfo)?;
    validate_cache_rel_path(&info.url)?;
    info.verify_signature(trusted_keys)
        .map_err(CacheError::NarInfo)?;
    Ok(info)
}

/// Constant-time 32-byte digest comparison.
fn ct_eq_32(a: &[u8; 32], b: &[u8; 32]) -> bool {
    let mut diff = 0u8;
    for i in 0..32 {
        diff |= a[i] ^ b[i];
    }
    diff == 0
}

/// Verify downloaded NAR bytes against `nar_info` size, SHA-256 hash, and grammar.
pub fn verify_nar_stream(nar_info: &NarInfo, nar_bytes: &[u8]) -> Result<(), CacheError> {
    let actual = nar_bytes.len() as u64;
    if actual != nar_info.nar_size {
        return Err(CacheError::NarSizeMismatch {
            expected: nar_info.nar_size,
            actual,
        });
    }
    let got = Sha256::digest(nar_bytes);
    if !ct_eq_32(&got, &nar_info.nar_hash) {
        return Err(CacheError::NarHashMismatch);
    }
    decode_nar(nar_bytes).map_err(|e| CacheError::CorruptNar(e.to_string()))?;
    Ok(())
}

/// Pure-safe in-memory binary cache implementing server and client verification flows.
#[derive(Debug, Default)]
pub struct MemoryBinaryCache {
    info: CacheInfo,
    narinfos: BTreeMap<String, String>,
    nars: BTreeMap<String, Vec<u8>>,
}

impl MemoryBinaryCache {
    /// Create a new empty cache serving `info`.
    #[must_use]
    pub fn new(info: CacheInfo) -> Self {
        Self {
            info,
            narinfos: BTreeMap::new(),
            nars: BTreeMap::new(),
        }
    }

    /// Return the rendered `nix-cache-info` document.
    #[must_use]
    pub fn get_cache_info(&self) -> String {
        self.info.render()
    }

    /// Insert a signed `.narinfo` and its verified uncompressed NAR archive.
    pub fn put_signed_nar(
        &mut self,
        narinfo_text: &str,
        nar_bytes: Vec<u8>,
        trusted_keys: &[TrustedKey],
    ) -> Result<(), CacheError> {
        let info = fetch_and_verify_narinfo(narinfo_text, trusted_keys)?;
        verify_nar_stream(&info, &nar_bytes)?;
        let hash_key = info.store_path.hash_part().to_string();
        let url_key = info.url.clone();
        self.nars.insert(url_key, nar_bytes);
        self.narinfos.insert(hash_key, serve_narinfo(&info));
        Ok(())
    }

    /// Fetch and verify a `.narinfo` by 32-char store-path hash part.
    pub fn get_narinfo(
        &self,
        hash_part: &str,
        trusted_keys: &[TrustedKey],
    ) -> Result<NarInfo, CacheError> {
        validate_cache_rel_path(hash_part)?;
        let text = self.narinfos.get(hash_part).ok_or(CacheError::NotFound)?;
        fetch_and_verify_narinfo(text, trusted_keys)
    }

    /// Fetch and verify NAR bytes by relative URL path against `nar_info`.
    pub fn get_nar(&self, url_path: &str, nar_info: &NarInfo) -> Result<&[u8], CacheError> {
        validate_cache_rel_path(url_path)?;
        let bytes = self.nars.get(url_path).ok_or(CacheError::NotFound)?;
        verify_nar_stream(nar_info, bytes)?;
        Ok(bytes.as_slice())
    }
}
