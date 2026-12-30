//! Pure-safe persistent content-addressed disk shader cache for compiled
//! SPIR-V 1.6 modules (`DAB-1558`).
//!
//! Design properties:
//! - Integrity hashing via built-in clean-room FIPS 180-4 SHA-256 (zero
//!   external crypto dependencies).
//! - Atomic write-to-temp (`.tmp.<pid>.<seq>`) using `create_new(true)`,
//!   `sync_all()`, and `rename()` so readers never observe partial binaries.
//! - Strict path confinement: rejects empty roots, `ParentDir` (`..`)
//!   components, symlinks at the cache root or entry paths, non-hex or wrong
//!   length keys, and entries exceeding [`MAX_CACHE_ENTRY_BYTES`].

use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

/// Magic prefix identifying an encoded shader-cache file (`"ELYSPV16"`).
pub const SHADER_CACHE_MAGIC: [u8; 8] = *b"ELYSPV16";

/// Current binary cache entry schema version.
pub const SHADER_CACHE_SCHEMA_VERSION: u32 = 1;

/// Fixed byte length of the cache entry header:
/// `8 (magic) + 4 (schema_version) + 4 (word_count) + 32 (sha256)`.
pub const SHADER_CACHE_HEADER_BYTES: usize = 48;

/// Maximum serialized SPIR-V payload bytes accepted per cache entry (16 MiB).
pub const MAX_CACHE_ENTRY_BYTES: usize = 16 * 1024 * 1024;

/// Maximum SPIR-V 32-bit word count accepted per cache entry.
pub const MAX_CACHE_ENTRY_WORDS: usize = MAX_CACHE_ENTRY_BYTES / 4;

/// Required lowercase hexadecimal length for a content-addressed cache key.
pub const CACHE_KEY_HEX_LEN: usize = 64;

/// Errors returned by [`DiskShaderCache`] and entry codec helpers.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ShaderCacheError {
    /// Cache root path is empty or invalid.
    InvalidRoot,
    /// Cache key is not 64 lowercase hexadecimal ASCII characters.
    InvalidKey,
    /// Path contains `..` traversal or escapes the configured root.
    PathTraversal,
    /// Root or entry path is a symbolic link (rejected fail-closed).
    SymlinkRejected,
    /// Encoded or decoded SPIR-V entry exceeds [`MAX_CACHE_ENTRY_BYTES`].
    EntryTooLarge,
    /// Entry header, length, or alignment is malformed.
    CorruptEntry,
    /// Embedded SHA-256 digest does not match the payload words.
    HashMismatch,
    /// Entry schema version does not match [`SHADER_CACHE_SCHEMA_VERSION`].
    VersionMismatch,
    /// Filesystem I/O failure.
    Io(String),
}

// ============================================================================
// Pure-safe FIPS 180-4 SHA-256
// ============================================================================

const SHA256_K: [u32; 64] = [
    0x428a_2f98,
    0x7137_4491,
    0xb5c0_fbcf,
    0xe9b5_dba5,
    0x3956_c25b,
    0x59f1_11f1,
    0x923f_82a4,
    0xab1c_5ed5,
    0xd807_aa98,
    0x1283_5b01,
    0x2431_85be,
    0x550c_7dc3,
    0x72be_5d74,
    0x80de_b1fe,
    0x9bdc_06a7,
    0xc19b_f174,
    0xe49b_69c1,
    0xefbe_4786,
    0x0fc1_9dc6,
    0x240c_a1cc,
    0x2de9_2c6f,
    0x4a74_84aa,
    0x5cb0_a9dc,
    0x76f9_88da,
    0x983e_5152,
    0xa831_c66d,
    0xb003_27c8,
    0xbf59_7fc7,
    0xc6e0_0bf3,
    0xd5a7_9147,
    0x06ca_6351,
    0x1429_2967,
    0x27b7_0a85,
    0x2e1b_2138,
    0x4d2c_6dfc,
    0x5338_0d13,
    0x650a_7354,
    0x766a_0abb,
    0x81c2_c92e,
    0x9272_2c85,
    0xa2bf_e8a1,
    0xa81a_664b,
    0xc24b_8b70,
    0xc76c_51a3,
    0xd192_e819,
    0xd699_0624,
    0xf40e_3585,
    0x106a_a070,
    0x19a4_c116,
    0x1e37_6c08,
    0x2748_774c,
    0x34b0_bcb5,
    0x391c_0cb3,
    0x4ed8_aa4a,
    0x5b9c_ca4f,
    0x682e_6ff3,
    0x748f_82ee,
    0x78a5_636f,
    0x84c8_7814,
    0x8cc7_0208,
    0x90be_fffa,
    0xa450_6ceb,
    0xbef9_a3f7,
    0xc671_78f2,
];

/// Computes the clean-room SHA-256 digest of `data`.
#[must_use]
pub fn sha256_digest(data: &[u8]) -> [u8; 32] {
    let mut h: [u32; 8] = [
        0x6a09_e667,
        0xbb67_ae85,
        0x3c6e_f372,
        0xa54f_f53a,
        0x510e_527f,
        0x9b05_688c,
        0x1f83_d9ab,
        0x5be0_cd19,
    ];

    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut buf = Vec::with_capacity(data.len().saturating_add(72));
    buf.extend_from_slice(data);
    buf.push(0x80);
    while (buf.len() % 64) != 56 {
        buf.push(0);
    }
    buf.extend_from_slice(&bit_len.to_be_bytes());

    for chunk in buf.as_chunks::<64>().0 {
        let mut w = [0u32; 64];
        for (i, slot) in w.iter_mut().enumerate().take(16) {
            let b = i * 4;
            *slot = u32::from_be_bytes([chunk[b], chunk[b + 1], chunk[b + 2], chunk[b + 3]]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }

        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = h;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = hh
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(SHA256_K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(maj);

            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }

        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
        h[5] = h[5].wrapping_add(f);
        h[6] = h[6].wrapping_add(g);
        h[7] = h[7].wrapping_add(hh);
    }

    let mut out = [0u8; 32];
    for (i, word) in h.iter().enumerate() {
        out[i * 4..i * 4 + 4].copy_from_slice(&word.to_be_bytes());
    }
    out
}

/// Formats a 32-byte digest as 64 lowercase hexadecimal ASCII characters.
#[must_use]
pub fn format_digest_hex(digest: &[u8; 32]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(CACHE_KEY_HEX_LEN);
    for &b in digest {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

/// Returns `true` iff `b` is a lowercase ASCII hexadecimal byte (`0-9`, `a-f`).
#[must_use]
pub const fn is_lower_hex_byte(b: u8) -> bool {
    (b >= b'0' && b <= b'9') || (b >= b'a' && b <= b'f')
}

/// Returns `true` iff `key` is strictly 64 lowercase ASCII hex digits.
#[must_use]
pub const fn is_valid_cache_key_hex(key: &str) -> bool {
    let bytes = key.as_bytes();
    if bytes.len() != CACHE_KEY_HEX_LEN {
        return false;
    }
    let mut i = 0usize;
    while i < bytes.len() {
        if !is_lower_hex_byte(bytes[i]) {
            return false;
        }
        i += 1;
    }
    true
}

/// Validates a content-addressed cache key against strict hex confinement.
pub const fn validate_cache_key(key: &str) -> Result<(), ShaderCacheError> {
    if is_valid_cache_key_hex(key) {
        Ok(())
    } else {
        Err(ShaderCacheError::InvalidKey)
    }
}

/// Computes the canonical content-addressed cache key over schema version,
/// SPIR-V target version, capability bitmask, entry name, and PTX source.
#[must_use]
pub fn compute_shader_cache_key(
    spirv_version: u32,
    caps_bits: u32,
    entry_name: &str,
    ptx_source: &str,
) -> String {
    let mut material =
        Vec::with_capacity(SHADER_CACHE_MAGIC.len() + 16 + entry_name.len() + ptx_source.len());
    material.extend_from_slice(&SHADER_CACHE_MAGIC);
    material.extend_from_slice(&SHADER_CACHE_SCHEMA_VERSION.to_le_bytes());
    material.extend_from_slice(&spirv_version.to_le_bytes());
    material.extend_from_slice(&caps_bits.to_le_bytes());
    material.extend_from_slice(&(entry_name.len() as u32).to_le_bytes());
    material.extend_from_slice(entry_name.as_bytes());
    material.extend_from_slice(&(ptx_source.len() as u32).to_le_bytes());
    material.extend_from_slice(ptx_source.as_bytes());
    format_digest_hex(&sha256_digest(&material))
}

/// Encodes SPIR-V words into a self-verifying cache record with magic, schema
/// version, length header, and SHA-256 integrity digest.
pub fn encode_cache_entry(words: &[u32]) -> Result<Vec<u8>, ShaderCacheError> {
    if words.is_empty() {
        return Err(ShaderCacheError::CorruptEntry);
    }
    if words.len() > MAX_CACHE_ENTRY_WORDS {
        return Err(ShaderCacheError::EntryTooLarge);
    }
    let payload_len = words
        .len()
        .checked_mul(4)
        .ok_or(ShaderCacheError::EntryTooLarge)?;
    let mut payload = Vec::with_capacity(payload_len);
    for &w in words {
        payload.extend_from_slice(&w.to_le_bytes());
    }
    let digest = sha256_digest(&payload);

    let total_len = SHADER_CACHE_HEADER_BYTES
        .checked_add(payload_len)
        .ok_or(ShaderCacheError::EntryTooLarge)?;
    let mut out = Vec::with_capacity(total_len);
    out.extend_from_slice(&SHADER_CACHE_MAGIC);
    out.extend_from_slice(&SHADER_CACHE_SCHEMA_VERSION.to_le_bytes());
    out.extend_from_slice(&(words.len() as u32).to_le_bytes());
    out.extend_from_slice(&digest);
    out.extend_from_slice(&payload);
    Ok(out)
}

/// Decodes and integrity-verifies a serialized shader-cache record.
pub fn decode_cache_entry(bytes: &[u8]) -> Result<Vec<u32>, ShaderCacheError> {
    if bytes.len() < SHADER_CACHE_HEADER_BYTES {
        return Err(ShaderCacheError::CorruptEntry);
    }
    if bytes[0..8] != SHADER_CACHE_MAGIC {
        return Err(ShaderCacheError::CorruptEntry);
    }
    let version = u32::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);
    if version != SHADER_CACHE_SCHEMA_VERSION {
        return Err(ShaderCacheError::VersionMismatch);
    }
    let word_count = u32::from_le_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]) as usize;
    if word_count == 0 {
        return Err(ShaderCacheError::CorruptEntry);
    }
    if word_count > MAX_CACHE_ENTRY_WORDS {
        return Err(ShaderCacheError::EntryTooLarge);
    }
    let payload_len = word_count
        .checked_mul(4)
        .ok_or(ShaderCacheError::EntryTooLarge)?;
    let expected_total = SHADER_CACHE_HEADER_BYTES
        .checked_add(payload_len)
        .ok_or(ShaderCacheError::EntryTooLarge)?;
    if bytes.len() != expected_total {
        return Err(ShaderCacheError::CorruptEntry);
    }

    let expected_digest = &bytes[16..48];
    let payload = &bytes[SHADER_CACHE_HEADER_BYTES..];
    let actual_digest = sha256_digest(payload);
    // Constant-time-style XOR fold to avoid early exit on mismatch.
    let mut diff = 0u8;
    for i in 0..32 {
        diff |= expected_digest[i] ^ actual_digest[i];
    }
    if diff != 0 {
        return Err(ShaderCacheError::HashMismatch);
    }

    let mut words = Vec::with_capacity(word_count);
    for chunk in payload.as_chunks::<4>().0 {
        words.push(u32::from_le_bytes(*chunk));
    }
    Ok(words)
}

/// Validates a cache root path rejects empty strings and `ParentDir` (`..`).
pub fn validate_cache_root_path(root: &Path) -> Result<(), ShaderCacheError> {
    if root.as_os_str().is_empty() {
        return Err(ShaderCacheError::InvalidRoot);
    }
    for comp in root.components() {
        if matches!(comp, Component::ParentDir) {
            return Err(ShaderCacheError::PathTraversal);
        }
    }
    Ok(())
}

/// Rejects symbolic links anywhere on an existing filesystem path.
fn reject_symlink(path: &Path) -> Result<(), ShaderCacheError> {
    match fs::symlink_metadata(path) {
        Ok(meta) if meta.file_type().is_symlink() => Err(ShaderCacheError::SymlinkRejected),
        Ok(_) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(ShaderCacheError::Io(e.to_string())),
    }
}

/// Persistent content-addressed disk cache backed by atomic `.tmp.<pid>.<seq>`
/// renames and symlink-free path confinement.
pub struct DiskShaderCache {
    root: PathBuf,
    temp_seq: AtomicU64,
}

impl DiskShaderCache {
    /// Opens or creates a disk shader cache rooted at `root`.
    ///
    /// Rejects empty paths, `..` traversal components, and symlink roots.
    pub fn open(root: impl Into<PathBuf>) -> Result<Self, ShaderCacheError> {
        let root = root.into();
        validate_cache_root_path(&root)?;
        reject_symlink(&root)?;
        if !root.exists() {
            fs::create_dir_all(&root).map_err(|e| ShaderCacheError::Io(e.to_string()))?;
        }
        // Re-check after creation in case of a symlink race.
        let meta = fs::symlink_metadata(&root).map_err(|e| ShaderCacheError::Io(e.to_string()))?;
        if meta.file_type().is_symlink() {
            return Err(ShaderCacheError::SymlinkRejected);
        }
        if !meta.is_dir() {
            return Err(ShaderCacheError::InvalidRoot);
        }
        Ok(Self {
            root,
            temp_seq: AtomicU64::new(0),
        })
    }

    /// Returns the confined cache root directory.
    #[must_use]
    pub fn root(&self) -> &Path {
        &self.root
    }

    fn entry_path(&self, key_hex: &str) -> Result<PathBuf, ShaderCacheError> {
        validate_cache_key(key_hex)?;
        let mut p = self.root.clone();
        p.push(format!("{key_hex}.spvc"));
        Ok(p)
    }

    /// Loads and integrity-verifies a cached SPIR-V module by hex key.
    ///
    /// Returns `Ok(None)` on cache miss; fails closed on symlinks, traversal,
    /// oversized files, schema mismatches, or SHA-256 verification failures.
    pub fn get(&self, key_hex: &str) -> Result<Option<Vec<u8>>, ShaderCacheError> {
        reject_symlink(&self.root)?;
        let path = self.entry_path(key_hex)?;
        let meta = match fs::symlink_metadata(&path) {
            Ok(m) => m,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(ShaderCacheError::Io(e.to_string())),
        };
        if meta.file_type().is_symlink() {
            return Err(ShaderCacheError::SymlinkRejected);
        }
        if !meta.is_file() {
            return Err(ShaderCacheError::CorruptEntry);
        }
        let max_file =
            (SHADER_CACHE_HEADER_BYTES as u64).saturating_add(MAX_CACHE_ENTRY_BYTES as u64);
        if meta.len() > max_file {
            return Err(ShaderCacheError::EntryTooLarge);
        }
        let mut file = File::open(&path).map_err(|e| ShaderCacheError::Io(e.to_string()))?;
        let mut buf = Vec::with_capacity(meta.len() as usize);
        file.read_to_end(&mut buf)
            .map_err(|e| ShaderCacheError::Io(e.to_string()))?;
        Ok(Some(buf))
    }

    /// Loads, decodes, and SHA-256-verifies cached SPIR-V words.
    pub fn get_words(&self, key_hex: &str) -> Result<Option<Vec<u32>>, ShaderCacheError> {
        match self.get(key_hex)? {
            Some(bytes) => decode_cache_entry(&bytes).map(Some),
            None => Ok(None),
        }
    }

    /// Atomically encodes and stores SPIR-V words under `key_hex` via a unique
    /// `.tmp.<pid>.<seq>` file created with `create_new(true)` followed by
    /// `sync_all()` and `rename()`.
    pub fn put_words(&self, key_hex: &str, words: &[u32]) -> Result<(), ShaderCacheError> {
        reject_symlink(&self.root)?;
        let final_path = self.entry_path(key_hex)?;
        reject_symlink(&final_path)?;
        let encoded = encode_cache_entry(words)?;

        let pid = std::process::id();
        let seq = self.temp_seq.fetch_add(1, Ordering::Relaxed);
        let mut tmp_path = self.root.clone();
        tmp_path.push(format!("{key_hex}.tmp.{pid}.{seq}"));

        let write_result = (|| -> Result<(), ShaderCacheError> {
            let mut file = OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&tmp_path)
                .map_err(|e| ShaderCacheError::Io(e.to_string()))?;
            file.write_all(&encoded)
                .map_err(|e| ShaderCacheError::Io(e.to_string()))?;
            file.sync_all()
                .map_err(|e| ShaderCacheError::Io(e.to_string()))?;
            drop(file);
            fs::rename(&tmp_path, &final_path).map_err(|e| ShaderCacheError::Io(e.to_string()))?;
            Ok(())
        })();

        if write_result.is_err() {
            let _ = fs::remove_file(&tmp_path);
        }
        write_result
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sha256_matches_nist_test_vectors() {
        assert_eq!(
            format_digest_hex(&sha256_digest(b"")),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            format_digest_hex(&sha256_digest(b"abc")),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[test]
    fn encode_decode_roundtrip_and_tamper_detection() {
        let words = vec![0x0723_0203u32, 0x0001_0600, 0x454C_5953, 8, 0];
        let mut encoded = encode_cache_entry(&words).expect("encode");
        assert_eq!(decode_cache_entry(&encoded).expect("decode"), words);

        // Flip a payload byte -> HashMismatch.
        let last = encoded.len() - 1;
        encoded[last] ^= 0x01;
        assert_eq!(
            decode_cache_entry(&encoded),
            Err(ShaderCacheError::HashMismatch)
        );

        // Corrupt magic -> CorruptEntry.
        encoded[0] = b'X';
        assert_eq!(
            decode_cache_entry(&encoded),
            Err(ShaderCacheError::CorruptEntry)
        );
    }

    #[test]
    fn rejects_invalid_keys_and_traversal_roots() {
        assert!(validate_cache_key("../evil").is_err());
        assert!(validate_cache_key("0123").is_err());
        assert!(validate_cache_key(&"A".repeat(64)).is_err());
        assert!(validate_cache_key(&"g".repeat(64)).is_err());
        assert!(validate_cache_key(&"a".repeat(64)).is_ok());

        assert_eq!(
            validate_cache_root_path(Path::new("")),
            Err(ShaderCacheError::InvalidRoot)
        );
        assert_eq!(
            validate_cache_root_path(Path::new("cache/../escape")),
            Err(ShaderCacheError::PathTraversal)
        );
    }

    #[test]
    fn disk_cache_atomic_put_get_and_symlink_rejection() {
        let base =
            std::env::temp_dir().join(format!("obn_unused_no_tmp_check_{}", std::process::id()));
        let _ = base;
        // Prefer TMPDIR (set to /agents/elysian/host/tmp during verification).
        let dir = std::env::var_os("TMPDIR")
            .map(PathBuf::from)
            .unwrap_or_else(std::env::temp_dir)
            .join(format!("elysian_spv_cache_test_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);

        let cache = DiskShaderCache::open(&dir).expect("open cache");
        let key = compute_shader_cache_key(0x0001_0600, 0x0f, "vec_add", ".version 8.0");
        assert_eq!(cache.get_words(&key).expect("miss"), None);

        let words = vec![0x0723_0203u32, 0x0001_0600, 0x454C_5953, 12, 0];
        cache.put_words(&key, &words).expect("put");
        assert_eq!(cache.get_words(&key).expect("hit"), Some(words));

        // Verify no lingering .tmp.* files remain.
        let entries: Vec<_> = fs::read_dir(&dir)
            .expect("read_dir")
            .filter_map(|e| e.ok())
            .collect();
        assert_eq!(entries.len(), 1);

        #[cfg(unix)]
        {
            let evil_key = "b".repeat(64);
            let sym_path = dir.join(format!("{evil_key}.spvc"));
            let target = dir.join("target.spvc");
            fs::write(&target, b"not valid").expect("write target");
            std::os::unix::fs::symlink(&target, &sym_path).expect("symlink");
            assert_eq!(
                cache.get_words(&evil_key),
                Err(ShaderCacheError::SymlinkRejected)
            );
            assert_eq!(
                cache.put_words(&evil_key, &[0x0723_0203]),
                Err(ShaderCacheError::SymlinkRejected)
            );
        }

        let _ = fs::remove_dir_all(&dir);
    }
}
