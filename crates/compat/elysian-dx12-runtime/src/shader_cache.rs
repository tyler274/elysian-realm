//! Deterministic shader cache lifecycle rooted under `/agents/elysian/host/cache`.
//!
//! Pure-safe, `#![no_std]` (`+ alloc`) policy layer providing FIPS 180-4
//! SHA-256 pipeline keys, strict root and lowercase-hex key confinement,
//! versioned 24-byte header framing, and bounded LRU eviction.

use alloc::string::String;
use alloc::vec::Vec;

use crate::Dx12RuntimeError;

/// Canonical ephemeral shader cache root on the host volume.
pub const DEFAULT_CACHE_ROOT: &str = "/agents/elysian/host/cache/dx12-shaders";
/// Required root prefix enforced by [`validate_cache_root`].
const REQUIRED_CACHE_PREFIX: &str = "/agents/elysian/host/cache";
/// Maximum allowed length for a shader cache root path in bytes.
pub const MAX_CACHE_ROOT_BYTES: usize = 256;
/// Maximum number of entries tracked in a deterministic cache index.
pub const MAX_CACHE_ENTRIES: usize = 4_096;
/// Maximum total payload budget across all cached entries (256 MiB).
pub const MAX_CACHE_TOTAL_BYTES: u64 = 268_435_456;
/// Maximum single shader cache entry payload size (16 MiB).
pub const MAX_CACHE_ENTRY_BYTES: u32 = 16_777_216;
/// Required length of a lowercase hex SHA-256 cache key.
pub const CACHE_KEY_HEX_LEN: usize = 64;
/// Fixed magic bytes framing every serialized shader cache entry.
pub const CACHE_FORMAT_MAGIC: [u8; 8] = *b"ELYDX12\0";
/// Current shader cache binary framing version.
pub const CACHE_FORMAT_VERSION: u32 = 1;
/// Size of the fixed binary header in bytes.
pub const CACHE_HEADER_BYTES: usize = 24;

/// Decoded header of a deterministic DX12 shader cache entry.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CacheEntryHeader {
    /// Format version (must equal [`CACHE_FORMAT_VERSION`]).
    pub version: u32,
    /// Payload length in bytes (`<= MAX_CACHE_ENTRY_BYTES`).
    pub payload_len: u32,
    /// Format flags (caller-defined bitfield).
    pub flags: u32,
}

/// Metadata for a single entry held in [`CacheIndex`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CacheEntryMeta {
    /// Deterministic SHA-256 pipeline key.
    pub key: [u8; 32],
    /// Payload size in bytes (`<= MAX_CACHE_ENTRY_BYTES`).
    pub size_bytes: u32,
    /// Monotonic logical timestamp used for deterministic LRU eviction.
    pub last_used_tick: u64,
}

/// Outcome of inserting into or pruning a [`CacheIndex`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct EvictionSummary {
    /// Number of entries removed to restore budget invariants.
    pub evicted_entries: usize,
    /// Total payload bytes reclaimed by eviction.
    pub evicted_bytes: u64,
}

/// Deterministic bounded shader cache index with strict byte/entry caps.
#[derive(Clone, Debug)]
pub struct CacheIndex {
    entries: Vec<CacheEntryMeta>,
    total_bytes: u64,
    max_entries: usize,
    max_total_bytes: u64,
    next_tick: u64,
}

/// Returns `true` when `b` is a lowercase ASCII hexadecimal digit (`0-9`, `a-f`).
pub const fn is_lower_hex_byte(b: u8) -> bool {
    matches!(b, b'0'..=b'9' | b'a'..=b'f')
}

/// Validates that `key` is exactly [`CACHE_KEY_HEX_LEN`] lowercase hex bytes.
pub const fn validate_cache_key(key: &str) -> Result<(), Dx12RuntimeError> {
    let bytes = key.as_bytes();
    if bytes.len() != CACHE_KEY_HEX_LEN {
        return Err(Dx12RuntimeError::InvalidCacheKey);
    }
    let mut i = 0;
    while i < bytes.len() {
        if !is_lower_hex_byte(bytes[i]) {
            return Err(Dx12RuntimeError::InvalidCacheKey);
        }
        i += 1;
    }
    Ok(())
}

/// Validates that `root` stays strictly under `/agents/elysian/host/cache`.
pub const fn validate_cache_root(root: &str) -> Result<(), Dx12RuntimeError> {
    let bytes = root.as_bytes();
    let prefix = REQUIRED_CACHE_PREFIX.as_bytes();
    if bytes.is_empty() || bytes.len() > MAX_CACHE_ROOT_BYTES || bytes.len() < prefix.len() {
        return Err(Dx12RuntimeError::InvalidCacheRoot);
    }
    let mut i = 0;
    while i < prefix.len() {
        if bytes[i] != prefix[i] {
            return Err(Dx12RuntimeError::InvalidCacheRoot);
        }
        i += 1;
    }
    if bytes.len() > prefix.len() && bytes[prefix.len()] != b'/' {
        return Err(Dx12RuntimeError::InvalidCacheRoot);
    }
    let mut prev_slash = false;
    let mut seg_start = 0usize;
    let mut j = 0usize;
    while j < bytes.len() {
        let b = bytes[j];
        if b < 0x20 || b == 0x7f || b == b'\\' {
            return Err(Dx12RuntimeError::InvalidCacheRoot);
        }
        if b == b'/' {
            if prev_slash {
                return Err(Dx12RuntimeError::InvalidCacheRoot);
            }
            if j > seg_start {
                let seg_len = j - seg_start;
                if (seg_len == 1 && bytes[seg_start] == b'.')
                    || (seg_len == 2 && bytes[seg_start] == b'.' && bytes[seg_start + 1] == b'.')
                {
                    return Err(Dx12RuntimeError::InvalidCacheRoot);
                }
            }
            prev_slash = true;
            seg_start = j + 1;
        } else {
            prev_slash = false;
        }
        j += 1;
    }
    if bytes.len() > seg_start {
        let seg_len = bytes.len() - seg_start;
        if (seg_len == 1 && bytes[seg_start] == b'.')
            || (seg_len == 2 && bytes[seg_start] == b'.' && bytes[seg_start + 1] == b'.')
        {
            return Err(Dx12RuntimeError::InvalidCacheRoot);
        }
    }
    if prev_slash {
        return Err(Dx12RuntimeError::InvalidCacheRoot);
    }
    Ok(())
}

/// Encodes a deterministic 24-byte shader cache entry header.
pub const fn encode_cache_header(
    header: CacheEntryHeader,
) -> Result<[u8; CACHE_HEADER_BYTES], Dx12RuntimeError> {
    if header.version != CACHE_FORMAT_VERSION {
        return Err(Dx12RuntimeError::InvalidCacheHeader);
    }
    if header.payload_len > MAX_CACHE_ENTRY_BYTES {
        return Err(Dx12RuntimeError::CacheEntryTooLarge);
    }
    let mut out = [0u8; CACHE_HEADER_BYTES];
    let mut i = 0;
    while i < 8 {
        out[i] = CACHE_FORMAT_MAGIC[i];
        i += 1;
    }
    let ver = header.version.to_le_bytes();
    let len = header.payload_len.to_le_bytes();
    let flg = header.flags.to_le_bytes();
    out[8] = ver[0];
    out[9] = ver[1];
    out[10] = ver[2];
    out[11] = ver[3];
    out[12] = len[0];
    out[13] = len[1];
    out[14] = len[2];
    out[15] = len[3];
    out[16] = flg[0];
    out[17] = flg[1];
    out[18] = flg[2];
    out[19] = flg[3];
    // Bytes 20..24 reserved as zero.
    Ok(out)
}

/// Decodes and validates a 24-byte shader cache entry header.
pub const fn decode_cache_header(
    raw: &[u8; CACHE_HEADER_BYTES],
) -> Result<CacheEntryHeader, Dx12RuntimeError> {
    let mut i = 0;
    while i < 8 {
        if raw[i] != CACHE_FORMAT_MAGIC[i] {
            return Err(Dx12RuntimeError::InvalidCacheHeader);
        }
        i += 1;
    }
    let version = u32::from_le_bytes([raw[8], raw[9], raw[10], raw[11]]);
    let payload_len = u32::from_le_bytes([raw[12], raw[13], raw[14], raw[15]]);
    let flags = u32::from_le_bytes([raw[16], raw[17], raw[18], raw[19]]);
    let reserved = u32::from_le_bytes([raw[20], raw[21], raw[22], raw[23]]);
    if version != CACHE_FORMAT_VERSION || reserved != 0 {
        return Err(Dx12RuntimeError::InvalidCacheHeader);
    }
    if payload_len > MAX_CACHE_ENTRY_BYTES {
        return Err(Dx12RuntimeError::CacheEntryTooLarge);
    }
    Ok(CacheEntryHeader {
        version,
        payload_len,
        flags,
    })
}

/// Formats a 32-byte digest as a 64-character lowercase hex string.
pub fn format_cache_key_hex(digest: &[u8; 32]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(CACHE_KEY_HEX_LEN);
    for &byte in digest {
        out.push(HEX[(byte >> 4) as usize] as char);
        out.push(HEX[(byte & 0x0f) as usize] as char);
    }
    out
}

/// FIPS 180-4 SHA-256 constants.
const SHA256_K: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

fn compress_block(state: &mut [u32; 8], block: &[u8; 64]) {
    let mut w = [0u32; 64];
    for (i, chunk) in block.as_chunks::<4>().0.iter().enumerate() {
        w[i] = u32::from_be_bytes(*chunk);
    }
    for i in 16..64 {
        let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
        let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
        w[i] = w[i - 16]
            .wrapping_add(s0)
            .wrapping_add(w[i - 7])
            .wrapping_add(s1);
    }

    let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = *state;
    for i in 0..64 {
        let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
        let ch = (e & f) ^ ((!e) & g);
        let temp1 = h
            .wrapping_add(s1)
            .wrapping_add(ch)
            .wrapping_add(SHA256_K[i])
            .wrapping_add(w[i]);
        let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
        let maj = (a & b) ^ (a & c) ^ (b & c);
        let temp2 = s0.wrapping_add(maj);

        h = g;
        g = f;
        f = e;
        e = d.wrapping_add(temp1);
        d = c;
        c = b;
        b = a;
        a = temp1.wrapping_add(temp2);
    }

    state[0] = state[0].wrapping_add(a);
    state[1] = state[1].wrapping_add(b);
    state[2] = state[2].wrapping_add(c);
    state[3] = state[3].wrapping_add(d);
    state[4] = state[4].wrapping_add(e);
    state[5] = state[5].wrapping_add(f);
    state[6] = state[6].wrapping_add(g);
    state[7] = state[7].wrapping_add(h);
}

/// Computes a FIPS 180-4 SHA-256 digest in pure safe `no_std` Rust.
pub fn sha256_bytes(data: &[u8]) -> [u8; 32] {
    let mut state: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
        0x5be0cd19,
    ];
    let (blocks, remainder) = data.as_chunks::<64>();
    for block in blocks {
        compress_block(&mut state, block);
    }

    let mut tail = [0u8; 64];
    tail[..remainder.len()].copy_from_slice(remainder);
    tail[remainder.len()] = 0x80;
    if remainder.len() >= 56 {
        compress_block(&mut state, &tail);
        tail = [0u8; 64];
    }
    let bit_len = (data.len() as u64).wrapping_mul(8);
    tail[56..64].copy_from_slice(&bit_len.to_be_bytes());
    compress_block(&mut state, &tail);

    let mut out = [0u8; 32];
    for (i, word) in state.iter().enumerate() {
        out[i * 4..i * 4 + 4].copy_from_slice(&word.to_be_bytes());
    }
    out
}

/// Computes a deterministic domain-separated cache key for a compiled pipeline.
pub fn compute_pipeline_cache_key(
    dxil_hash: &[u8; 32],
    adapter_vendor: u32,
    adapter_device: u32,
    driver_version: u32,
    rt_tier: u8,
) -> [u8; 32] {
    let mut buf = [0u8; 57];
    buf[..8].copy_from_slice(&CACHE_FORMAT_MAGIC);
    buf[8..40].copy_from_slice(dxil_hash);
    buf[40..44].copy_from_slice(&adapter_vendor.to_le_bytes());
    buf[44..48].copy_from_slice(&adapter_device.to_le_bytes());
    buf[48..52].copy_from_slice(&driver_version.to_le_bytes());
    buf[52] = rt_tier;
    buf[53..57].copy_from_slice(&CACHE_FORMAT_VERSION.to_le_bytes());
    sha256_bytes(&buf)
}

impl CacheIndex {
    /// Creates a new empty cache index with bounded entry and byte budgets.
    pub fn new(max_entries: usize, max_total_bytes: u64) -> Result<Self, Dx12RuntimeError> {
        if max_entries == 0
            || max_entries > MAX_CACHE_ENTRIES
            || max_total_bytes == 0
            || max_total_bytes > MAX_CACHE_TOTAL_BYTES
        {
            return Err(Dx12RuntimeError::InvalidCacheHeader);
        }
        Ok(Self {
            entries: Vec::new(),
            total_bytes: 0,
            max_entries,
            max_total_bytes,
            next_tick: 1,
        })
    }

    /// Returns current number of cached entries.
    pub fn entry_count(&self) -> usize {
        self.entries.len()
    }

    /// Returns current cumulative payload size in bytes.
    pub const fn total_bytes(&self) -> u64 {
        self.total_bytes
    }

    /// Looks up an entry by key and refreshes its LRU timestamp on hit.
    pub fn lookup(&mut self, key: &[u8; 32]) -> Option<CacheEntryMeta> {
        let tick = self.next_tick;
        for entry in &mut self.entries {
            if &entry.key == key {
                entry.last_used_tick = tick;
                self.next_tick = self.next_tick.saturating_add(1);
                return Some(*entry);
            }
        }
        None
    }

    /// Inserts or updates a cache entry and evicts oldest entries to stay within budget.
    pub fn insert_or_touch(
        &mut self,
        key: [u8; 32],
        size_bytes: u32,
    ) -> Result<EvictionSummary, Dx12RuntimeError> {
        if size_bytes > MAX_CACHE_ENTRY_BYTES || (size_bytes as u64) > self.max_total_bytes {
            return Err(Dx12RuntimeError::CacheEntryTooLarge);
        }
        let tick = self.next_tick;
        self.next_tick = self.next_tick.saturating_add(1);

        if let Some(existing) = self.entries.iter_mut().find(|e| e.key == key) {
            self.total_bytes = self.total_bytes.saturating_sub(existing.size_bytes as u64);
            existing.size_bytes = size_bytes;
            existing.last_used_tick = tick;
            self.total_bytes = self.total_bytes.saturating_add(size_bytes as u64);
        } else {
            self.entries.push(CacheEntryMeta {
                key,
                size_bytes,
                last_used_tick: tick,
            });
            self.total_bytes = self.total_bytes.saturating_add(size_bytes as u64);
        }
        Ok(self.evict_to_budget())
    }

    /// Evicts least-recently-used entries until entry and byte limits are satisfied.
    pub fn evict_to_budget(&mut self) -> EvictionSummary {
        let mut summary = EvictionSummary::default();
        while self.entries.len() > self.max_entries || self.total_bytes > self.max_total_bytes {
            let mut oldest_idx = 0usize;
            let mut oldest_tick = self.entries[0].last_used_tick;
            for (idx, entry) in self.entries.iter().enumerate().skip(1) {
                if entry.last_used_tick < oldest_tick {
                    oldest_tick = entry.last_used_tick;
                    oldest_idx = idx;
                }
            }
            let removed = self.entries.swap_remove(oldest_idx);
            self.total_bytes = self.total_bytes.saturating_sub(removed.size_bytes as u64);
            summary.evicted_entries += 1;
            summary.evicted_bytes = summary
                .evicted_bytes
                .saturating_add(removed.size_bytes as u64);
        }
        summary
    }
}
