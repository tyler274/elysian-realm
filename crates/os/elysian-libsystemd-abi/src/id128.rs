//! Pure-safe `sd_id128_*` parser, formatter, OS ID readers, and RFC 2104
//! HMAC-SHA256 app-specific derivation (`#![forbid(unsafe_code)]`).

#![forbid(unsafe_code)]

use crate::core::{SD_ERR_IO, SD_ERR_NOENT};

/// 128-bit systemd identifier matching C `sd_id128_t` (`size = 16`, `align = 8`).
#[repr(C, align(8))]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SdId128 {
    /// Raw 16 identifier bytes in network order.
    pub bytes: [u8; 16],
}

const _: () = {
    assert!(core::mem::size_of::<SdId128>() == 16);
    assert!(core::mem::align_of::<SdId128>() == 8);
    assert!(core::mem::offset_of!(SdId128, bytes) == 0);
};

/// Buffer size required for `sd_id128_to_string` (`32` hex digits + NUL).
pub const SD_ID128_STRING_MAX: usize = 33;
/// Buffer size required for `sd_id128_to_uuid_string` (`36` UUID chars + NUL).
pub const SD_ID128_UUID_STRING_MAX: usize = 37;

const fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

const fn hex_digit(n: u8) -> u8 {
    match n & 0x0f {
        0..=9 => b'0' + (n & 0x0f),
        _ => b'a' + (n & 0x0f) - 10,
    }
}

/// Parses a 32-character hex or 36-character UUID byte slice.
#[must_use]
pub fn parse_id128_bytes(raw: &[u8]) -> Option<SdId128> {
    let mut end = raw.len();
    while end > 0 && (raw[end - 1] == b'\n' || raw[end - 1] == b'\r') {
        end -= 1;
    }
    let raw = &raw[..end];
    let mut out = [0u8; 16];
    if raw.len() == 32 {
        for i in 0..16 {
            let hi = hex_val(raw[i * 2])?;
            let lo = hex_val(raw[i * 2 + 1])?;
            out[i] = (hi << 4) | lo;
        }
        return Some(SdId128 { bytes: out });
    }
    if raw.len() == 36 {
        if raw[8] != b'-' || raw[13] != b'-' || raw[18] != b'-' || raw[23] != b'-' {
            return None;
        }
        const OFFSETS: [usize; 16] = [0, 2, 4, 6, 9, 11, 14, 16, 19, 21, 24, 26, 28, 30, 32, 34];
        for (bi, &o) in OFFSETS.iter().enumerate() {
            let hi = hex_val(raw[o])?;
            let lo = hex_val(raw[o + 1])?;
            out[bi] = (hi << 4) | lo;
        }
        return Some(SdId128 { bytes: out });
    }
    None
}

/// Parses a 32-character hex ID or 36-character hyphenated UUID string.
#[must_use]
pub fn parse_id128(s: &str) -> Option<SdId128> {
    parse_id128_bytes(s.as_bytes())
}

/// Formats `id` as 32 lowercase hex digits followed by a NUL byte.
#[must_use]
pub const fn format_id128_hex(id: SdId128) -> [u8; SD_ID128_STRING_MAX] {
    let mut buf = [0u8; SD_ID128_STRING_MAX];
    let mut i = 0usize;
    while i < 16 {
        buf[i * 2] = hex_digit(id.bytes[i] >> 4);
        buf[i * 2 + 1] = hex_digit(id.bytes[i]);
        i += 1;
    }
    buf[32] = 0;
    buf
}

/// Formats `id` as RFC 4122 lowercase UUID text followed by a NUL byte.
#[must_use]
pub const fn format_id128_uuid(id: SdId128) -> [u8; SD_ID128_UUID_STRING_MAX] {
    let mut buf = [0u8; SD_ID128_UUID_STRING_MAX];
    let mut pos = 0usize;
    let mut i = 0usize;
    while i < 16 {
        if i == 4 || i == 6 || i == 8 || i == 10 {
            buf[pos] = b'-';
            pos += 1;
        }
        buf[pos] = hex_digit(id.bytes[i] >> 4);
        buf[pos + 1] = hex_digit(id.bytes[i]);
        pos += 2;
        i += 1;
    }
    buf[36] = 0;
    buf
}

/// Compares two string-encoded IDs (hex or UUID, case-insensitive).
#[must_use]
pub fn id128_string_equal(a: &str, b: &str) -> bool {
    match (parse_id128(a), parse_id128(b)) {
        (Some(x), Some(y)) => x == y,
        _ => false,
    }
}

/// Tags `bytes` as RFC 4122 version 4 UUID variant `10xx`.
#[must_use]
pub const fn tag_uuid_v4(mut bytes: [u8; 16]) -> SdId128 {
    bytes[6] = (bytes[6] & 0x0f) | 0x40;
    bytes[8] = (bytes[8] & 0x3f) | 0x80;
    SdId128 { bytes }
}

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

fn sha256(data: &[u8]) -> [u8; 32] {
    let mut h: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
        0x5be0cd19,
    ];
    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut padded = Vec::with_capacity(data.len() + 72);
    padded.extend_from_slice(data);
    padded.push(0x80);
    while padded.len() % 64 != 56 {
        padded.push(0);
    }
    padded.extend_from_slice(&bit_len.to_be_bytes());

    let mut w = [0u32; 64];
    for chunk in padded.as_chunks::<64>().0 {
        for (i, word) in w.iter_mut().take(16).enumerate() {
            let o = i * 4;
            *word = u32::from_be_bytes([chunk[o], chunk[o + 1], chunk[o + 2], chunk[o + 3]]);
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
            let t1 = hh
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(SHA256_K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let t2 = s0.wrapping_add(maj);
            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(t1);
            d = c;
            c = b;
            b = a;
            a = t1.wrapping_add(t2);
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

/// Derives an app-specific 128-bit ID via RFC 2104 HMAC-SHA256 (first 16 bytes, UUIDv4 tagged).
#[must_use]
pub fn derive_app_specific_id128(base: SdId128, app_id: SdId128) -> SdId128 {
    let mut ipad = [0x36u8; 64];
    let mut opad = [0x5cu8; 64];
    for i in 0..16 {
        ipad[i] ^= base.bytes[i];
        opad[i] ^= base.bytes[i];
    }
    let mut inner = Vec::with_capacity(80);
    inner.extend_from_slice(&ipad);
    inner.extend_from_slice(&app_id.bytes);
    let inner_hash = sha256(&inner);

    let mut outer = Vec::with_capacity(96);
    outer.extend_from_slice(&opad);
    outer.extend_from_slice(&inner_hash);
    let digest = sha256(&outer);

    let mut out = [0u8; 16];
    out.copy_from_slice(&digest[..16]);
    tag_uuid_v4(out)
}

/// Generates a random UUIDv4-tagged 128-bit identifier using `/dev/urandom` on Linux.
#[cfg(not(miri))]
pub fn random_id128() -> Result<SdId128, i32> {
    use std::io::Read;
    let mut f = std::fs::File::open("/dev/urandom").map_err(|_| SD_ERR_IO)?;
    let mut buf = [0u8; 16];
    f.read_exact(&mut buf).map_err(|_| SD_ERR_IO)?;
    Ok(tag_uuid_v4(buf))
}

/// Deterministic UUIDv4-tagged sequence under Miri where `/dev/urandom` is isolated.
#[cfg(miri)]
pub fn random_id128() -> Result<SdId128, i32> {
    use core::sync::atomic::{AtomicU64, Ordering};
    static MIRI_COUNTER: AtomicU64 = AtomicU64::new(1);
    let n = MIRI_COUNTER.fetch_add(1, Ordering::Relaxed);
    let mut buf = [0u8; 16];
    buf[..8].copy_from_slice(&n.to_le_bytes());
    buf[8..16].copy_from_slice(&n.wrapping_mul(0x9e37_79b9_7f4a_7c15).to_le_bytes());
    Ok(tag_uuid_v4(buf))
}

/// Maximum bytes read when parsing `/etc/machine-id` or `/proc/sys/kernel/random/boot_id`.
pub const MAX_ID128_FILE_BYTES: u64 = 64;

#[cfg(not(miri))]
fn read_id128_file(path: &str) -> Result<SdId128, i32> {
    use std::io::Read;
    let file = std::fs::File::open(path).map_err(|_| SD_ERR_NOENT)?;
    let mut buf = Vec::with_capacity(65);
    file.take(MAX_ID128_FILE_BYTES + 1)
        .read_to_end(&mut buf)
        .map_err(|_| SD_ERR_IO)?;
    if buf.len() as u64 > MAX_ID128_FILE_BYTES {
        return Err(SD_ERR_IO);
    }
    parse_id128_bytes(&buf).ok_or(SD_ERR_IO)
}

/// Reads `/etc/machine-id` and parses it into an [`SdId128`].
pub fn read_machine_id() -> Result<SdId128, i32> {
    #[cfg(miri)]
    {
        return Err(SD_ERR_NOENT);
    }
    #[cfg(not(miri))]
    {
        read_id128_file("/etc/machine-id")
    }
}

/// Reads `/proc/sys/kernel/random/boot_id` and parses it into an [`SdId128`].
pub fn read_boot_id() -> Result<SdId128, i32> {
    #[cfg(miri)]
    {
        return Err(SD_ERR_NOENT);
    }
    #[cfg(not(miri))]
    {
        read_id128_file("/proc/sys/kernel/random/boot_id")
    }
}

/// Reads `$INVOCATION_ID` and parses it into an [`SdId128`].
pub fn read_invocation_id() -> Result<SdId128, i32> {
    let text = std::env::var("INVOCATION_ID").map_err(|_| SD_ERR_NOENT)?;
    parse_id128(&text).ok_or(SD_ERR_IO)
}
