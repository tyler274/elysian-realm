//! Nix-Base32, lowercase hexadecimal, and RFC 4648 Base64 codecs.

use std::fmt;

/// Exact 32-character Nix Base32 alphabet (omits `e`, `o`, `u`, `t`).
pub const NIX_BASE32_ALPHABET: &[u8; 32] = b"0123456789abcdfghijklmnpqrsvwxyz";

/// Errors returned by Base32, hex, or Base64 decoding.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EncodingError {
    /// Input contains a byte outside the target alphabet.
    InvalidChar {
        /// Byte offset of the invalid character.
        offset: usize,
        /// The rejected byte.
        byte: u8,
    },
    /// Input length is incompatible with the target encoding.
    InvalidLength,
    /// Unused high bits in the final encoded symbol are non-zero.
    NonZeroTrailingBits,
    /// Padding bytes are malformed.
    InvalidPadding,
}

impl fmt::Display for EncodingError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidChar { offset, byte } => {
                write!(f, "invalid encoded byte 0x{byte:02x} at offset {offset}")
            }
            Self::InvalidLength => write!(f, "invalid encoded length"),
            Self::NonZeroTrailingBits => write!(f, "non-zero trailing bits in encoded value"),
            Self::InvalidPadding => write!(f, "invalid Base64 padding"),
        }
    }
}

impl std::error::Error for EncodingError {}

/// Lookup table mapping ASCII byte to 5-bit Nix-Base32 value (255 = invalid).
const fn build_nix_base32_rev() -> [u8; 256] {
    let mut table = [255u8; 256];
    let mut i = 0usize;
    while i < 32 {
        table[NIX_BASE32_ALPHABET[i] as usize] = i as u8;
        i += 1;
    }
    table
}

const NIX_BASE32_REV: [u8; 256] = build_nix_base32_rev();

/// Return `true` if `byte` belongs to the lowercase Nix-Base32 alphabet.
#[must_use]
pub const fn is_nix_base32_char(byte: u8) -> bool {
    NIX_BASE32_REV[byte as usize] != 255
}

/// Encode raw bytes using Nix's reversed 5-bit Base32 format.
///
/// The output length for `n` input bytes is `ceil(n * 8 / 5)` characters.
#[must_use]
pub fn encode_nix_base32(input: &[u8]) -> String {
    if input.is_empty() {
        return String::new();
    }
    let out_len = (input.len() * 8).div_ceil(5);
    let mut out = Vec::with_capacity(out_len);
    for n in (0..out_len).rev() {
        let b = n * 5;
        let i = b / 8;
        let j = b % 8;
        let mut c = input[i] >> j;
        if i + 1 < input.len() && j > 3 {
            c |= input[i + 1] << (8 - j);
        }
        out.push(NIX_BASE32_ALPHABET[(c & 0x1f) as usize]);
    }
    // SAFETY invariant avoided: every pushed byte is ASCII from NIX_BASE32_ALPHABET.
    String::from_utf8(out).unwrap_or_default()
}

/// Decode a Nix-Base32 string into raw bytes, rejecting invalid chars and non-zero overflow bits.
pub fn decode_nix_base32(input: &str) -> Result<Vec<u8>, EncodingError> {
    if input.is_empty() {
        return Ok(Vec::new());
    }
    let bytes = input.as_bytes();
    let out_len = (bytes.len() * 5) / 8;
    let mut out = vec![0u8; out_len];
    for (n, &raw) in bytes.iter().enumerate() {
        let digit = NIX_BASE32_REV[raw as usize];
        if digit == 255 {
            return Err(EncodingError::InvalidChar {
                offset: n,
                byte: raw,
            });
        }
        let b = (bytes.len() - 1 - n) * 5;
        let i = b / 8;
        let j = b % 8;
        if i < out_len {
            out[i] |= digit << j;
        } else if digit != 0 {
            return Err(EncodingError::NonZeroTrailingBits);
        }
        if j > 3 {
            let hi = digit >> (8 - j);
            if i + 1 < out_len {
                out[i + 1] |= hi;
            } else if hi != 0 {
                return Err(EncodingError::NonZeroTrailingBits);
            }
        }
    }
    Ok(out)
}

/// Encode raw bytes as lowercase hexadecimal.
#[must_use]
pub fn encode_hex(input: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = Vec::with_capacity(input.len() * 2);
    for &b in input {
        out.push(HEX[(b >> 4) as usize]);
        out.push(HEX[(b & 0x0f) as usize]);
    }
    String::from_utf8(out).unwrap_or_default()
}

/// Decode a lowercase or uppercase hexadecimal string into bytes.
pub fn decode_hex(input: &str) -> Result<Vec<u8>, EncodingError> {
    let bytes = input.as_bytes();
    if !bytes.len().is_multiple_of(2) {
        return Err(EncodingError::InvalidLength);
    }
    let nibble = |b: u8, off: usize| -> Result<u8, EncodingError> {
        match b {
            b'0'..=b'9' => Ok(b - b'0'),
            b'a'..=b'f' => Ok(b - b'a' + 10),
            b'A'..=b'F' => Ok(b - b'A' + 10),
            _ => Err(EncodingError::InvalidChar {
                offset: off,
                byte: b,
            }),
        }
    };
    let mut out = Vec::with_capacity(bytes.len() / 2);
    for i in (0..bytes.len()).step_by(2) {
        let hi = nibble(bytes[i], i)?;
        let lo = nibble(bytes[i + 1], i + 1)?;
        out.push((hi << 4) | lo);
    }
    Ok(out)
}

const B64_ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

/// Encode raw bytes using standard RFC 4648 padded Base64.
#[must_use]
pub fn encode_base64(input: &[u8]) -> String {
    let mut out = Vec::with_capacity(input.len().div_ceil(3) * 4);
    let mut i = 0;
    while i < input.len() {
        let b0 = input[i];
        let b1 = if i + 1 < input.len() { input[i + 1] } else { 0 };
        let b2 = if i + 2 < input.len() { input[i + 2] } else { 0 };
        out.push(B64_ALPHABET[(b0 >> 2) as usize]);
        out.push(B64_ALPHABET[(((b0 & 0x03) << 4) | (b1 >> 4)) as usize]);
        if i + 1 < input.len() {
            out.push(B64_ALPHABET[(((b1 & 0x0f) << 2) | (b2 >> 6)) as usize]);
        } else {
            out.push(b'=');
        }
        if i + 2 < input.len() {
            out.push(B64_ALPHABET[(b2 & 0x3f) as usize]);
        } else {
            out.push(b'=');
        }
        i += 3;
    }
    String::from_utf8(out).unwrap_or_default()
}

/// Decode standard RFC 4648 padded Base64 strictly (rejects non-canonical padding bits).
pub fn decode_base64(input: &str) -> Result<Vec<u8>, EncodingError> {
    let bytes = input.as_bytes();
    if bytes.is_empty() {
        return Ok(Vec::new());
    }
    if !bytes.len().is_multiple_of(4) {
        return Err(EncodingError::InvalidLength);
    }
    let val = |b: u8, off: usize| -> Result<u8, EncodingError> {
        match b {
            b'A'..=b'Z' => Ok(b - b'A'),
            b'a'..=b'z' => Ok(b - b'a' + 26),
            b'0'..=b'9' => Ok(b - b'0' + 52),
            b'+' => Ok(62),
            b'/' => Ok(63),
            _ => Err(EncodingError::InvalidChar {
                offset: off,
                byte: b,
            }),
        }
    };
    let mut out = Vec::with_capacity((bytes.len() / 4) * 3);
    let last_block = bytes.len() - 4;
    for i in (0..bytes.len()).step_by(4) {
        let c0 = val(bytes[i], i)?;
        let c1 = val(bytes[i + 1], i + 1)?;
        let pad2 = bytes[i + 2] == b'=';
        let pad3 = bytes[i + 3] == b'=';
        if (pad2 || pad3) && i != last_block {
            return Err(EncodingError::InvalidPadding);
        }
        if pad2 && !pad3 {
            return Err(EncodingError::InvalidPadding);
        }
        out.push((c0 << 2) | (c1 >> 4));
        if pad2 {
            if (c1 & 0x0f) != 0 {
                return Err(EncodingError::NonZeroTrailingBits);
            }
            break;
        }
        let c2 = val(bytes[i + 2], i + 2)?;
        out.push((c1 << 4) | (c2 >> 2));
        if pad3 {
            if (c2 & 0x03) != 0 {
                return Err(EncodingError::NonZeroTrailingBits);
            }
            break;
        }
        let c3 = val(bytes[i + 3], i + 3)?;
        out.push((c2 << 6) | c3);
    }
    Ok(out)
}
