//! Safe zeroize-on-drop credential buffer (`#![forbid(unsafe_code)]`).

use std::fmt;
use std::hint::black_box;
use std::sync::atomic::{Ordering, compiler_fence};

use crate::MAX_PASSWORD_BYTES;

/// Error returned when mutating a [`SecretBuffer`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SecretError {
    /// Credential exceeds [`MAX_PASSWORD_BYTES`].
    CapacityExceeded,
    /// Input contains forbidden control characters (such as NUL or newlines).
    InvalidControlByte,
}

impl fmt::Display for SecretError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::CapacityExceeded => {
                write!(f, "credential exceeds {MAX_PASSWORD_BYTES} bytes")
            }
            Self::InvalidControlByte => {
                write!(f, "credential contains forbidden control character")
            }
        }
    }
}

impl std::error::Error for SecretError {}

/// Overwrite `buf` with zeroes using a compiler fence and `black_box` hint so
/// clearing is not elided under optimization while remaining 100% safe Rust.
pub fn zeroize_bytes(buf: &mut [u8]) {
    buf.fill(0);
    compiler_fence(Ordering::SeqCst);
    let _ = black_box(buf);
}

/// Fixed-capacity credential buffer that redacts itself in `Debug`/`Display`
/// and zeroes its storage on clear and drop. Does not implement `Clone`.
pub struct SecretBuffer {
    buf: [u8; MAX_PASSWORD_BYTES],
    len: usize,
}

impl Default for SecretBuffer {
    fn default() -> Self {
        Self::new()
    }
}

impl SecretBuffer {
    /// Create an empty zeroed credential buffer.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            buf: [0u8; MAX_PASSWORD_BYTES],
            len: 0,
        }
    }

    /// Number of valid credential bytes currently stored.
    #[must_use]
    pub const fn len(&self) -> usize {
        self.len
    }

    /// Returns `true` when no credential bytes are stored.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Append one UTF-8 scalar value, rejecting C0/DEL control characters.
    pub fn push_char(&mut self, ch: char) -> Result<(), SecretError> {
        let code = ch as u32;
        if code < 0x20 || code == 0x7f {
            return Err(SecretError::InvalidControlByte);
        }
        let mut encoded = [0u8; 4];
        let s = ch.encode_utf8(&mut encoded);
        let bytes = s.as_bytes();
        let next_len = self
            .len
            .checked_add(bytes.len())
            .ok_or(SecretError::CapacityExceeded)?;
        if next_len > MAX_PASSWORD_BYTES {
            return Err(SecretError::CapacityExceeded);
        }
        self.buf[self.len..next_len].copy_from_slice(bytes);
        self.len = next_len;
        zeroize_bytes(&mut encoded);
        Ok(())
    }

    /// Append a UTF-8 string slice, rejecting control characters and overflow.
    pub fn push_str(&mut self, input: &str) -> Result<(), SecretError> {
        if input.bytes().any(|b| b < 0x20 || b == 0x7f) {
            return Err(SecretError::InvalidControlByte);
        }
        let bytes = input.as_bytes();
        let next_len = self
            .len
            .checked_add(bytes.len())
            .ok_or(SecretError::CapacityExceeded)?;
        if next_len > MAX_PASSWORD_BYTES {
            return Err(SecretError::CapacityExceeded);
        }
        self.buf[self.len..next_len].copy_from_slice(bytes);
        self.len = next_len;
        Ok(())
    }

    /// Remove and zero the trailing UTF-8 character, returning `true` if one
    /// was removed.
    pub fn pop_char(&mut self) -> bool {
        if self.len == 0 {
            return false;
        }
        let mut idx = self.len - 1;
        while idx > 0 && (self.buf[idx] & 0b1100_0000) == 0b1000_0000 {
            idx -= 1;
        }
        zeroize_bytes(&mut self.buf[idx..self.len]);
        self.len = idx;
        true
    }

    /// Zero all backing storage and reset length to zero.
    pub fn clear(&mut self) {
        zeroize_bytes(&mut self.buf);
        self.len = 0;
    }

    /// Borrow the active credential bytes for immediate IPC submission.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.buf[..self.len]
    }

    /// Count stored UTF-8 characters for masked bullet rendering.
    #[must_use]
    pub fn char_count(&self) -> usize {
        self.buf[..self.len]
            .iter()
            .filter(|&&b| (b & 0b1100_0000) != 0b1000_0000)
            .count()
    }
}

impl Drop for SecretBuffer {
    fn drop(&mut self) {
        self.clear();
    }
}

impl fmt::Debug for SecretBuffer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SecretBuffer([REDACTED])")
    }
}

impl fmt::Display for SecretBuffer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[REDACTED]")
    }
}
