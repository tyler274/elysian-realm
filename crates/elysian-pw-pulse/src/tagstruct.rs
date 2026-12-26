//! Clean-room bounded PulseAudio tagstruct reader and writer.

use crate::framing::PulseError;
use core::str;

/// Maximum size in bytes accepted for a single tagstruct buffer.
pub const PA_MAX_TAGSTRUCT_BYTES: usize = 4096;

/// Invalid tag sentinel.
pub const PA_TAG_INVALID: u8 = 0;
/// UTF-8 NUL-terminated string tag (`'t'`).
pub const PA_TAG_STRING: u8 = b't';
/// Null string tag (`'N'`).
pub const PA_TAG_STRING_NULL: u8 = b'N';
/// Big-endian unsigned 32-bit integer tag (`'L'`).
pub const PA_TAG_U32: u8 = b'L';
/// Boolean true tag (`'1'`).
pub const PA_TAG_BOOLEAN_TRUE: u8 = b'1';
/// Boolean false tag (`'0'`).
pub const PA_TAG_BOOLEAN_FALSE: u8 = b'0';
/// Proplist begin tag (`'P'`), terminated by [`PA_TAG_STRING_NULL`].
pub const PA_TAG_PROPLIST: u8 = b'P';

/// Decoded tagstruct item referencing the source buffer without copying.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TagValue<'a> {
    /// Non-null UTF-8 string.
    String(&'a str),
    /// Null string or proplist terminator.
    StringNull,
    /// Unsigned 32-bit integer.
    U32(u32),
    /// Boolean value.
    Bool(bool),
    /// Start of a proplist key/value sequence.
    ProplistStart,
}

/// Bounded zero-allocation tagstruct encoder writing into a caller slice.
pub struct TagWriter<'a> {
    buf: &'a mut [u8],
    pos: usize,
}

impl<'a> TagWriter<'a> {
    /// Creates a writer bounded by `min(buf.len(), PA_MAX_TAGSTRUCT_BYTES)`.
    pub fn new(buf: &'a mut [u8]) -> Self {
        let cap = buf.len().min(PA_MAX_TAGSTRUCT_BYTES);
        Self {
            buf: &mut buf[..cap],
            pos: 0,
        }
    }

    /// Returns bytes written so far.
    #[must_use]
    pub const fn len(&self) -> usize {
        self.pos
    }

    /// Returns `true` when no bytes have been written.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.pos == 0
    }

    fn push_byte(&mut self, b: u8) -> Result<(), PulseError> {
        if self.pos >= self.buf.len() {
            return Err(PulseError::BufferTooSmall);
        }
        self.buf[self.pos] = b;
        self.pos += 1;
        Ok(())
    }

    /// Writes a big-endian `u32` tag.
    pub fn write_u32(&mut self, value: u32) -> Result<(), PulseError> {
        let needed = 5;
        if self
            .pos
            .checked_add(needed)
            .is_none_or(|n| n > self.buf.len())
        {
            return Err(PulseError::BufferTooSmall);
        }
        self.buf[self.pos] = PA_TAG_U32;
        self.buf[self.pos + 1..self.pos + 5].copy_from_slice(&value.to_be_bytes());
        self.pos += needed;
        Ok(())
    }

    /// Writes a boolean tag.
    pub fn write_bool(&mut self, value: bool) -> Result<(), PulseError> {
        self.push_byte(if value {
            PA_TAG_BOOLEAN_TRUE
        } else {
            PA_TAG_BOOLEAN_FALSE
        })
    }

    /// Writes a null string tag.
    pub fn write_string_null(&mut self) -> Result<(), PulseError> {
        self.push_byte(PA_TAG_STRING_NULL)
    }

    /// Writes a NUL-terminated UTF-8 string tag, rejecting embedded NUL bytes.
    pub fn write_string(&mut self, s: &str) -> Result<(), PulseError> {
        let bytes = s.as_bytes();
        if bytes.contains(&0) {
            return Err(PulseError::InvalidString);
        }
        let needed = 1usize
            .checked_add(bytes.len())
            .and_then(|n| n.checked_add(1))
            .ok_or(PulseError::TagstructTooLarge)?;
        if self
            .pos
            .checked_add(needed)
            .is_none_or(|n| n > self.buf.len())
        {
            return Err(PulseError::BufferTooSmall);
        }
        self.buf[self.pos] = PA_TAG_STRING;
        self.buf[self.pos + 1..self.pos + 1 + bytes.len()].copy_from_slice(bytes);
        self.buf[self.pos + 1 + bytes.len()] = 0;
        self.pos += needed;
        Ok(())
    }

    /// Writes a proplist begin marker.
    pub fn write_proplist_start(&mut self) -> Result<(), PulseError> {
        self.push_byte(PA_TAG_PROPLIST)
    }
}

/// Bounded zero-allocation tagstruct decoder reading from a caller slice.
pub struct TagReader<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> TagReader<'a> {
    /// Creates a reader, rejecting buffers larger than [`PA_MAX_TAGSTRUCT_BYTES`].
    pub fn new(buf: &'a [u8]) -> Result<Self, PulseError> {
        if buf.len() > PA_MAX_TAGSTRUCT_BYTES {
            return Err(PulseError::TagstructTooLarge);
        }
        Ok(Self { buf, pos: 0 })
    }

    /// Returns remaining unread bytes.
    #[must_use]
    pub const fn remaining(&self) -> usize {
        self.buf.len().saturating_sub(self.pos)
    }

    /// Reads the next [`TagValue`] from the buffer.
    pub fn read_next(&mut self) -> Result<TagValue<'a>, PulseError> {
        let &tag = self.buf.get(self.pos).ok_or(PulseError::Truncated)?;
        self.pos += 1;
        match tag {
            PA_TAG_U32 => {
                let end = self.pos.checked_add(4).ok_or(PulseError::Truncated)?;
                let b = self.buf.get(self.pos..end).ok_or(PulseError::Truncated)?;
                self.pos = end;
                Ok(TagValue::U32(u32::from_be_bytes([b[0], b[1], b[2], b[3]])))
            }
            PA_TAG_BOOLEAN_TRUE => Ok(TagValue::Bool(true)),
            PA_TAG_BOOLEAN_FALSE => Ok(TagValue::Bool(false)),
            PA_TAG_STRING_NULL => Ok(TagValue::StringNull),
            PA_TAG_PROPLIST => Ok(TagValue::ProplistStart),
            PA_TAG_STRING => {
                let rest = self.buf.get(self.pos..).ok_or(PulseError::Truncated)?;
                let rel_nul = rest
                    .iter()
                    .position(|&b| b == 0)
                    .ok_or(PulseError::Truncated)?;
                let s = str::from_utf8(&rest[..rel_nul]).map_err(|_| PulseError::InvalidString)?;
                self.pos += rel_nul + 1;
                Ok(TagValue::String(s))
            }
            _ => Err(PulseError::InvalidTag),
        }
    }
}

#[cfg(all(test, not(loom)))]
mod tests {
    use super::*;

    #[test]
    fn tagstruct_roundtrip_and_rejects_bad_input() {
        let mut buf = [0u8; 64];
        let mut w = TagWriter::new(&mut buf);
        assert_eq!(w.write_u32(7), Ok(()));
        assert_eq!(w.write_string("pactl"), Ok(()));
        assert_eq!(w.write_bool(true), Ok(()));
        assert_eq!(w.write_proplist_start(), Ok(()));
        assert_eq!(w.write_string_null(), Ok(()));
        assert_eq!(w.write_string("bad\0str"), Err(PulseError::InvalidString));
        let len = w.len();

        let mut r = TagReader::new(&buf[..len]).expect("valid");
        assert_eq!(r.read_next(), Ok(TagValue::U32(7)));
        assert_eq!(r.read_next(), Ok(TagValue::String("pactl")));
        assert_eq!(r.read_next(), Ok(TagValue::Bool(true)));
        assert_eq!(r.read_next(), Ok(TagValue::ProplistStart));
        assert_eq!(r.read_next(), Ok(TagValue::StringNull));
        assert_eq!(r.read_next(), Err(PulseError::Truncated));

        assert_eq!(
            TagReader::new(&[0xFFu8]).and_then(|mut x| x.read_next()),
            Err(PulseError::InvalidTag)
        );
    }
}
