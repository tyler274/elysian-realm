//! Strict, zero-dependency JSON parser for `lean4export` NDJSON lines.

use std::collections::BTreeMap;

/// Maximum nested array/object depth permitted when parsing JSON values.
pub const MAX_JSON_DEPTH: usize = 128;

/// Minimal owned JSON value representation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum JsonValue {
    /// JSON `null`.
    Null,
    /// JSON boolean.
    Bool(bool),
    /// Signed 64-bit integer.
    Int(i64),
    /// Unsigned 64-bit integer for values above `i64::MAX`.
    Uint(u64),
    /// Owned UTF-8 string.
    String(String),
    /// JSON array.
    Array(Vec<JsonValue>),
    /// JSON object with deterministic key ordering.
    Object(BTreeMap<String, JsonValue>),
}

impl JsonValue {
    /// Returns this value as an object map if it is [`JsonValue::Object`].
    pub fn as_object(&self) -> Option<&BTreeMap<String, JsonValue>> {
        match self {
            JsonValue::Object(m) => Some(m),
            _ => None,
        }
    }

    /// Returns this value as a slice if it is [`JsonValue::Array`].
    pub fn as_array(&self) -> Option<&[JsonValue]> {
        match self {
            JsonValue::Array(a) => Some(a),
            _ => None,
        }
    }

    /// Returns this value as a string slice if it is [`JsonValue::String`].
    pub fn as_str(&self) -> Option<&str> {
        match self {
            JsonValue::String(s) => Some(s),
            _ => None,
        }
    }

    /// Returns this value as `u64` if it is a non-negative integer.
    pub fn as_u64(&self) -> Option<u64> {
        match self {
            JsonValue::Uint(u) => Some(*u),
            JsonValue::Int(i) if *i >= 0 => Some(*i as u64),
            _ => None,
        }
    }

    /// Returns this value as `usize` if it is a non-negative integer that fits.
    pub fn as_usize(&self) -> Option<usize> {
        self.as_u64().and_then(|u| usize::try_from(u).ok())
    }

    /// Returns this value as `bool` if it is [`JsonValue::Bool`].
    pub fn as_bool(&self) -> Option<bool> {
        match self {
            JsonValue::Bool(b) => Some(*b),
            _ => None,
        }
    }
}

/// Errors returned by [`parse_json`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum JsonError {
    /// Input ended prematurely.
    UnexpectedEof,
    /// Unexpected byte at offset.
    UnexpectedByte {
        /// Zero-based byte offset.
        pos: usize,
        /// Encountered byte.
        byte: u8,
    },
    /// Invalid UTF-8 or string escape sequence.
    InvalidString(usize),
    /// Invalid integer literal.
    InvalidNumber(usize),
    /// Duplicate object key encountered.
    DuplicateKey(String),
    /// Nesting depth exceeded [`MAX_JSON_DEPTH`].
    DepthExceeded,
    /// Non-whitespace trailing content remained after the root value.
    TrailingData(usize),
}

impl core::fmt::Display for JsonError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            JsonError::UnexpectedEof => write!(f, "unexpected EOF in JSON"),
            JsonError::UnexpectedByte { pos, byte } => {
                write!(f, "unexpected byte 0x{byte:02x} at offset {pos}")
            }
            JsonError::InvalidString(pos) => write!(f, "invalid JSON string at offset {pos}"),
            JsonError::InvalidNumber(pos) => write!(f, "invalid JSON number at offset {pos}"),
            JsonError::DuplicateKey(k) => write!(f, "duplicate JSON key '{k}'"),
            JsonError::DepthExceeded => write!(f, "JSON nesting exceeded {MAX_JSON_DEPTH}"),
            JsonError::TrailingData(pos) => write!(f, "trailing JSON data at offset {pos}"),
        }
    }
}

/// Parses one complete JSON value from `input`, rejecting trailing data.
pub fn parse_json(input: &str) -> Result<JsonValue, JsonError> {
    let mut p = Parser {
        bytes: input.as_bytes(),
        pos: 0,
    };
    p.skip_ws();
    let val = p.parse_value(0)?;
    p.skip_ws();
    if p.pos != p.bytes.len() {
        return Err(JsonError::TrailingData(p.pos));
    }
    Ok(val)
}

/// Escapes a string as a JSON literal.
pub fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                use core::fmt::Write as _;
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

struct Parser<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> Parser<'a> {
    fn skip_ws(&mut self) {
        while self.pos < self.bytes.len() {
            match self.bytes[self.pos] {
                b' ' | b'\t' | b'\n' | b'\r' => self.pos += 1,
                _ => break,
            }
        }
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn expect_literal(&mut self, lit: &[u8]) -> Result<(), JsonError> {
        for &b in lit {
            match self.peek() {
                Some(got) if got == b => self.pos += 1,
                Some(got) => {
                    return Err(JsonError::UnexpectedByte {
                        pos: self.pos,
                        byte: got,
                    });
                }
                None => return Err(JsonError::UnexpectedEof),
            }
        }
        Ok(())
    }

    fn parse_value(&mut self, depth: usize) -> Result<JsonValue, JsonError> {
        if depth > MAX_JSON_DEPTH {
            return Err(JsonError::DepthExceeded);
        }
        self.skip_ws();
        let Some(b) = self.peek() else {
            return Err(JsonError::UnexpectedEof);
        };
        match b {
            b'n' => {
                self.expect_literal(b"null")?;
                Ok(JsonValue::Null)
            }
            b't' => {
                self.expect_literal(b"true")?;
                Ok(JsonValue::Bool(true))
            }
            b'f' => {
                self.expect_literal(b"false")?;
                Ok(JsonValue::Bool(false))
            }
            b'"' => Ok(JsonValue::String(self.parse_string()?)),
            b'[' => self.parse_array(depth + 1),
            b'{' => self.parse_object(depth + 1),
            b'-' | b'0'..=b'9' => self.parse_number(),
            _ => Err(JsonError::UnexpectedByte {
                pos: self.pos,
                byte: b,
            }),
        }
    }

    fn parse_string(&mut self) -> Result<String, JsonError> {
        let start = self.pos;
        if self.peek() != Some(b'"') {
            return Err(JsonError::InvalidString(start));
        }
        self.pos += 1;
        let mut out = String::new();
        while self.pos < self.bytes.len() {
            let b = self.bytes[self.pos];
            if b == b'"' {
                self.pos += 1;
                return Ok(out);
            }
            if b == b'\\' {
                self.pos += 1;
                let Some(esc) = self.peek() else {
                    return Err(JsonError::UnexpectedEof);
                };
                self.pos += 1;
                match esc {
                    b'"' => out.push('"'),
                    b'\\' => out.push('\\'),
                    b'/' => out.push('/'),
                    b'b' => out.push('\x08'),
                    b'f' => out.push('\x0c'),
                    b'n' => out.push('\n'),
                    b'r' => out.push('\r'),
                    b't' => out.push('\t'),
                    b'u' => {
                        let cp = self.parse_hex4()?;
                        if (0xD800..=0xDBFF).contains(&cp) {
                            if self.bytes.get(self.pos..self.pos + 2) != Some(b"\\u") {
                                return Err(JsonError::InvalidString(self.pos));
                            }
                            self.pos += 2;
                            let low = self.parse_hex4()?;
                            if !(0xDC00..=0xDFFF).contains(&low) {
                                return Err(JsonError::InvalidString(self.pos));
                            }
                            let combined =
                                0x1_0000 + (((cp as u32 - 0xD800) << 10) | (low as u32 - 0xDC00));
                            let ch = char::from_u32(combined)
                                .ok_or(JsonError::InvalidString(self.pos))?;
                            out.push(ch);
                        } else {
                            let ch = char::from_u32(cp as u32)
                                .ok_or(JsonError::InvalidString(self.pos))?;
                            out.push(ch);
                        }
                    }
                    _ => return Err(JsonError::InvalidString(self.pos - 1)),
                }
            } else if b < 0x20 {
                return Err(JsonError::InvalidString(self.pos));
            } else {
                // Decode multi-byte UTF-8 sequence directly from slice.
                let rest = core::str::from_utf8(&self.bytes[self.pos..])
                    .map_err(|_| JsonError::InvalidString(self.pos))?;
                let ch = rest
                    .chars()
                    .next()
                    .ok_or(JsonError::InvalidString(self.pos))?;
                out.push(ch);
                self.pos += ch.len_utf8();
            }
        }
        Err(JsonError::UnexpectedEof)
    }

    fn parse_hex4(&mut self) -> Result<u16, JsonError> {
        let slice = self
            .bytes
            .get(self.pos..self.pos + 4)
            .ok_or(JsonError::InvalidString(self.pos))?;
        let s = core::str::from_utf8(slice).map_err(|_| JsonError::InvalidString(self.pos))?;
        let val = u16::from_str_radix(s, 16).map_err(|_| JsonError::InvalidString(self.pos))?;
        self.pos += 4;
        Ok(val)
    }

    fn parse_number(&mut self) -> Result<JsonValue, JsonError> {
        let start = self.pos;
        if self.peek() == Some(b'-') {
            self.pos += 1;
        }
        let digits_start = self.pos;
        while let Some(b) = self.peek() {
            if b.is_ascii_digit() {
                self.pos += 1;
            } else {
                break;
            }
        }
        if self.pos == digits_start {
            return Err(JsonError::InvalidNumber(start));
        }
        // Reject floats/exponents inside integer-only lean4export NDJSON fields.
        let s = core::str::from_utf8(&self.bytes[start..self.pos])
            .map_err(|_| JsonError::InvalidNumber(start))?;
        if s.starts_with('-') {
            let v = s
                .parse::<i64>()
                .map_err(|_| JsonError::InvalidNumber(start))?;
            Ok(JsonValue::Int(v))
        } else {
            let v = s
                .parse::<u64>()
                .map_err(|_| JsonError::InvalidNumber(start))?;
            if v <= i64::MAX as u64 {
                Ok(JsonValue::Int(v as i64))
            } else {
                Ok(JsonValue::Uint(v))
            }
        }
    }

    fn parse_array(&mut self, depth: usize) -> Result<JsonValue, JsonError> {
        self.pos += 1; // '['
        let mut items = Vec::new();
        self.skip_ws();
        if self.peek() == Some(b']') {
            self.pos += 1;
            return Ok(JsonValue::Array(items));
        }
        loop {
            items.push(self.parse_value(depth)?);
            self.skip_ws();
            match self.peek() {
                Some(b',') => {
                    self.pos += 1;
                }
                Some(b']') => {
                    self.pos += 1;
                    return Ok(JsonValue::Array(items));
                }
                Some(b) => {
                    return Err(JsonError::UnexpectedByte {
                        pos: self.pos,
                        byte: b,
                    });
                }
                None => return Err(JsonError::UnexpectedEof),
            }
        }
    }

    fn parse_object(&mut self, depth: usize) -> Result<JsonValue, JsonError> {
        self.pos += 1; // '{'
        let mut map = BTreeMap::new();
        self.skip_ws();
        if self.peek() == Some(b'}') {
            self.pos += 1;
            return Ok(JsonValue::Object(map));
        }
        loop {
            self.skip_ws();
            let key = self.parse_string()?;
            self.skip_ws();
            match self.peek() {
                Some(b':') => self.pos += 1,
                Some(b) => {
                    return Err(JsonError::UnexpectedByte {
                        pos: self.pos,
                        byte: b,
                    });
                }
                None => return Err(JsonError::UnexpectedEof),
            }
            let val = self.parse_value(depth)?;
            if map.insert(key.clone(), val).is_some() {
                return Err(JsonError::DuplicateKey(key));
            }
            self.skip_ws();
            match self.peek() {
                Some(b',') => {
                    self.pos += 1;
                }
                Some(b'}') => {
                    self.pos += 1;
                    return Ok(JsonValue::Object(map));
                }
                Some(b) => {
                    return Err(JsonError::UnexpectedByte {
                        pos: self.pos,
                        byte: b,
                    });
                }
                None => return Err(JsonError::UnexpectedEof),
            }
        }
    }
}
