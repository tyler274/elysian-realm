//! RFC 4251 / RFC 4253 wire primitives, identification banner validation, and
//! overflow-safe binary packet framing (`DAB-522`).

use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

/// RFC 4253 section 6.1 maximum packet length in bytes.
pub const SSH_MAX_PACKET_LEN: usize = 35_000;
/// Maximum payload length inside a single binary packet.
pub const SSH_MAX_PAYLOAD_LEN: usize = 32_768;
/// RFC 4253 section 6 mandatory minimum padding length.
pub const SSH_MIN_PADDING_LEN: u8 = 4;
/// Default cipher block alignment prior to KEX completion.
pub const SSH_BLOCK_SIZE_DEFAULT: usize = 8;
/// RFC 4253 section 4.2 maximum identification string length (including CRLF).
pub const SSH_MAX_IDENT_LEN: usize = 255;
/// Maximum single wire string accepted by [`WireReader`].
pub const SSH_MAX_STRING_LEN: usize = 16_384;
/// Maximum algorithm name-list length accepted during KEXINIT.
pub const SSH_MAX_NAME_LIST_LEN: usize = 4_096;
/// Maximum accepted SSH username length.
pub const SSH_MAX_USERNAME_LEN: usize = 64;
/// Maximum simultaneous RFC 4254 channels per session.
pub const SSH_MAX_CHANNELS: usize = 16;
/// Maximum RFC 4254 channel receive window size (2 MiB).
pub const SSH_MAX_WINDOW_SIZE: u32 = 2 * 1024 * 1024;

/// Tagged error enum covering SSH wire, policy, KEX, auth, and channel checks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SshError {
    /// Identification banner is missing `SSH-2.0-`, too long, or contains control bytes.
    InvalidIdent,
    /// Packet buffer is shorter than the minimum framed header or declared length.
    PacketTooShort,
    /// Packet or payload length exceeds configured RFC bounds.
    PacketTooLarge,
    /// Padding length is `< 4`, exceeds payload budget, or breaks block alignment.
    InvalidPadding,
    /// Declared wire length does not match remaining bytes.
    LengthMismatch,
    /// Encoded string exceeds `SSH_MAX_STRING_LEN` or `SSH_MAX_NAME_LIST_LEN`.
    StringTooLarge,
    /// UTF-8 decoding failed for a protocol text field.
    BadUtf8,
    /// Peer offered no algorithm on the sovereign allowlist.
    ForbiddenAlgorithm,
    /// Key exchange failed validation or produced empty session ID.
    KexFailed,
    /// Sequence counter reached `u32::MAX` without rekey.
    SequenceOverflow,
    /// Message arrived out of order for the current session state.
    InvalidStateTransition,
    /// Password authentication is permanently forbidden.
    PasswordAuthForbidden,
    /// Keyboard-interactive authentication is permanently forbidden.
    KeyboardInteractiveForbidden,
    /// Public-key algorithm is not `ssh-ed25519`.
    WeakKeyAlgorithm,
    /// Ed25519 public key wire blob is malformed or degenerate (all zeros).
    InvalidPublicKey,
    /// Ed25519 signature wire blob is malformed or degenerate (all zeros).
    InvalidSignature,
    /// User authentication was rejected (unknown key, bad username, or failed verify).
    AuthDenied,
    /// Maximum authentication attempts reached; session revoked.
    TooManyAuthAttempts,
    /// Session is permanently revoked.
    SessionRevoked,
    /// Channel table reached `SSH_MAX_CHANNELS`.
    ChannelLimitReached,
    /// Channel ID does not exist in the active session.
    UnknownChannel,
    /// Channel data payload exceeds remaining remote window or max packet size.
    ChannelWindowExceeded,
    /// Channel type is not permitted (only `"session"` is allowed).
    UnsupportedChannelType,
    /// Exec command contains disallowed control characters or is empty.
    InvalidCommand,
    /// Checked integer arithmetic overflowed.
    ArithmeticOverflow,
}

/// Validates RFC 4253 binary packet framing arithmetic without overflow.
#[must_use]
pub const fn is_valid_packet_bounds(
    packet_len: usize,
    pad_len: u8,
    block_size: usize,
    max_packet: usize,
) -> bool {
    if block_size < 8 || !block_size.is_power_of_two() || max_packet > SSH_MAX_PACKET_LEN {
        return false;
    }
    if pad_len < SSH_MIN_PADDING_LEN {
        return false;
    }
    let Some(total_len) = packet_len.checked_add(4) else {
        return false;
    };
    if total_len > max_packet || total_len % block_size != 0 {
        return false;
    }
    let pad = pad_len as usize;
    match packet_len.checked_sub(1) {
        Some(after_pad_field) => after_pad_field >= pad,
        None => false,
    }
}

/// Parses and validates an RFC 4253 section 4.2 identification banner.
/// Strictly requires `SSH-2.0-` (rejecting SSH-1.x), printable ASCII only,
/// optional trailing `\r\n` or `\n`, and total length `<= 255` bytes.
pub fn parse_ident_banner(raw: &[u8]) -> Result<&str, SshError> {
    if raw.is_empty() || raw.len() > SSH_MAX_IDENT_LEN {
        return Err(SshError::InvalidIdent);
    }
    let trimmed = if let Some(no_lf) = raw.strip_suffix(b"\n") {
        no_lf.strip_suffix(b"\r").unwrap_or(no_lf)
    } else {
        return Err(SshError::InvalidIdent);
    };
    if !trimmed.starts_with(b"SSH-2.0-") || trimmed.len() <= b"SSH-2.0-".len() {
        return Err(SshError::InvalidIdent);
    }
    if trimmed.iter().any(|&b| !(0x20..=0x7E).contains(&b)) {
        return Err(SshError::InvalidIdent);
    }
    core::str::from_utf8(trimmed).map_err(|_| SshError::BadUtf8)
}

/// Encodes a payload into an RFC 4253 binary packet (unencrypted transport frame).
pub fn encode_binary_packet(
    payload: &[u8],
    block_size: usize,
    pad_byte: u8,
) -> Result<Vec<u8>, SshError> {
    if block_size < 8 || !block_size.is_power_of_two() || block_size > 64 {
        return Err(SshError::InvalidPadding);
    }
    if payload.len() > SSH_MAX_PAYLOAD_LEN {
        return Err(SshError::PacketTooLarge);
    }
    let base = 4usize
        .checked_add(1)
        .and_then(|v| v.checked_add(payload.len()))
        .ok_or(SshError::ArithmeticOverflow)?;
    let rem = base % block_size;
    let mut pad_len = if rem == 0 { 0 } else { block_size - rem };
    if pad_len < SSH_MIN_PADDING_LEN as usize {
        pad_len = pad_len
            .checked_add(block_size)
            .ok_or(SshError::ArithmeticOverflow)?;
    }
    let pad_u8 = u8::try_from(pad_len).map_err(|_| SshError::InvalidPadding)?;
    let packet_len = 1usize
        .checked_add(payload.len())
        .and_then(|v| v.checked_add(pad_len))
        .ok_or(SshError::ArithmeticOverflow)?;
    if !is_valid_packet_bounds(packet_len, pad_u8, block_size, SSH_MAX_PACKET_LEN) {
        return Err(SshError::PacketTooLarge);
    }
    let pkt_len_u32 = u32::try_from(packet_len).map_err(|_| SshError::PacketTooLarge)?;

    let mut out = Vec::with_capacity(4 + packet_len);
    out.extend_from_slice(&pkt_len_u32.to_be_bytes());
    out.push(pad_u8);
    out.extend_from_slice(payload);
    out.resize(4 + packet_len, pad_byte);
    Ok(out)
}

/// Decodes one RFC 4253 binary packet from the front of `raw`, returning
/// `(payload, bytes_consumed)`.
pub fn decode_binary_packet(
    raw: &[u8],
    block_size: usize,
    max_packet: usize,
) -> Result<(Vec<u8>, usize), SshError> {
    if raw.len() < 5 {
        return Err(SshError::PacketTooShort);
    }
    let packet_len = u32::from_be_bytes([raw[0], raw[1], raw[2], raw[3]]) as usize;
    let pad_len = raw[4];
    if !is_valid_packet_bounds(packet_len, pad_len, block_size, max_packet) {
        return Err(if packet_len.saturating_add(4) > max_packet {
            SshError::PacketTooLarge
        } else {
            SshError::InvalidPadding
        });
    }
    let total_len = packet_len
        .checked_add(4)
        .ok_or(SshError::ArithmeticOverflow)?;
    if raw.len() < total_len {
        return Err(SshError::PacketTooShort);
    }
    let payload_len = packet_len
        .checked_sub(1)
        .and_then(|v| v.checked_sub(pad_len as usize))
        .ok_or(SshError::InvalidPadding)?;
    if payload_len > SSH_MAX_PAYLOAD_LEN {
        return Err(SshError::PacketTooLarge);
    }
    let payload_end = 5usize
        .checked_add(payload_len)
        .ok_or(SshError::ArithmeticOverflow)?;
    Ok((raw[5..payload_end].to_vec(), total_len))
}

/// Bounded RFC 4251 wire writer.
#[derive(Debug, Default)]
pub struct WireWriter {
    buf: Vec<u8>,
}

impl WireWriter {
    /// Creates an empty wire buffer.
    #[must_use]
    pub fn new() -> Self {
        Self { buf: Vec::new() }
    }

    /// Appends a single byte.
    pub fn write_u8(&mut self, v: u8) {
        self.buf.push(v);
    }

    /// Appends an RFC 4251 boolean (`0` or `1`).
    pub fn write_bool(&mut self, v: bool) {
        self.buf.push(u8::from(v));
    }

    /// Appends a big-endian `u32`.
    pub fn write_u32(&mut self, v: u32) {
        self.buf.extend_from_slice(&v.to_be_bytes());
    }

    /// Appends a length-prefixed byte string.
    pub fn write_string(&mut self, bytes: &[u8]) -> Result<(), SshError> {
        if bytes.len() > SSH_MAX_STRING_LEN {
            return Err(SshError::StringTooLarge);
        }
        let len = u32::try_from(bytes.len()).map_err(|_| SshError::StringTooLarge)?;
        self.write_u32(len);
        self.buf.extend_from_slice(bytes);
        Ok(())
    }

    /// Appends a comma-separated RFC 4251 name list.
    pub fn write_name_list(&mut self, names: &[&str]) -> Result<(), SshError> {
        let joined = names.join(",");
        if joined.len() > SSH_MAX_NAME_LIST_LEN {
            return Err(SshError::StringTooLarge);
        }
        self.write_string(joined.as_bytes())
    }

    /// Consumes the writer and returns the encoded byte vector.
    #[must_use]
    pub fn into_bytes(self) -> Vec<u8> {
        self.buf
    }
}

/// Bounded RFC 4251 wire reader with overflow-safe cursor progression.
#[derive(Debug, Clone, Copy)]
pub struct WireReader<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> WireReader<'a> {
    /// Wraps `data` for sequential decoding.
    #[must_use]
    pub const fn new(data: &'a [u8]) -> Self {
        Self { data, pos: 0 }
    }

    /// Returns remaining unread byte count.
    #[must_use]
    pub const fn remaining(&self) -> usize {
        self.data.len().saturating_sub(self.pos)
    }

    /// Reads a single byte.
    pub fn read_u8(&mut self) -> Result<u8, SshError> {
        if self.pos >= self.data.len() {
            return Err(SshError::PacketTooShort);
        }
        let b = self.data[self.pos];
        self.pos += 1;
        Ok(b)
    }

    /// Reads an RFC 4251 boolean (any non-zero byte decodes to `true`).
    pub fn read_bool(&mut self) -> Result<bool, SshError> {
        Ok(self.read_u8()? != 0)
    }

    /// Reads a big-endian `u32`.
    pub fn read_u32(&mut self) -> Result<u32, SshError> {
        let end = self
            .pos
            .checked_add(4)
            .ok_or(SshError::ArithmeticOverflow)?;
        if end > self.data.len() {
            return Err(SshError::PacketTooShort);
        }
        let v = u32::from_be_bytes([
            self.data[self.pos],
            self.data[self.pos + 1],
            self.data[self.pos + 2],
            self.data[self.pos + 3],
        ]);
        self.pos = end;
        Ok(v)
    }

    /// Reads a length-prefixed byte slice capped at `SSH_MAX_STRING_LEN`.
    pub fn read_string(&mut self) -> Result<&'a [u8], SshError> {
        let len = self.read_u32()? as usize;
        if len > SSH_MAX_STRING_LEN {
            return Err(SshError::StringTooLarge);
        }
        let end = self
            .pos
            .checked_add(len)
            .ok_or(SshError::ArithmeticOverflow)?;
        if end > self.data.len() {
            return Err(SshError::PacketTooShort);
        }
        let slice = &self.data[self.pos..end];
        self.pos = end;
        Ok(slice)
    }

    /// Reads a length-prefixed UTF-8 string.
    pub fn read_utf8(&mut self) -> Result<&'a str, SshError> {
        core::str::from_utf8(self.read_string()?).map_err(|_| SshError::BadUtf8)
    }

    /// Reads a bounded comma-separated RFC 4251 name list.
    pub fn read_name_list(&mut self) -> Result<Vec<String>, SshError> {
        let raw = self.read_string()?;
        if raw.len() > SSH_MAX_NAME_LIST_LEN {
            return Err(SshError::StringTooLarge);
        }
        if raw.is_empty() {
            return Ok(vec![]);
        }
        let s = core::str::from_utf8(raw).map_err(|_| SshError::BadUtf8)?;
        if s.bytes().any(|b| !(0x21..=0x7E).contains(&b)) {
            return Err(SshError::BadUtf8);
        }
        Ok(s.split(',').map(String::from).collect())
    }

    /// Ensures zero trailing bytes remain in the message.
    pub fn finish(&self) -> Result<(), SshError> {
        if self.pos == self.data.len() {
            Ok(())
        } else {
            Err(SshError::LengthMismatch)
        }
    }
}
