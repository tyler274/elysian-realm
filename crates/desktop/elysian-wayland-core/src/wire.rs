//! Zero-C-dependency Wayland wire protocol codec, fixed-point numbers,
//! incremental frame accumulator, and bounded `SCM_RIGHTS` FD-budget tracker.

use crate::error::WaylandError;
use crate::{MAX_WL_FDS_PER_MSG, MAX_WL_MSG_BYTES, WL_HEADER_BYTES};

/// Maximum number of arguments permitted in one Wayland wire message.
pub const MAX_WL_ARGS: usize = 32;

/// Maximum byte length (including trailing NUL) of one wire string argument.
pub const MAX_WL_STRING_BYTES: usize = 4_096;

/// Maximum byte length of one wire array argument.
pub const MAX_WL_ARRAY_BYTES: usize = 32_768;

/// Maximum bytes buffered inside [`WlFrameStream`].
pub const MAX_STREAM_BUFFER_BYTES: usize = MAX_WL_MSG_BYTES * 2;

/// Bit shift of Wayland 24.8 signed fixed-point numbers (`wl_fixed_t`).
pub const WL_FIXED_SHIFT: u32 = 8;

/// Signed 24.8 fixed-point value (`wl_fixed_t`).
#[derive(Clone, Copy, Debug, Default, Eq, Ord, PartialEq, PartialOrd)]
pub struct WlFixed(pub i32);

impl WlFixed {
    /// Construct from an integer value using saturating scaling.
    #[must_use]
    pub const fn from_int(v: i32) -> Self {
        Self(v.saturating_mul(1 << WL_FIXED_SHIFT))
    }

    /// Construct from a raw wire `i32`.
    #[must_use]
    pub const fn from_raw(raw: i32) -> Self {
        Self(raw)
    }

    /// Return the raw wire `i32` representation.
    #[must_use]
    pub const fn raw(self) -> i32 {
        self.0
    }

    /// Convert from `f64`, rejecting NaN and infinities and clamping to `i32`.
    pub fn from_f64(v: f64) -> Result<Self, WaylandError> {
        if !v.is_finite() {
            return Err(WaylandError::InvalidPointerValue("non-finite wl_fixed_t"));
        }
        let scaled = (v * f64::from(1 << WL_FIXED_SHIFT)).round();
        let clamped = scaled.clamp(f64::from(i32::MIN), f64::from(i32::MAX));
        Ok(Self(clamped as i32))
    }

    /// Convert to `f64`.
    #[must_use]
    pub fn to_f64(self) -> f64 {
        f64::from(self.0) / f64::from(1 << WL_FIXED_SHIFT)
    }

    /// Truncate toward zero to an integer.
    #[must_use]
    pub const fn to_int_trunc(self) -> i32 {
        self.0 / (1 << WL_FIXED_SHIFT)
    }
}

/// Checked round-up to the next 4-byte boundary.
#[must_use]
pub const fn align_up_4(len: usize) -> Option<usize> {
    let rem = len & 3;
    if rem == 0 {
        Some(len)
    } else {
        len.checked_add(4 - rem)
    }
}

/// Fixed 8-byte little-endian Wayland wire message header.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct WlHeader {
    /// Target object ID (must be nonzero).
    pub object_id: u32,
    /// Interface-local request or event opcode.
    pub opcode: u16,
    /// Total message size in bytes including this 8-byte header.
    pub size: u16,
}

impl WlHeader {
    /// Validate header invariants (`object_id != 0`, aligned, within bounds).
    pub fn validate(&self) -> Result<(), WaylandError> {
        if self.object_id == 0 {
            return Err(WaylandError::ObjectIdZero);
        }
        let sz = usize::from(self.size);
        if sz < WL_HEADER_BYTES {
            return Err(WaylandError::InvalidHeaderSize(sz));
        }
        if sz > MAX_WL_MSG_BYTES {
            return Err(WaylandError::MessageTooLarge {
                size: sz,
                limit: MAX_WL_MSG_BYTES,
            });
        }
        if (sz & 3) != 0 {
            return Err(WaylandError::UnalignedSize(sz));
        }
        Ok(())
    }

    /// Encode this header as 8 little-endian bytes.
    pub fn encode(&self) -> Result<[u8; WL_HEADER_BYTES], WaylandError> {
        self.validate()?;
        let mut out = [0u8; WL_HEADER_BYTES];
        out[0..4].copy_from_slice(&self.object_id.to_le_bytes());
        out[4..6].copy_from_slice(&self.opcode.to_le_bytes());
        out[6..8].copy_from_slice(&self.size.to_le_bytes());
        Ok(out)
    }

    /// Decode and validate a header from the leading 8 bytes of `bytes`.
    pub fn decode(bytes: &[u8]) -> Result<Self, WaylandError> {
        if bytes.len() < WL_HEADER_BYTES {
            return Err(WaylandError::TruncatedFrame {
                expected: WL_HEADER_BYTES,
                available: bytes.len(),
            });
        }
        let object_id = u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
        let opcode = u16::from_le_bytes([bytes[4], bytes[5]]);
        let size = u16::from_le_bytes([bytes[6], bytes[7]]);
        let hdr = Self {
            object_id,
            opcode,
            size,
        };
        hdr.validate()?;
        Ok(hdr)
    }

    /// Return payload byte count excluding the 8-byte header.
    #[must_use]
    pub const fn payload_len(&self) -> usize {
        (self.size as usize).saturating_sub(WL_HEADER_BYTES)
    }
}

/// Argument type tag used for signature-driven decoding.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ArgType {
    /// Signed 32-bit integer (`i`).
    Int,
    /// Unsigned 32-bit integer (`u`).
    Uint,
    /// Signed 24.8 fixed-point value (`f`).
    Fixed,
    /// Object ID reference (`o`).
    Object,
    /// Newly allocated object ID (`n`).
    NewId,
    /// Length-prefixed NUL-terminated UTF-8 string (`s`).
    String,
    /// Length-prefixed arbitrary byte array (`a`).
    Array,
    /// File descriptor passed out-of-band via `SCM_RIGHTS` (`h`).
    Fd,
}

/// One typed Wayland wire protocol argument.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum WlArg {
    /// Signed 32-bit integer (`i`).
    Int(i32),
    /// Unsigned 32-bit integer (`u`).
    Uint(u32),
    /// Signed 24.8 fixed-point value (`f`).
    Fixed(WlFixed),
    /// Object ID reference (`o`, `0` allowed for nullable objects).
    Object(u32),
    /// Newly allocated object ID (`n`, must be nonzero).
    NewId(u32),
    /// UTF-8 string without interior NUL bytes (`s`).
    String(String),
    /// Arbitrary byte array (`a`).
    Array(Vec<u8>),
    /// Out-of-band `SCM_RIGHTS` file descriptor marker (`h`).
    Fd,
}

/// Decoded Wayland wire message.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct WlMessage {
    /// Validated 8-byte wire header.
    pub header: WlHeader,
    /// Decoded typed argument list.
    pub args: Vec<WlArg>,
    /// Number of `SCM_RIGHTS` file descriptors consumed by this message.
    pub fd_count: usize,
}

/// Encode a Wayland wire message into little-endian bytes and return `(frame, fd_count)`.
pub fn encode_message(
    object_id: u32,
    opcode: u16,
    args: &[WlArg],
) -> Result<(Vec<u8>, usize), WaylandError> {
    if args.len() > MAX_WL_ARGS {
        return Err(WaylandError::TooManyArgs {
            count: args.len(),
            limit: MAX_WL_ARGS,
        });
    }
    let mut payload = Vec::new();
    let mut fd_count = 0usize;

    for arg in args {
        match arg {
            WlArg::Int(v) => payload.extend_from_slice(&v.to_le_bytes()),
            WlArg::Uint(v) => payload.extend_from_slice(&v.to_le_bytes()),
            WlArg::Fixed(v) => payload.extend_from_slice(&v.raw().to_le_bytes()),
            WlArg::Object(v) => payload.extend_from_slice(&v.to_le_bytes()),
            WlArg::NewId(v) => {
                if *v == 0 {
                    return Err(WaylandError::ObjectIdZero);
                }
                payload.extend_from_slice(&v.to_le_bytes());
            }
            WlArg::String(s) => {
                if s.bytes().any(|b| b == 0) {
                    return Err(WaylandError::StringMissingNul);
                }
                let wire_len = s.len().checked_add(1).ok_or(WaylandError::StringTooLong {
                    len: usize::MAX,
                    limit: MAX_WL_STRING_BYTES,
                })?;
                if wire_len > MAX_WL_STRING_BYTES {
                    return Err(WaylandError::StringTooLong {
                        len: wire_len,
                        limit: MAX_WL_STRING_BYTES,
                    });
                }
                let padded = align_up_4(wire_len).ok_or(WaylandError::StringTooLong {
                    len: wire_len,
                    limit: MAX_WL_STRING_BYTES,
                })?;
                let wire_len_u32 =
                    u32::try_from(wire_len).map_err(|_| WaylandError::StringTooLong {
                        len: wire_len,
                        limit: MAX_WL_STRING_BYTES,
                    })?;
                payload.extend_from_slice(&wire_len_u32.to_le_bytes());
                payload.extend_from_slice(s.as_bytes());
                payload.push(0);
                let pad_bytes = padded - wire_len;
                for _ in 0..pad_bytes {
                    payload.push(0);
                }
            }
            WlArg::Array(bytes) => {
                if bytes.len() > MAX_WL_ARRAY_BYTES {
                    return Err(WaylandError::ArrayTooLarge {
                        len: bytes.len(),
                        limit: MAX_WL_ARRAY_BYTES,
                    });
                }
                let padded = align_up_4(bytes.len()).ok_or(WaylandError::ArrayTooLarge {
                    len: bytes.len(),
                    limit: MAX_WL_ARRAY_BYTES,
                })?;
                let len_u32 =
                    u32::try_from(bytes.len()).map_err(|_| WaylandError::ArrayTooLarge {
                        len: bytes.len(),
                        limit: MAX_WL_ARRAY_BYTES,
                    })?;
                payload.extend_from_slice(&len_u32.to_le_bytes());
                payload.extend_from_slice(bytes);
                let pad_bytes = padded - bytes.len();
                for _ in 0..pad_bytes {
                    payload.push(0);
                }
            }
            WlArg::Fd => {
                fd_count = fd_count.saturating_add(1);
                if fd_count > MAX_WL_FDS_PER_MSG {
                    return Err(WaylandError::FdBudgetExceeded {
                        requested: fd_count,
                        limit: MAX_WL_FDS_PER_MSG,
                    });
                }
            }
        }
        let candidate_total = WL_HEADER_BYTES.saturating_add(payload.len());
        if candidate_total > MAX_WL_MSG_BYTES || candidate_total > usize::from(u16::MAX) {
            return Err(WaylandError::MessageTooLarge {
                size: candidate_total,
                limit: MAX_WL_MSG_BYTES.min(usize::from(u16::MAX)),
            });
        }
    }

    let total_len = WL_HEADER_BYTES + payload.len();
    let size_u16 = u16::try_from(total_len).map_err(|_| WaylandError::MessageTooLarge {
        size: total_len,
        limit: usize::from(u16::MAX),
    })?;
    let header = WlHeader {
        object_id,
        opcode,
        size: size_u16,
    };
    let hdr_bytes = header.encode()?;
    let mut frame = Vec::with_capacity(total_len);
    frame.extend_from_slice(&hdr_bytes);
    frame.extend_from_slice(&payload);
    Ok((frame, fd_count))
}

/// Decode a single complete Wayland wire message according to `signature`.
pub fn decode_message(
    frame: &[u8],
    signature: &[ArgType],
    attached_fds: usize,
) -> Result<WlMessage, WaylandError> {
    if signature.len() > MAX_WL_ARGS {
        return Err(WaylandError::TooManyArgs {
            count: signature.len(),
            limit: MAX_WL_ARGS,
        });
    }
    if attached_fds > MAX_WL_FDS_PER_MSG {
        return Err(WaylandError::FdBudgetExceeded {
            requested: attached_fds,
            limit: MAX_WL_FDS_PER_MSG,
        });
    }
    let header = WlHeader::decode(frame)?;
    let msg_len = usize::from(header.size);
    if frame.len() < msg_len {
        return Err(WaylandError::TruncatedFrame {
            expected: msg_len,
            available: frame.len(),
        });
    }

    let payload = &frame[WL_HEADER_BYTES..msg_len];
    let mut cursor = 0usize;
    let mut fd_count = 0usize;
    let mut args = Vec::with_capacity(signature.len());

    for &kind in signature {
        match kind {
            ArgType::Int => {
                let raw = take_u32(payload, &mut cursor)?;
                args.push(WlArg::Int(i32::from_ne_bytes(raw.to_ne_bytes())));
            }
            ArgType::Uint => {
                args.push(WlArg::Uint(take_u32(payload, &mut cursor)?));
            }
            ArgType::Fixed => {
                let raw = take_u32(payload, &mut cursor)?;
                args.push(WlArg::Fixed(WlFixed::from_raw(i32::from_ne_bytes(
                    raw.to_ne_bytes(),
                ))));
            }
            ArgType::Object => {
                args.push(WlArg::Object(take_u32(payload, &mut cursor)?));
            }
            ArgType::NewId => {
                let id = take_u32(payload, &mut cursor)?;
                if id == 0 {
                    return Err(WaylandError::ObjectIdZero);
                }
                args.push(WlArg::NewId(id));
            }
            ArgType::String => {
                let wire_len = usize::try_from(take_u32(payload, &mut cursor)?).map_err(|_| {
                    WaylandError::StringTooLong {
                        len: usize::MAX,
                        limit: MAX_WL_STRING_BYTES,
                    }
                })?;
                if wire_len == 0 {
                    return Err(WaylandError::StringMissingNul);
                }
                if wire_len > MAX_WL_STRING_BYTES {
                    return Err(WaylandError::StringTooLong {
                        len: wire_len,
                        limit: MAX_WL_STRING_BYTES,
                    });
                }
                let padded = align_up_4(wire_len).ok_or(WaylandError::StringTooLong {
                    len: wire_len,
                    limit: MAX_WL_STRING_BYTES,
                })?;
                let slice = take_bytes(payload, &mut cursor, padded)?;
                let raw_str = &slice[..wire_len];
                if raw_str[wire_len - 1] != 0 {
                    return Err(WaylandError::StringMissingNul);
                }
                let body = &raw_str[..wire_len - 1];
                if body.contains(&0) {
                    return Err(WaylandError::StringMissingNul);
                }
                let text = std::str::from_utf8(body)
                    .map_err(|_| WaylandError::InvalidStringEncoding)?
                    .to_string();
                args.push(WlArg::String(text));
            }
            ArgType::Array => {
                let len = usize::try_from(take_u32(payload, &mut cursor)?).map_err(|_| {
                    WaylandError::ArrayTooLarge {
                        len: usize::MAX,
                        limit: MAX_WL_ARRAY_BYTES,
                    }
                })?;
                if len > MAX_WL_ARRAY_BYTES {
                    return Err(WaylandError::ArrayTooLarge {
                        len,
                        limit: MAX_WL_ARRAY_BYTES,
                    });
                }
                let padded = align_up_4(len).ok_or(WaylandError::ArrayTooLarge {
                    len,
                    limit: MAX_WL_ARRAY_BYTES,
                })?;
                let slice = take_bytes(payload, &mut cursor, padded)?;
                args.push(WlArg::Array(slice[..len].to_vec()));
            }
            ArgType::Fd => {
                fd_count = fd_count.saturating_add(1);
                if fd_count > MAX_WL_FDS_PER_MSG {
                    return Err(WaylandError::FdBudgetExceeded {
                        requested: fd_count,
                        limit: MAX_WL_FDS_PER_MSG,
                    });
                }
                args.push(WlArg::Fd);
            }
        }
    }

    if cursor != payload.len() {
        return Err(WaylandError::TrailingPayloadBytes(payload.len() - cursor));
    }
    if fd_count != attached_fds {
        return Err(WaylandError::FdCountMismatch {
            expected: fd_count,
            attached: attached_fds,
        });
    }

    Ok(WlMessage {
        header,
        args,
        fd_count,
    })
}

fn take_u32(payload: &[u8], cursor: &mut usize) -> Result<u32, WaylandError> {
    let bytes = take_bytes(payload, cursor, 4)?;
    Ok(u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
}

fn take_bytes<'a>(
    payload: &'a [u8],
    cursor: &mut usize,
    len: usize,
) -> Result<&'a [u8], WaylandError> {
    let end = cursor
        .checked_add(len)
        .ok_or(WaylandError::TruncatedFrame {
            expected: usize::MAX,
            available: payload.len().saturating_sub(*cursor),
        })?;
    if end > payload.len() {
        return Err(WaylandError::TruncatedFrame {
            expected: len,
            available: payload.len().saturating_sub(*cursor),
        });
    }
    let slice = &payload[*cursor..end];
    *cursor = end;
    Ok(slice)
}

/// Bounded `SCM_RIGHTS` file-descriptor budget accounting for one client connection.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct FdBudget {
    max_per_msg: usize,
    max_in_flight: usize,
    in_flight: usize,
}

impl FdBudget {
    /// Create a new FD budget with per-message and in-flight caps.
    #[must_use]
    pub const fn new(max_per_msg: usize, max_in_flight: usize) -> Self {
        Self {
            max_per_msg,
            max_in_flight,
            in_flight: 0,
        }
    }

    /// Current number of unclosed in-flight descriptors.
    #[must_use]
    pub const fn in_flight(&self) -> usize {
        self.in_flight
    }

    /// Remaining capacity before reaching `max_in_flight`.
    #[must_use]
    pub const fn available(&self) -> usize {
        self.max_in_flight.saturating_sub(self.in_flight)
    }

    /// Reserve `count` descriptors for one message, rejecting per-message or total overflow.
    pub fn reserve(&mut self, count: usize) -> Result<(), WaylandError> {
        if count > self.max_per_msg {
            return Err(WaylandError::FdBudgetExceeded {
                requested: count,
                limit: self.max_per_msg,
            });
        }
        let next = self
            .in_flight
            .checked_add(count)
            .ok_or(WaylandError::FdBudgetExceeded {
                requested: count,
                limit: self.max_in_flight,
            })?;
        if next > self.max_in_flight {
            return Err(WaylandError::FdBudgetExceeded {
                requested: count,
                limit: self.max_in_flight,
            });
        }
        self.in_flight = next;
        Ok(())
    }

    /// Release `count` descriptors back into the budget.
    pub fn release(&mut self, count: usize) -> Result<(), WaylandError> {
        if count > self.in_flight {
            return Err(WaylandError::FdUnderflow);
        }
        self.in_flight -= count;
        Ok(())
    }
}

impl Default for FdBudget {
    fn default() -> Self {
        Self::new(MAX_WL_FDS_PER_MSG, MAX_WL_FDS_PER_MSG * 4)
    }
}

/// Incremental bounded byte-stream accumulator extracting complete Wayland frames.
#[derive(Clone, Debug, Default)]
pub struct WlFrameStream {
    buf: Vec<u8>,
}

impl WlFrameStream {
    /// Construct an empty frame accumulator.
    #[must_use]
    pub fn new() -> Self {
        Self { buf: Vec::new() }
    }

    /// Append bytes from a stream socket, enforcing [`MAX_STREAM_BUFFER_BYTES`].
    pub fn push(&mut self, chunk: &[u8]) -> Result<(), WaylandError> {
        let next =
            self.buf
                .len()
                .checked_add(chunk.len())
                .ok_or(WaylandError::MessageTooLarge {
                    size: usize::MAX,
                    limit: MAX_STREAM_BUFFER_BYTES,
                })?;
        if next > MAX_STREAM_BUFFER_BYTES {
            return Err(WaylandError::MessageTooLarge {
                size: next,
                limit: MAX_STREAM_BUFFER_BYTES,
            });
        }
        self.buf.extend_from_slice(chunk);
        Ok(())
    }

    /// Extract the next complete framed message, or `Ok(None)` if incomplete.
    pub fn next_frame(&mut self) -> Result<Option<Vec<u8>>, WaylandError> {
        if self.buf.len() < WL_HEADER_BYTES {
            return Ok(None);
        }
        let header = WlHeader::decode(&self.buf[..WL_HEADER_BYTES])?;
        let msg_len = usize::from(header.size);
        if self.buf.len() < msg_len {
            return Ok(None);
        }
        let frame = self.buf.drain(..msg_len).collect();
        Ok(Some(frame))
    }

    /// Number of buffered unconsumed bytes.
    #[must_use]
    pub fn buffered_len(&self) -> usize {
        self.buf.len()
    }
}
