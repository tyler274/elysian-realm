//! PipeWire `protocol-native` 16-byte header codec and `SCM_RIGHTS` FD-slot accounting.

use alloc::vec::Vec;

/// Fixed byte width of a PipeWire `protocol-native` message header.
pub const PW_HEADER_BYTES: usize = 16;
/// Maximum permitted message body size in bytes (`1 MiB`).
pub const MAX_MSG_BYTES: u32 = 1_048_576;
/// Maximum permitted `SCM_RIGHTS` file descriptors per message.
pub const MAX_FDS_PER_MSG: u32 = 16;

/// Errors returned by header, FD-slot, SPA-Pod, and proxy validation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProtoError {
    /// Message header or body is truncated.
    Truncated,
    /// Message body exceeds [`MAX_MSG_BYTES`].
    MessageTooLarge,
    /// Attached FD count exceeds [`MAX_FDS_PER_MSG`].
    TooManyFds,
    /// Invalid FD descriptor (negative, duplicate, or missing slot).
    InvalidFd,
    /// FD slot table capacity exceeded.
    FdTableFull,
    /// SPA-Pod nesting depth exceeds [`crate::pod::MAX_POD_DEPTH`].
    PodDepthExceeded,
    /// Unknown or malformed SPA-Pod type tag.
    InvalidPodType,
    /// SPA-Pod string or body payload malformed or misaligned.
    MalformedPod,
    /// Proxy table full or duplicate proxy ID.
    ProxyTableError,
    /// Proxy ID not found in active table.
    UnknownProxy,
    /// Absorbing protocol latch is faulted.
    LatchFaulted,
    /// Checked arithmetic overflow.
    Overflow,
}

/// Decoded 16-byte PipeWire `protocol-native` message header.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PwHeader {
    /// Target proxy object ID (`0` = `Core`).
    pub id: u32,
    /// Interface method/event opcode (`8`-bit).
    pub opcode: u8,
    /// Body payload byte length (`0..=MAX_MSG_BYTES`, `24`-bit wire field).
    pub size: u32,
    /// Monotonic client/server sequence counter.
    pub seq: u32,
    /// Number of `SCM_RIGHTS` file descriptors attached (`0..=MAX_FDS_PER_MSG`).
    pub n_fds: u32,
}

/// Encodes a validated [`PwHeader`] into 16 little-endian bytes.
pub const fn encode_header(h: PwHeader) -> Result<[u8; PW_HEADER_BYTES], ProtoError> {
    if h.size > MAX_MSG_BYTES {
        return Err(ProtoError::MessageTooLarge);
    }
    if h.n_fds > MAX_FDS_PER_MSG {
        return Err(ProtoError::TooManyFds);
    }
    let word1 = ((h.opcode as u32) << 24) | (h.size & 0x00FF_FFFF);
    let b0 = h.id.to_le_bytes();
    let b1 = word1.to_le_bytes();
    let b2 = h.seq.to_le_bytes();
    let b3 = h.n_fds.to_le_bytes();
    Ok([
        b0[0], b0[1], b0[2], b0[3], b1[0], b1[1], b1[2], b1[3], b2[0], b2[1], b2[2], b2[3], b3[0],
        b3[1], b3[2], b3[3],
    ])
}

/// Decodes and validates a 16-byte PipeWire `protocol-native` message header.
pub const fn decode_header(bytes: &[u8]) -> Result<PwHeader, ProtoError> {
    if bytes.len() < PW_HEADER_BYTES {
        return Err(ProtoError::Truncated);
    }
    let id = u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
    let word1 = u32::from_le_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]);
    let seq = u32::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);
    let n_fds = u32::from_le_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]);
    let opcode = (word1 >> 24) as u8;
    let size = word1 & 0x00FF_FFFF;
    if size > MAX_MSG_BYTES {
        return Err(ProtoError::MessageTooLarge);
    }
    if n_fds > MAX_FDS_PER_MSG {
        return Err(ProtoError::TooManyFds);
    }
    Ok(PwHeader {
        id,
        opcode,
        size,
        seq,
        n_fds,
    })
}

/// Kind of shared kernel descriptor transferred via `SCM_RIGHTS`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FdKind {
    /// Anonymous shared-memory ring buffer (`memfd`).
    MemFd,
    /// Zero-copy GPU/media DMA buffer (`dmabuf`).
    DmaBuf,
    /// Lock-free wake signaling descriptor (`eventfd`).
    EventFd,
}

/// Single tracked descriptor entry in [`FdSlotTable`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FdSlot {
    /// Descriptor kind (`memfd`/`dmabuf`/`eventfd`).
    pub kind: FdKind,
    /// Non-negative descriptor identifier.
    pub fd: i32,
}

/// Bounded `SCM_RIGHTS` FD-slot table enforcing uniqueness and leak-free teardown.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct FdSlotTable {
    slots: Vec<FdSlot>,
}

impl FdSlotTable {
    /// Creates an empty descriptor slot table.
    #[must_use]
    pub const fn new() -> Self {
        Self { slots: Vec::new() }
    }

    /// Registers a non-negative, unique descriptor and returns its slot index.
    pub fn push(&mut self, kind: FdKind, fd: i32) -> Result<u32, ProtoError> {
        if fd < 0 {
            return Err(ProtoError::InvalidFd);
        }
        if self.slots.len() >= MAX_FDS_PER_MSG as usize {
            return Err(ProtoError::FdTableFull);
        }
        if self.slots.iter().any(|s| s.fd == fd) {
            return Err(ProtoError::InvalidFd);
        }
        let idx = self.slots.len() as u32;
        self.slots.push(FdSlot { kind, fd });
        Ok(idx)
    }

    /// Looks up a registered descriptor by slot index.
    #[must_use]
    pub fn get(&self, idx: u32) -> Option<FdSlot> {
        self.slots.get(idx as usize).copied()
    }

    /// Removes and returns a registered descriptor slot by index.
    pub fn take(&mut self, idx: u32) -> Result<FdSlot, ProtoError> {
        let pos = idx as usize;
        if pos >= self.slots.len() {
            return Err(ProtoError::InvalidFd);
        }
        Ok(self.slots.remove(pos))
    }

    /// Number of currently tracked descriptors.
    #[must_use]
    pub fn len(&self) -> usize {
        self.slots.len()
    }

    /// Returns `true` when all transferred descriptors have been consumed/closed.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.slots.is_empty()
    }
}
