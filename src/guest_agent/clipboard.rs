//! SPICE vdagent, QEMU Guest Agent (QGA), and Wayland clipboard framing codec.

use super::policy::{
    ClipboardMime, MAX_CLIPBOARD_BYTES, PolicyError, TransferFlow, VmClipboardPolicy,
};

/// Wire magic identifying an Elysia guest clipboard envelope.
pub const CLIPBOARD_ENVELOPE_MAGIC: [u8; 4] = *b"ELCB";
/// Current clipboard envelope wire version.
pub const CLIPBOARD_ENVELOPE_VERSION: u8 = 1;
/// Encoded header length: magic(4) + version(1) + backend(1) + mime(1) + flow(1) + seq(8) + len(4).
pub const CLIPBOARD_HEADER_SIZE: usize = 20;

/// Clipboard backend transport.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum ClipboardBackend {
    /// SPICE `vdagent` clipboard channel.
    SpiceVdagent = 1,
    /// QEMU Guest Agent (`org.qemu.guest_agent.0`) command channel.
    QemuGuestAgent = 2,
    /// Wayland `wl-copy` / `wl-paste` data-control protocol.
    WaylandDataControl = 3,
}

impl ClipboardBackend {
    /// Decode from wire discriminant.
    #[inline]
    pub const fn from_u8(v: u8) -> Option<Self> {
        match v {
            1 => Some(Self::SpiceVdagent),
            2 => Some(Self::QemuGuestAgent),
            3 => Some(Self::WaylandDataControl),
            _ => None,
        }
    }
}

/// Wire framing errors for clipboard envelopes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClipboardError {
    /// Input buffer is shorter than the header or declared payload length.
    Truncated,
    /// Magic prefix does not match [`CLIPBOARD_ENVELOPE_MAGIC`].
    InvalidMagic,
    /// Unsupported wire protocol version.
    UnsupportedVersion,
    /// Unknown backend, MIME, or direction code.
    InvalidField,
    /// Declared payload exceeds [`MAX_CLIPBOARD_BYTES`].
    PayloadTooLarge,
    /// Policy denied the transfer.
    Policy(PolicyError),
}

/// Normalized clipboard transfer envelope shared across SPICE, QGA, and Wayland.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClipboardEnvelope {
    /// Source/target transport backend.
    pub backend: ClipboardBackend,
    /// MIME type of `payload`.
    pub mime: ClipboardMime,
    /// Transfer direction.
    pub flow: TransferFlow,
    /// Monotonic clipboard generation sequence number.
    pub sequence: u64,
    /// Raw clipboard payload bytes.
    pub payload: Vec<u8>,
}

impl ClipboardEnvelope {
    /// Encode the envelope into a length-prefixed little-endian byte vector.
    pub fn encode(&self) -> Result<Vec<u8>, ClipboardError> {
        if self.payload.len() > MAX_CLIPBOARD_BYTES {
            return Err(ClipboardError::PayloadTooLarge);
        }
        let len_u32 =
            u32::try_from(self.payload.len()).map_err(|_| ClipboardError::PayloadTooLarge)?;
        let mut out = Vec::with_capacity(CLIPBOARD_HEADER_SIZE + self.payload.len());
        out.extend_from_slice(&CLIPBOARD_ENVELOPE_MAGIC);
        out.push(CLIPBOARD_ENVELOPE_VERSION);
        out.push(self.backend as u8);
        out.push(self.mime as u8);
        out.push(match self.flow {
            TransferFlow::HostToGuest => 1,
            TransferFlow::GuestToHost => 2,
        });
        out.extend_from_slice(&self.sequence.to_le_bytes());
        out.extend_from_slice(&len_u32.to_le_bytes());
        out.extend_from_slice(&self.payload);
        Ok(out)
    }

    /// Decode and strictly validate a wire clipboard envelope.
    pub fn decode(bytes: &[u8]) -> Result<Self, ClipboardError> {
        if bytes.len() < CLIPBOARD_HEADER_SIZE {
            return Err(ClipboardError::Truncated);
        }
        if bytes[0..4] != CLIPBOARD_ENVELOPE_MAGIC {
            return Err(ClipboardError::InvalidMagic);
        }
        if bytes[4] != CLIPBOARD_ENVELOPE_VERSION {
            return Err(ClipboardError::UnsupportedVersion);
        }
        let backend = ClipboardBackend::from_u8(bytes[5]).ok_or(ClipboardError::InvalidField)?;
        let mime = ClipboardMime::from_u8(bytes[6]).ok_or(ClipboardError::InvalidField)?;
        let flow = match bytes[7] {
            1 => TransferFlow::HostToGuest,
            2 => TransferFlow::GuestToHost,
            _ => return Err(ClipboardError::InvalidField),
        };
        let sequence = u64::from_le_bytes([
            bytes[8], bytes[9], bytes[10], bytes[11], bytes[12], bytes[13], bytes[14], bytes[15],
        ]);
        let payload_len = u32::from_le_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]) as usize;
        if payload_len > MAX_CLIPBOARD_BYTES {
            return Err(ClipboardError::PayloadTooLarge);
        }
        let total = CLIPBOARD_HEADER_SIZE
            .checked_add(payload_len)
            .ok_or(ClipboardError::PayloadTooLarge)?;
        let payload = bytes
            .get(CLIPBOARD_HEADER_SIZE..total)
            .ok_or(ClipboardError::Truncated)?
            .to_vec();
        Ok(Self {
            backend,
            mime,
            flow,
            sequence,
            payload,
        })
    }
}

/// Validate `env` against `policy` and re-tag it for `target_backend`.
pub fn bridge_clipboard(
    policy: &VmClipboardPolicy,
    env: &ClipboardEnvelope,
    target_backend: ClipboardBackend,
) -> Result<ClipboardEnvelope, ClipboardError> {
    policy
        .check_transfer(env.flow, env.mime, env.payload.len())
        .map_err(ClipboardError::Policy)?;
    Ok(ClipboardEnvelope {
        backend: target_backend,
        mime: env.mime,
        flow: env.flow,
        sequence: env.sequence,
        payload: env.payload.clone(),
    })
}
