//! PulseAudio native protocol packet descriptor framing.

/// Size in bytes of the fixed PulseAudio native protocol descriptor header.
pub const PA_NATIVE_DESCRIPTOR_BYTES: usize = 20;

/// Maximum accepted PulseAudio native packet payload size in bytes (16 MiB).
pub const PA_MAX_FRAME_BYTES: u32 = 16 * 1024 * 1024;

/// Control-channel sentinel used for tagstruct command packets.
pub const PA_DEFAULT_CHANNEL: u32 = 0xFFFF_FFFF;

/// Errors returned by PulseAudio native framing, tagstruct, and dispatch paths.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PulseError {
    /// Input buffer is shorter than required.
    Truncated,
    /// Output buffer cannot fit the encoded data.
    BufferTooSmall,
    /// Packet payload length is zero or exceeds [`PA_MAX_FRAME_BYTES`].
    InvalidLength,
    /// Encountered an unknown or unexpected tag byte.
    InvalidTag,
    /// String payload contained an embedded NUL byte or invalid UTF-8.
    InvalidString,
    /// Tagstruct payload exceeded [`crate::PA_MAX_TAGSTRUCT_BYTES`].
    TagstructTooLarge,
    /// Command opcode is unsupported or malformed.
    UnsupportedCommand,
    /// Bounded stream, sink, or source table is full.
    CapacityExceeded,
    /// Referenced stream, sink, or source identifier was not found.
    NotFound,
    /// Volume exceeds [`crate::PA_MAX_VOLUME`].
    VolumeOutOfRange,
    /// Client attempted an operation before completing authentication.
    Unauthenticated,
}

/// Fixed 20-byte big-endian descriptor preceding every native protocol frame.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FrameHeader {
    /// Payload length in bytes (`1..=PA_MAX_FRAME_BYTES`).
    pub length: u32,
    /// Channel index (`PA_DEFAULT_CHANNEL` for command tagstructs).
    pub channel: u32,
    /// High 32 bits of stream byte offset.
    pub offset_hi: u32,
    /// Low 32 bits of stream byte offset.
    pub offset_lo: u32,
    /// Packet flags word (seek mode / memblock flags).
    pub flags: u32,
}

/// Encodes `header` into a 20-byte big-endian descriptor slice.
pub fn encode_frame_header(header: &FrameHeader, out: &mut [u8]) -> Result<usize, PulseError> {
    if header.length == 0 || header.length > PA_MAX_FRAME_BYTES {
        return Err(PulseError::InvalidLength);
    }
    if out.len() < PA_NATIVE_DESCRIPTOR_BYTES {
        return Err(PulseError::BufferTooSmall);
    }
    out[0..4].copy_from_slice(&header.length.to_be_bytes());
    out[4..8].copy_from_slice(&header.channel.to_be_bytes());
    out[8..12].copy_from_slice(&header.offset_hi.to_be_bytes());
    out[12..16].copy_from_slice(&header.offset_lo.to_be_bytes());
    out[16..20].copy_from_slice(&header.flags.to_be_bytes());
    Ok(PA_NATIVE_DESCRIPTOR_BYTES)
}

/// Decodes a 20-byte big-endian descriptor slice into a validated [`FrameHeader`].
pub fn decode_frame_header(src: &[u8]) -> Result<FrameHeader, PulseError> {
    if src.len() < PA_NATIVE_DESCRIPTOR_BYTES {
        return Err(PulseError::Truncated);
    }
    let length = u32::from_be_bytes([src[0], src[1], src[2], src[3]]);
    if length == 0 || length > PA_MAX_FRAME_BYTES {
        return Err(PulseError::InvalidLength);
    }
    Ok(FrameHeader {
        length,
        channel: u32::from_be_bytes([src[4], src[5], src[6], src[7]]),
        offset_hi: u32::from_be_bytes([src[8], src[9], src[10], src[11]]),
        offset_lo: u32::from_be_bytes([src[12], src[13], src[14], src[15]]),
        flags: u32::from_be_bytes([src[16], src[17], src[18], src[19]]),
    })
}

#[cfg(all(test, not(loom)))]
mod tests {
    use super::*;

    #[test]
    fn frame_header_roundtrip_and_rejects_bad_lengths() {
        let hdr = FrameHeader {
            length: 128,
            channel: PA_DEFAULT_CHANNEL,
            offset_hi: 0,
            offset_lo: 64,
            flags: 0x01,
        };
        let mut buf = [0u8; PA_NATIVE_DESCRIPTOR_BYTES];
        assert_eq!(encode_frame_header(&hdr, &mut buf), Ok(20));
        assert_eq!(decode_frame_header(&buf), Ok(hdr));
        assert_eq!(decode_frame_header(&buf[..19]), Err(PulseError::Truncated));

        let mut bad = hdr;
        bad.length = 0;
        assert_eq!(
            encode_frame_header(&bad, &mut buf),
            Err(PulseError::InvalidLength)
        );
        bad.length = PA_MAX_FRAME_BYTES + 1;
        assert_eq!(
            encode_frame_header(&bad, &mut buf),
            Err(PulseError::InvalidLength)
        );
    }
}
