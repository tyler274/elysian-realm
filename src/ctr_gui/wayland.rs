//! Minimal pure-Rust Wayland wire-format header and message codec (`wl_display`,
//! `wl_surface`, `wl_shm`, `xdg_toplevel`). Zero `libwayland-client` C dependency.

/// Fixed Wayland wire-message header size (`object_id: u32`, `size<<16 | opcode: u32`).
pub const WAYLAND_HEADER_LEN: usize = 8;

/// Well-known Wayland display singleton object ID.
pub const WL_DISPLAY_ID: u32 = 1;
/// `wl_display::get_registry` opcode.
pub const WL_DISPLAY_GET_REGISTRY: u16 = 1;
/// `wl_surface::attach` opcode.
pub const WL_SURFACE_ATTACH: u16 = 1;
/// `wl_surface::commit` opcode.
pub const WL_SURFACE_COMMIT: u16 = 6;
/// `wl_shm::format` ARGB8888 format code.
pub const WL_SHM_FORMAT_ARGB8888: u32 = 0;

/// Parsed 8-byte Wayland wire-message header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WaylandHeader {
    pub object_id: u32,
    pub opcode: u16,
    pub size: u16,
}

/// Errors produced when decoding Wayland wire-protocol headers or payloads.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WaylandCodecError {
    /// Fewer than 8 bytes available.
    Truncated,
    /// Declared size is smaller than the 8-byte header or not 4-byte aligned.
    InvalidSize,
}

/// Encodes a Wayland header into an 8-byte little-endian array.
#[inline]
pub const fn encode_header(
    header: WaylandHeader,
) -> Result<[u8; WAYLAND_HEADER_LEN], WaylandCodecError> {
    if header.size < WAYLAND_HEADER_LEN as u16 || (header.size & 3) != 0 {
        return Err(WaylandCodecError::InvalidSize);
    }
    let id = header.object_id.to_le_bytes();
    let word1 = ((header.size as u32) << 16) | (header.opcode as u32);
    let w1 = word1.to_le_bytes();
    Ok([id[0], id[1], id[2], id[3], w1[0], w1[1], w1[2], w1[3]])
}

/// Decodes an 8-byte little-endian Wayland wire header fail-closed.
#[inline]
pub const fn decode_header(bytes: &[u8]) -> Result<WaylandHeader, WaylandCodecError> {
    if bytes.len() < WAYLAND_HEADER_LEN {
        return Err(WaylandCodecError::Truncated);
    }
    let object_id = u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
    let word1 = u32::from_le_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]);
    let opcode = (word1 & 0xFFFF) as u16;
    let size = (word1 >> 16) as u16;
    if size < WAYLAND_HEADER_LEN as u16 || (size & 3) != 0 {
        return Err(WaylandCodecError::InvalidSize);
    }
    Ok(WaylandHeader {
        object_id,
        opcode,
        size,
    })
}

/// Encodes a `wl_display::get_registry(new_id)` request (12 bytes total).
pub fn encode_get_registry(new_registry_id: u32) -> [u8; 12] {
    let hdr = encode_header(WaylandHeader {
        object_id: WL_DISPLAY_ID,
        opcode: WL_DISPLAY_GET_REGISTRY,
        size: 12,
    })
    .expect("valid 12B header");
    let id = new_registry_id.to_le_bytes();
    let mut out = [0u8; 12];
    out[..8].copy_from_slice(&hdr);
    out[8..12].copy_from_slice(&id);
    out
}

/// Encodes a `wl_surface::commit()` request (8 bytes total).
pub fn encode_surface_commit(surface_id: u32) -> [u8; WAYLAND_HEADER_LEN] {
    encode_header(WaylandHeader {
        object_id: surface_id,
        opcode: WL_SURFACE_COMMIT,
        size: WAYLAND_HEADER_LEN as u16,
    })
    .expect("valid 8B header")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wayland_header_roundtrip_and_invalid_sizes() {
        let req = encode_get_registry(2);
        let hdr = decode_header(&req).expect("decode 12B");
        assert_eq!(hdr.object_id, WL_DISPLAY_ID);
        assert_eq!(hdr.opcode, WL_DISPLAY_GET_REGISTRY);
        assert_eq!(hdr.size, 12);

        let commit = encode_surface_commit(7);
        let ch = decode_header(&commit).expect("decode 8B");
        assert_eq!(ch.object_id, 7);
        assert_eq!(ch.opcode, WL_SURFACE_COMMIT);
        assert_eq!(ch.size, 8);

        assert_eq!(decode_header(&[0u8; 4]), Err(WaylandCodecError::Truncated));
        assert_eq!(
            encode_header(WaylandHeader {
                object_id: 1,
                opcode: 0,
                size: 4
            }),
            Err(WaylandCodecError::InvalidSize)
        );
        assert_eq!(
            encode_header(WaylandHeader {
                object_id: 1,
                opcode: 0,
                size: 10
            }),
            Err(WaylandCodecError::InvalidSize)
        );
    }
}
