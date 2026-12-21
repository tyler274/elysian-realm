//! Pure-Rust Wayland wire-format codec (`wl_display`, `wl_registry`,
//! `wl_compositor`, `wl_shm`, `wl_surface`, `xdg_shell`, `wl_seat`,
//! `wl_pointer`, `wl_keyboard`). Zero `libwayland-client` C dependency.

use crate::ctr::state::CtrKey;

/// Fixed Wayland wire-message header size (`object_id: u32`, `size<<16 | opcode: u32`).
pub const WAYLAND_HEADER_LEN: usize = 8;

/// Well-known Wayland display singleton object ID.
pub const WL_DISPLAY_ID: u32 = 1;
/// `wl_display::get_registry` opcode.
pub const WL_DISPLAY_GET_REGISTRY: u16 = 1;

/// `wl_registry::bind` request opcode.
pub const WL_REGISTRY_BIND: u16 = 0;
/// `wl_registry::global` event opcode.
pub const WL_REGISTRY_EVENT_GLOBAL: u16 = 0;

/// `wl_compositor::create_surface` request opcode.
pub const WL_COMPOSITOR_CREATE_SURFACE: u16 = 0;

/// `wl_shm::create_pool` request opcode.
pub const WL_SHM_CREATE_POOL: u16 = 0;
/// `wl_shm::format` ARGB8888 format code.
pub const WL_SHM_FORMAT_ARGB8888: u32 = 0;
/// `wl_shm_pool::create_buffer` request opcode.
pub const WL_SHM_POOL_CREATE_BUFFER: u16 = 0;
/// `wl_shm_pool::destroy` request opcode.
pub const WL_SHM_POOL_DESTROY: u16 = 1;
/// `wl_buffer::release` event opcode.
pub const WL_BUFFER_EVENT_RELEASE: u16 = 0;

/// `wl_surface::attach` request opcode.
pub const WL_SURFACE_ATTACH: u16 = 1;
/// `wl_surface::commit` request opcode.
pub const WL_SURFACE_COMMIT: u16 = 6;
/// `wl_surface::damage_buffer` request opcode.
pub const WL_SURFACE_DAMAGE_BUFFER: u16 = 9;

/// `xdg_wm_base::get_xdg_surface` request opcode.
pub const XDG_WM_BASE_GET_XDG_SURFACE: u16 = 2;
/// `xdg_wm_base::pong` request opcode.
pub const XDG_WM_BASE_PONG: u16 = 3;
/// `xdg_wm_base::ping` event opcode.
pub const XDG_WM_BASE_EVENT_PING: u16 = 0;

/// `xdg_surface::get_toplevel` request opcode.
pub const XDG_SURFACE_GET_TOPLEVEL: u16 = 1;
/// `xdg_surface::ack_configure` request opcode.
pub const XDG_SURFACE_ACK_CONFIGURE: u16 = 4;
/// `xdg_surface::configure` event opcode.
pub const XDG_SURFACE_EVENT_CONFIGURE: u16 = 0;

/// `xdg_toplevel::set_title` request opcode.
pub const XDG_TOPLEVEL_SET_TITLE: u16 = 2;
/// `xdg_toplevel::configure` event opcode.
pub const XDG_TOPLEVEL_EVENT_CONFIGURE: u16 = 0;
/// `xdg_toplevel::close` event opcode.
pub const XDG_TOPLEVEL_EVENT_CLOSE: u16 = 1;

/// `wl_seat::get_pointer` request opcode.
pub const WL_SEAT_GET_POINTER: u16 = 0;
/// `wl_seat::get_keyboard` request opcode.
pub const WL_SEAT_GET_KEYBOARD: u16 = 1;
/// `wl_seat::capabilities` event opcode.
pub const WL_SEAT_EVENT_CAPABILITIES: u16 = 0;
/// `wl_seat` capability bit: pointer.
pub const WL_SEAT_CAP_POINTER: u32 = 1;
/// `wl_seat` capability bit: keyboard.
pub const WL_SEAT_CAP_KEYBOARD: u32 = 2;

/// `wl_pointer::motion` event opcode.
pub const WL_POINTER_EVENT_MOTION: u16 = 2;
/// `wl_pointer::button` event opcode.
pub const WL_POINTER_EVENT_BUTTON: u16 = 3;
/// Linux `evdev` `BTN_LEFT`.
pub const BTN_LEFT: u32 = 0x110;
/// `wl_pointer::button_state::pressed`.
pub const WL_POINTER_BUTTON_PRESSED: u32 = 1;

/// `wl_keyboard::key` event opcode.
pub const WL_KEYBOARD_EVENT_KEY: u16 = 3;
/// `wl_keyboard::key_state::pressed`.
pub const WL_KEYBOARD_KEY_PRESSED: u32 = 1;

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
    /// Fewer than 8 bytes (or declared length) available.
    Truncated,
    /// Declared size is smaller than the 8-byte header, exceeds `u16::MAX`, or is not 4-byte aligned.
    InvalidSize,
    /// Encoded string is missing its trailing NUL byte or contains invalid UTF-8.
    InvalidString,
}

/// Converts a Wayland `wl_fixed_t` (signed 24.8 fixed-point) coordinate to a clamped logical `u32`.
#[inline]
pub const fn wl_fixed_to_u32(fixed: i32) -> u32 {
    if fixed <= 0 { 0 } else { (fixed >> 8) as u32 }
}

/// Maps a Linux `evdev` key code received from `wl_keyboard::key` to [`CtrKey`].
#[inline]
pub const fn map_evdev_key_to_ctr(key: u32) -> Option<CtrKey> {
    match key {
        1 => Some(CtrKey::Esc),
        2 => Some(CtrKey::Char('1')),
        3 => Some(CtrKey::Char('2')),
        4 => Some(CtrKey::Char('3')),
        5 => Some(CtrKey::Char('4')),
        15 => Some(CtrKey::Tab),
        16 => Some(CtrKey::Char('q')),
        21 => Some(CtrKey::Char('y')),
        28 => Some(CtrKey::Enter),
        31 => Some(CtrKey::Char('s')),
        32 => Some(CtrKey::Char('d')),
        35 => Some(CtrKey::Char('h')),
        36 => Some(CtrKey::Char('j')),
        37 => Some(CtrKey::Char('k')),
        38 => Some(CtrKey::Char('l')),
        49 => Some(CtrKey::Char('n')),
        103 => Some(CtrKey::Up),
        108 => Some(CtrKey::Down),
        111 => Some(CtrKey::Delete),
        _ => None,
    }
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

/// Encodes a Wayland wire message (`header + 4-byte-aligned payload`).
pub fn encode_message(
    object_id: u32,
    opcode: u16,
    payload: &[u8],
) -> Result<Vec<u8>, WaylandCodecError> {
    if (payload.len() & 3) != 0 {
        return Err(WaylandCodecError::InvalidSize);
    }
    let total = WAYLAND_HEADER_LEN
        .checked_add(payload.len())
        .ok_or(WaylandCodecError::InvalidSize)?;
    let size = u16::try_from(total).map_err(|_| WaylandCodecError::InvalidSize)?;
    let hdr = encode_header(WaylandHeader {
        object_id,
        opcode,
        size,
    })?;
    let mut out = Vec::with_capacity(total);
    out.extend_from_slice(&hdr);
    out.extend_from_slice(payload);
    Ok(out)
}

/// A single decoded Wayland message referencing its original slice.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DecodedMessage<'a> {
    pub header: WaylandHeader,
    pub payload: &'a [u8],
    pub consumed: usize,
}

/// Reads the next complete message from `bytes`, returning `Ok(None)` if incomplete.
pub fn decode_next_message(bytes: &[u8]) -> Result<Option<DecodedMessage<'_>>, WaylandCodecError> {
    if bytes.len() < WAYLAND_HEADER_LEN {
        return Ok(None);
    }
    let header = decode_header(bytes)?;
    let total = header.size as usize;
    if bytes.len() < total {
        return Ok(None);
    }
    Ok(Some(DecodedMessage {
        header,
        payload: &bytes[WAYLAND_HEADER_LEN..total],
        consumed: total,
    }))
}

/// Encodes a Wayland wire string (`u32 len_incl_nul`, UTF-8 bytes, NUL, 0-pad to 4B).
pub fn encode_wl_string(s: &str, out: &mut Vec<u8>) -> Result<(), WaylandCodecError> {
    let raw = s.as_bytes();
    let len_with_nul = raw
        .len()
        .checked_add(1)
        .ok_or(WaylandCodecError::InvalidSize)?;
    let len_u32 = u32::try_from(len_with_nul).map_err(|_| WaylandCodecError::InvalidSize)?;
    out.extend_from_slice(&len_u32.to_le_bytes());
    out.extend_from_slice(raw);
    out.push(0);
    let pad = (4 - (len_with_nul & 3)) & 3;
    out.resize(out.len() + pad, 0);
    Ok(())
}

/// Decodes a Wayland wire string from `bytes`, returning `(string, consumed_bytes)`.
pub fn decode_wl_string(bytes: &[u8]) -> Result<(&str, usize), WaylandCodecError> {
    if bytes.len() < 4 {
        return Err(WaylandCodecError::Truncated);
    }
    let len_with_nul = u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]) as usize;
    if len_with_nul == 0 {
        return Err(WaylandCodecError::InvalidString);
    }
    let padded = (len_with_nul + 3) & !3;
    let total = 4usize
        .checked_add(padded)
        .ok_or(WaylandCodecError::InvalidSize)?;
    if bytes.len() < total {
        return Err(WaylandCodecError::Truncated);
    }
    let str_end = 4 + len_with_nul - 1;
    if bytes[str_end] != 0 {
        return Err(WaylandCodecError::InvalidString);
    }
    let s =
        core::str::from_utf8(&bytes[4..str_end]).map_err(|_| WaylandCodecError::InvalidString)?;
    Ok((s, total))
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

/// Encodes `wl_registry::bind(name, interface, version, new_id)`.
pub fn encode_registry_bind(
    registry_id: u32,
    name: u32,
    interface: &str,
    version: u32,
    new_id: u32,
) -> Result<Vec<u8>, WaylandCodecError> {
    let mut p = Vec::new();
    p.extend_from_slice(&name.to_le_bytes());
    encode_wl_string(interface, &mut p)?;
    p.extend_from_slice(&version.to_le_bytes());
    p.extend_from_slice(&new_id.to_le_bytes());
    encode_message(registry_id, WL_REGISTRY_BIND, &p)
}

/// Encodes `wl_compositor::create_surface(new_id)`.
pub fn encode_create_surface(compositor_id: u32, surface_id: u32) -> Vec<u8> {
    encode_message(
        compositor_id,
        WL_COMPOSITOR_CREATE_SURFACE,
        &surface_id.to_le_bytes(),
    )
    .expect("valid create_surface")
}

/// Encodes `xdg_wm_base::get_xdg_surface(new_id, surface_id)`.
pub fn encode_get_xdg_surface(wm_base_id: u32, xdg_surface_id: u32, surface_id: u32) -> Vec<u8> {
    let mut p = [0u8; 8];
    p[0..4].copy_from_slice(&xdg_surface_id.to_le_bytes());
    p[4..8].copy_from_slice(&surface_id.to_le_bytes());
    encode_message(wm_base_id, XDG_WM_BASE_GET_XDG_SURFACE, &p).expect("valid get_xdg_surface")
}

/// Encodes `xdg_surface::get_toplevel(new_id)`.
pub fn encode_get_toplevel(xdg_surface_id: u32, toplevel_id: u32) -> Vec<u8> {
    encode_message(
        xdg_surface_id,
        XDG_SURFACE_GET_TOPLEVEL,
        &toplevel_id.to_le_bytes(),
    )
    .expect("valid get_toplevel")
}

/// Encodes `xdg_toplevel::set_title(title)`.
pub fn encode_set_title(toplevel_id: u32, title: &str) -> Result<Vec<u8>, WaylandCodecError> {
    let mut p = Vec::new();
    encode_wl_string(title, &mut p)?;
    encode_message(toplevel_id, XDG_TOPLEVEL_SET_TITLE, &p)
}

/// Encodes `xdg_surface::ack_configure(serial)`.
pub fn encode_ack_configure(xdg_surface_id: u32, serial: u32) -> Vec<u8> {
    encode_message(
        xdg_surface_id,
        XDG_SURFACE_ACK_CONFIGURE,
        &serial.to_le_bytes(),
    )
    .expect("valid ack_configure")
}

/// Encodes `xdg_wm_base::pong(serial)`.
pub fn encode_pong(wm_base_id: u32, serial: u32) -> Vec<u8> {
    encode_message(wm_base_id, XDG_WM_BASE_PONG, &serial.to_le_bytes()).expect("valid pong")
}

/// Encodes `wl_seat::get_pointer(new_id)`.
pub fn encode_get_pointer(seat_id: u32, pointer_id: u32) -> Vec<u8> {
    encode_message(seat_id, WL_SEAT_GET_POINTER, &pointer_id.to_le_bytes())
        .expect("valid get_pointer")
}

/// Encodes `wl_seat::get_keyboard(new_id)`.
pub fn encode_get_keyboard(seat_id: u32, keyboard_id: u32) -> Vec<u8> {
    encode_message(seat_id, WL_SEAT_GET_KEYBOARD, &keyboard_id.to_le_bytes())
        .expect("valid get_keyboard")
}

/// Encodes `wl_shm::create_pool(new_id, size)` (FD accompanies via `SCM_RIGHTS` on live sockets).
pub fn encode_create_pool(shm_id: u32, pool_id: u32, byte_size: i32) -> Vec<u8> {
    let mut p = [0u8; 8];
    p[0..4].copy_from_slice(&pool_id.to_le_bytes());
    p[4..8].copy_from_slice(&byte_size.to_le_bytes());
    encode_message(shm_id, WL_SHM_CREATE_POOL, &p).expect("valid create_pool")
}

/// Encodes `wl_shm_pool::create_buffer(id, offset, width, height, stride, format)`.
pub fn encode_create_buffer(
    pool_id: u32,
    buffer_id: u32,
    width: i32,
    height: i32,
    stride: i32,
    format: u32,
) -> Vec<u8> {
    let mut p = [0u8; 24];
    p[0..4].copy_from_slice(&buffer_id.to_le_bytes());
    p[4..8].copy_from_slice(&0i32.to_le_bytes());
    p[8..12].copy_from_slice(&width.to_le_bytes());
    p[12..16].copy_from_slice(&height.to_le_bytes());
    p[16..20].copy_from_slice(&stride.to_le_bytes());
    p[20..24].copy_from_slice(&format.to_le_bytes());
    encode_message(pool_id, WL_SHM_POOL_CREATE_BUFFER, &p).expect("valid create_buffer")
}

/// Encodes `wl_surface::attach(buffer_id, x, y)`.
pub fn encode_surface_attach(surface_id: u32, buffer_id: u32, x: i32, y: i32) -> Vec<u8> {
    let mut p = [0u8; 12];
    p[0..4].copy_from_slice(&buffer_id.to_le_bytes());
    p[4..8].copy_from_slice(&x.to_le_bytes());
    p[8..12].copy_from_slice(&y.to_le_bytes());
    encode_message(surface_id, WL_SURFACE_ATTACH, &p).expect("valid attach")
}

/// Encodes `wl_surface::damage_buffer(x, y, width, height)`.
pub fn encode_surface_damage_buffer(
    surface_id: u32,
    x: i32,
    y: i32,
    width: i32,
    height: i32,
) -> Vec<u8> {
    let mut p = [0u8; 16];
    p[0..4].copy_from_slice(&x.to_le_bytes());
    p[4..8].copy_from_slice(&y.to_le_bytes());
    p[8..12].copy_from_slice(&width.to_le_bytes());
    p[12..16].copy_from_slice(&height.to_le_bytes());
    encode_message(surface_id, WL_SURFACE_DAMAGE_BUFFER, &p).expect("valid damage_buffer")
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

    #[test]
    fn wl_string_and_fixed_roundtrip() {
        let mut buf = Vec::new();
        encode_wl_string("Elysia Container Console", &mut buf).unwrap();
        assert_eq!(buf.len() % 4, 0);
        let (s, consumed) = decode_wl_string(&buf).unwrap();
        assert_eq!(s, "Elysia Container Console");
        assert_eq!(consumed, buf.len());
        assert_eq!(
            decode_wl_string(&[0, 0, 0, 0]),
            Err(WaylandCodecError::InvalidString)
        );
        assert_eq!(wl_fixed_to_u32(250 << 8), 250);
        assert_eq!(wl_fixed_to_u32(-1024), 0);
        assert_eq!(map_evdev_key_to_ctr(15), Some(CtrKey::Tab));
        assert_eq!(map_evdev_key_to_ctr(16), Some(CtrKey::Char('q')));
        assert_eq!(map_evdev_key_to_ctr(9999), None);
    }
}
