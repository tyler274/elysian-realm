//! Pure-Rust live Wayland Unix-socket client transport (`wl_display`, `wl_registry`,
//! `wl_compositor`, `wl_shm`, `xdg_shell`, `wl_seat`, `wl_pointer`, `wl_keyboard`).
//!
//! Zero C `libwayland-client` dependency; inherits crate-level `#![forbid(unsafe_code)]`.

use crate::ctr::state::CtrState;
use crate::ctr_gui::scene::GuiConfig;
use crate::ctr_gui::wayland::{
    BTN_LEFT, WL_BUFFER_EVENT_RELEASE, WL_KEYBOARD_EVENT_KEY, WL_KEYBOARD_KEY_PRESSED,
    WL_POINTER_BUTTON_PRESSED, WL_POINTER_EVENT_BUTTON, WL_POINTER_EVENT_MOTION,
    WL_REGISTRY_EVENT_GLOBAL, WL_SEAT_CAP_KEYBOARD, WL_SEAT_CAP_POINTER,
    WL_SEAT_EVENT_CAPABILITIES, WL_SHM_FORMAT_ARGB8888, WaylandCodecError, WaylandHeader,
    XDG_SURFACE_EVENT_CONFIGURE, XDG_TOPLEVEL_EVENT_CLOSE, XDG_TOPLEVEL_EVENT_CONFIGURE,
    XDG_WM_BASE_EVENT_PING, decode_next_message, decode_wl_string, encode_ack_configure,
    encode_create_buffer, encode_create_pool, encode_create_surface, encode_get_keyboard,
    encode_get_pointer, encode_get_registry, encode_get_toplevel, encode_get_xdg_surface,
    encode_pong, encode_registry_bind, encode_set_title, encode_surface_attach,
    encode_surface_commit, encode_surface_damage_buffer, map_evdev_key_to_ctr, wl_fixed_to_u32,
};
use crate::ctr_gui::{WaylandEndpoint, handle_pointer_click, render_headless};
use std::io::{self, Read, Write};
use std::os::unix::net::UnixStream;

/// Deterministic client-allocated Wayland object IDs.
pub const OBJ_REGISTRY: u32 = 2;
pub const OBJ_COMPOSITOR: u32 = 3;
pub const OBJ_SHM: u32 = 4;
pub const OBJ_XDG_WM_BASE: u32 = 5;
pub const OBJ_SEAT: u32 = 6;
pub const OBJ_SURFACE: u32 = 7;
pub const OBJ_XDG_SURFACE: u32 = 8;
pub const OBJ_XDG_TOPLEVEL: u32 = 9;
pub const OBJ_POINTER: u32 = 10;
pub const OBJ_KEYBOARD: u32 = 11;
pub const OBJ_SHM_POOL: u32 = 12;
pub const OBJ_BUFFER_FIRST: u32 = 13;

/// Tracks bound Wayland globals, surface readiness, input coordinates, and frame digests.
#[derive(Debug, Clone, Default)]
pub struct ClientSession {
    pub compositor_bound: bool,
    pub shm_bound: bool,
    pub wm_base_bound: bool,
    pub seat_bound: bool,
    pub toplevel_created: bool,
    pub pointer_bound: bool,
    pub keyboard_bound: bool,
    pub pool_created: bool,
    pub configured: bool,
    pub pointer_x: u32,
    pub pointer_y: u32,
    pub next_buffer_id: u32,
    pub frames_committed: u64,
    pub buffers_released: u64,
    pub last_configure_serial: Option<u32>,
    pub last_ping_serial: Option<u32>,
    pub last_framebuffer_digest: Option<u64>,
    pub pool_bytes: i32,
}

impl ClientSession {
    pub fn new() -> Self {
        Self {
            next_buffer_id: OBJ_BUFFER_FIRST,
            ..Self::default()
        }
    }

    pub const fn can_create_toplevel(&self) -> bool {
        self.compositor_bound && self.wm_base_bound && !self.toplevel_created
    }
}

/// Live Wayland protocol client over any `Read + Write` stream (e.g. `UnixStream`).
pub struct WaylandClient<S: Read + Write> {
    stream: S,
    rx_buf: Vec<u8>,
    pub session: ClientSession,
}

impl<S: Read + Write> WaylandClient<S> {
    pub fn new(stream: S) -> Self {
        Self {
            stream,
            rx_buf: Vec::new(),
            session: ClientSession::new(),
        }
    }

    fn send(&mut self, bytes: &[u8]) -> Result<(), String> {
        self.stream
            .write_all(bytes)
            .map_err(|e| format!("wayland write: {e}"))?;
        self.stream
            .flush()
            .map_err(|e| format!("wayland flush: {e}"))
    }

    /// Sends the initial `wl_display::get_registry(2)` request.
    pub fn start_handshake(&mut self) -> Result<(), String> {
        let req = encode_get_registry(OBJ_REGISTRY);
        self.send(&req)
    }

    /// Creates the `wl_surface`, `xdg_surface`, and `xdg_toplevel` once both globals are bound.
    fn maybe_create_toplevel(&mut self) -> Result<(), String> {
        if !self.session.can_create_toplevel() {
            return Ok(());
        }
        self.send(&encode_create_surface(OBJ_COMPOSITOR, OBJ_SURFACE))?;
        self.send(&encode_get_xdg_surface(
            OBJ_XDG_WM_BASE,
            OBJ_XDG_SURFACE,
            OBJ_SURFACE,
        ))?;
        self.send(&encode_get_toplevel(OBJ_XDG_SURFACE, OBJ_XDG_TOPLEVEL))?;
        let title_msg = encode_set_title(OBJ_XDG_TOPLEVEL, "Elysia Container Console")
            .map_err(|e| format!("encode set_title: {e:?}"))?;
        self.send(&title_msg)?;
        self.send(&encode_surface_commit(OBJ_SURFACE))?;
        self.session.toplevel_created = true;
        Ok(())
    }

    /// Renders `state` into an `ARGB8888` framebuffer and submits `wl_shm` + `wl_surface` requests.
    pub fn present_frame(
        &mut self,
        state: &CtrState,
        cfg: &GuiConfig,
        high_contrast: bool,
    ) -> Result<u64, String> {
        if !self.session.shm_bound || !self.session.toplevel_created {
            return Err("cannot present frame before wl_shm and xdg_toplevel are ready".into());
        }
        let (_frame, fb) = render_headless(state, cfg, high_contrast);
        let digest = fb.fnv1a_digest();
        let stride = i32::try_from(fb.width.saturating_mul(4))
            .map_err(|_| "framebuffer stride overflow".to_string())?;
        let byte_size = stride
            .checked_mul(i32::try_from(fb.height).map_err(|_| "framebuffer height overflow")?)
            .ok_or_else(|| "framebuffer size overflow".to_string())?;

        if !self.session.pool_created || byte_size > self.session.pool_bytes {
            self.send(&encode_create_pool(OBJ_SHM, OBJ_SHM_POOL, byte_size))?;
            self.session.pool_created = true;
            self.session.pool_bytes = byte_size;
        }

        let buf_id = self.session.next_buffer_id;
        self.session.next_buffer_id = self.session.next_buffer_id.saturating_add(1);
        self.send(&encode_create_buffer(
            OBJ_SHM_POOL,
            buf_id,
            fb.width as i32,
            fb.height as i32,
            stride,
            WL_SHM_FORMAT_ARGB8888,
        ))?;
        self.send(&encode_surface_attach(OBJ_SURFACE, buf_id, 0, 0))?;
        self.send(&encode_surface_damage_buffer(
            OBJ_SURFACE,
            0,
            0,
            fb.width as i32,
            fb.height as i32,
        ))?;
        self.send(&encode_surface_commit(OBJ_SURFACE))?;
        self.session.frames_committed = self.session.frames_committed.saturating_add(1);
        self.session.last_framebuffer_digest = Some(digest);
        Ok(digest)
    }

    /// Processes a single decoded compositor event against `state` and `cfg`.
    /// Returns `true` if the UI state changed and a redraw should be committed.
    pub fn handle_event(
        &mut self,
        header: WaylandHeader,
        payload: &[u8],
        state: &mut CtrState,
        cfg: &mut GuiConfig,
    ) -> Result<bool, String> {
        let mut redraw = false;
        match (header.object_id, header.opcode) {
            (OBJ_REGISTRY, WL_REGISTRY_EVENT_GLOBAL) => {
                if payload.len() < 8 {
                    return Err("truncated wl_registry::global".into());
                }
                let name = u32::from_le_bytes(payload[0..4].try_into().unwrap());
                let (iface, used) = decode_wl_string(&payload[4..])
                    .map_err(|e| format!("decode global iface: {e:?}"))?;
                let ver_off = 4 + used;
                if payload.len() < ver_off + 4 {
                    return Err("truncated wl_registry::global version".into());
                }
                let version = u32::from_le_bytes(payload[ver_off..ver_off + 4].try_into().unwrap());
                match iface {
                    "wl_compositor" if !self.session.compositor_bound => {
                        let msg = encode_registry_bind(
                            OBJ_REGISTRY,
                            name,
                            iface,
                            version.min(5),
                            OBJ_COMPOSITOR,
                        )
                        .map_err(|e| format!("bind compositor: {e:?}"))?;
                        self.send(&msg)?;
                        self.session.compositor_bound = true;
                        self.maybe_create_toplevel()?;
                    }
                    "wl_shm" if !self.session.shm_bound => {
                        let msg = encode_registry_bind(
                            OBJ_REGISTRY,
                            name,
                            iface,
                            version.min(1),
                            OBJ_SHM,
                        )
                        .map_err(|e| format!("bind shm: {e:?}"))?;
                        self.send(&msg)?;
                        self.session.shm_bound = true;
                    }
                    "xdg_wm_base" if !self.session.wm_base_bound => {
                        let msg = encode_registry_bind(
                            OBJ_REGISTRY,
                            name,
                            iface,
                            version.min(3),
                            OBJ_XDG_WM_BASE,
                        )
                        .map_err(|e| format!("bind xdg_wm_base: {e:?}"))?;
                        self.send(&msg)?;
                        self.session.wm_base_bound = true;
                        self.maybe_create_toplevel()?;
                    }
                    "wl_seat" if !self.session.seat_bound => {
                        let msg = encode_registry_bind(
                            OBJ_REGISTRY,
                            name,
                            iface,
                            version.min(5),
                            OBJ_SEAT,
                        )
                        .map_err(|e| format!("bind seat: {e:?}"))?;
                        self.send(&msg)?;
                        self.session.seat_bound = true;
                    }
                    _ => {}
                }
            }
            (OBJ_XDG_WM_BASE, XDG_WM_BASE_EVENT_PING) => {
                if payload.len() < 4 {
                    return Err("truncated xdg_wm_base::ping".into());
                }
                let serial = u32::from_le_bytes(payload[0..4].try_into().unwrap());
                self.session.last_ping_serial = Some(serial);
                self.send(&encode_pong(OBJ_XDG_WM_BASE, serial))?;
            }
            (OBJ_XDG_TOPLEVEL, XDG_TOPLEVEL_EVENT_CONFIGURE) => {
                if payload.len() < 8 {
                    return Err("truncated xdg_toplevel::configure".into());
                }
                let w = i32::from_le_bytes(payload[0..4].try_into().unwrap());
                let h = i32::from_le_bytes(payload[4..8].try_into().unwrap());
                if w > 0 && h > 0 {
                    *cfg = GuiConfig::new(w as u32, h as u32, cfg.scale);
                    redraw = true;
                }
            }
            (OBJ_XDG_TOPLEVEL, XDG_TOPLEVEL_EVENT_CLOSE) => {
                state.should_quit = true;
            }
            (OBJ_XDG_SURFACE, XDG_SURFACE_EVENT_CONFIGURE) => {
                if payload.len() < 4 {
                    return Err("truncated xdg_surface::configure".into());
                }
                let serial = u32::from_le_bytes(payload[0..4].try_into().unwrap());
                self.session.last_configure_serial = Some(serial);
                self.session.configured = true;
                self.send(&encode_ack_configure(OBJ_XDG_SURFACE, serial))?;
                redraw = true;
            }
            (OBJ_SEAT, WL_SEAT_EVENT_CAPABILITIES) => {
                if payload.len() < 4 {
                    return Err("truncated wl_seat::capabilities".into());
                }
                let caps = u32::from_le_bytes(payload[0..4].try_into().unwrap());
                if (caps & WL_SEAT_CAP_POINTER) != 0 && !self.session.pointer_bound {
                    self.send(&encode_get_pointer(OBJ_SEAT, OBJ_POINTER))?;
                    self.session.pointer_bound = true;
                }
                if (caps & WL_SEAT_CAP_KEYBOARD) != 0 && !self.session.keyboard_bound {
                    self.send(&encode_get_keyboard(OBJ_SEAT, OBJ_KEYBOARD))?;
                    self.session.keyboard_bound = true;
                }
            }
            (OBJ_POINTER, WL_POINTER_EVENT_MOTION) => {
                if payload.len() < 12 {
                    return Err("truncated wl_pointer::motion".into());
                }
                let sx = i32::from_le_bytes(payload[4..8].try_into().unwrap());
                let sy = i32::from_le_bytes(payload[8..12].try_into().unwrap());
                self.session.pointer_x = wl_fixed_to_u32(sx);
                self.session.pointer_y = wl_fixed_to_u32(sy);
            }
            (OBJ_POINTER, WL_POINTER_EVENT_BUTTON) => {
                if payload.len() < 16 {
                    return Err("truncated wl_pointer::button".into());
                }
                let button = u32::from_le_bytes(payload[8..12].try_into().unwrap());
                let btn_state = u32::from_le_bytes(payload[12..16].try_into().unwrap());
                if button == BTN_LEFT
                    && btn_state == WL_POINTER_BUTTON_PRESSED
                    && handle_pointer_click(
                        state,
                        cfg,
                        self.session.pointer_x,
                        self.session.pointer_y,
                    )
                    .is_some()
                {
                    redraw = true;
                }
            }
            (OBJ_KEYBOARD, WL_KEYBOARD_EVENT_KEY) => {
                if payload.len() < 16 {
                    return Err("truncated wl_keyboard::key".into());
                }
                let key = u32::from_le_bytes(payload[8..12].try_into().unwrap());
                let key_state = u32::from_le_bytes(payload[12..16].try_into().unwrap());
                if key_state == WL_KEYBOARD_KEY_PRESSED
                    && let Some(mapped) = map_evdev_key_to_ctr(key)
                {
                    state.handle_key(mapped);
                    redraw = true;
                }
            }
            (obj, WL_BUFFER_EVENT_RELEASE) if obj >= OBJ_BUFFER_FIRST => {
                self.session.buffers_released = self.session.buffers_released.saturating_add(1);
            }
            _ => {}
        }
        Ok(redraw)
    }

    /// Reads bytes from the transport and dispatches all complete Wayland events.
    /// Returns `Ok(false)` on clean EOF, `Ok(true)` if more events may arrive.
    pub fn read_and_dispatch(
        &mut self,
        state: &mut CtrState,
        cfg: &mut GuiConfig,
        high_contrast: bool,
    ) -> Result<bool, String> {
        let mut chunk = [0u8; 4096];
        let n = match self.stream.read(&mut chunk) {
            Ok(0) => return Ok(false),
            Ok(n) => n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => return Ok(true),
            Err(e) => return Err(format!("wayland read: {e}")),
        };
        self.rx_buf.extend_from_slice(&chunk[..n]);

        let mut should_redraw = false;
        loop {
            let next = match decode_next_message(&self.rx_buf) {
                Ok(Some(msg)) => (msg.header, msg.payload.to_vec(), msg.consumed),
                Ok(None) => break,
                Err(WaylandCodecError::InvalidSize | WaylandCodecError::InvalidString) => {
                    return Err("malformed Wayland frame from compositor".into());
                }
                Err(WaylandCodecError::Truncated) => break,
            };
            self.rx_buf.drain(..next.2);
            if self.handle_event(next.0, &next.1, state, cfg)? {
                should_redraw = true;
            }
        }

        if should_redraw && self.session.configured && self.session.shm_bound && !state.should_quit
        {
            self.present_frame(state, cfg, high_contrast)?;
        }
        Ok(true)
    }

    /// Runs the live Wayland client loop until `state.should_quit` or compositor disconnect.
    pub fn run_event_loop(
        &mut self,
        state: &mut CtrState,
        cfg: &mut GuiConfig,
        high_contrast: bool,
    ) -> Result<(), String> {
        self.start_handshake()?;
        while !state.should_quit {
            if !self.read_and_dispatch(state, cfg, high_contrast)? {
                break;
            }
        }
        Ok(())
    }
}

/// Connects to a validated Wayland Unix domain socket.
pub fn connect_unix(ep: &WaylandEndpoint) -> Result<WaylandClient<UnixStream>, String> {
    let stream = UnixStream::connect(&ep.socket_path)
        .map_err(|e| format!("connect Wayland socket `{}`: {e}", ep.socket_path.display()))?;
    Ok(WaylandClient::new(stream))
}

#[cfg(all(test, not(miri)))]
mod tests {
    use super::*;
    use crate::ctr_gui::wayland::{
        WL_DISPLAY_GET_REGISTRY, WL_DISPLAY_ID, WL_REGISTRY_BIND, WL_SURFACE_ATTACH,
        WL_SURFACE_COMMIT, WL_SURFACE_DAMAGE_BUFFER, XDG_SURFACE_ACK_CONFIGURE,
        XDG_TOPLEVEL_SET_TITLE, XDG_WM_BASE_PONG, encode_message, encode_wl_string,
    };
    use crate::oci::ContainerState;
    use std::thread;

    fn read_msg(s: &mut UnixStream) -> (WaylandHeader, Vec<u8>) {
        let mut hdr_buf = [0u8; 8];
        s.read_exact(&mut hdr_buf).expect("read header");
        let hdr = crate::ctr_gui::wayland::decode_header(&hdr_buf).expect("decode header");
        let mut payload = vec![0u8; hdr.size as usize - 8];
        if !payload.is_empty() {
            s.read_exact(&mut payload).expect("read payload");
        }
        (hdr, payload)
    }

    fn send_global(s: &mut UnixStream, name: u32, iface: &str, version: u32) {
        let mut p = Vec::new();
        p.extend_from_slice(&name.to_le_bytes());
        encode_wl_string(iface, &mut p).unwrap();
        p.extend_from_slice(&version.to_le_bytes());
        let msg = encode_message(OBJ_REGISTRY, WL_REGISTRY_EVENT_GLOBAL, &p).unwrap();
        s.write_all(&msg).unwrap();
    }

    fn send_u32_event(s: &mut UnixStream, obj: u32, opcode: u16, val: u32) {
        let msg = encode_message(obj, opcode, &val.to_le_bytes()).unwrap();
        s.write_all(&msg).unwrap();
    }

    #[test]
    fn mock_compositor_e2e_handshake_render_pointer_and_keyboard() {
        let (client_sock, mut server_sock) = UnixStream::pair().expect("UnixStream::pair");

        let server = thread::spawn(move || {
            // 1. Expect wl_display::get_registry(2).
            let (hdr, p) = read_msg(&mut server_sock);
            assert_eq!(
                (hdr.object_id, hdr.opcode),
                (WL_DISPLAY_ID, WL_DISPLAY_GET_REGISTRY)
            );
            assert_eq!(
                u32::from_le_bytes(p[0..4].try_into().unwrap()),
                OBJ_REGISTRY
            );

            // 2. Advertise 4 core globals.
            send_global(&mut server_sock, 1, "wl_compositor", 5);
            send_global(&mut server_sock, 2, "wl_shm", 1);
            send_global(&mut server_sock, 3, "xdg_wm_base", 3);
            send_global(&mut server_sock, 4, "wl_seat", 5);

            // 3. Collect all 4 binds + toplevel creation + title + initial commit.
            let mut binds = 0;
            let mut saw_title = false;
            let mut saw_commit = false;
            while binds < 4 || !saw_commit {
                let (h, pl) = read_msg(&mut server_sock);
                if (h.object_id, h.opcode) == (OBJ_REGISTRY, WL_REGISTRY_BIND) {
                    binds += 1;
                } else if (h.object_id, h.opcode) == (OBJ_XDG_TOPLEVEL, XDG_TOPLEVEL_SET_TITLE) {
                    let (t, _) = decode_wl_string(&pl).unwrap();
                    assert_eq!(t, "Elysia Container Console");
                    saw_title = true;
                } else if (h.object_id, h.opcode) == (OBJ_SURFACE, WL_SURFACE_COMMIT) {
                    saw_commit = true;
                }
            }
            assert_eq!(binds, 4);
            assert!(saw_title && saw_commit);

            // 4. Send seat caps, ping, toplevel resize (1024x640), and surface configure (42).
            send_u32_event(
                &mut server_sock,
                OBJ_SEAT,
                WL_SEAT_EVENT_CAPABILITIES,
                WL_SEAT_CAP_POINTER | WL_SEAT_CAP_KEYBOARD,
            );
            send_u32_event(
                &mut server_sock,
                OBJ_XDG_WM_BASE,
                XDG_WM_BASE_EVENT_PING,
                99,
            );
            let mut tl_cfg = Vec::new();
            tl_cfg.extend_from_slice(&1024i32.to_le_bytes());
            tl_cfg.extend_from_slice(&640i32.to_le_bytes());
            tl_cfg.extend_from_slice(&0u32.to_le_bytes()); // empty states array
            server_sock
                .write_all(
                    &encode_message(OBJ_XDG_TOPLEVEL, XDG_TOPLEVEL_EVENT_CONFIGURE, &tl_cfg)
                        .unwrap(),
                )
                .unwrap();
            send_u32_event(
                &mut server_sock,
                OBJ_XDG_SURFACE,
                XDG_SURFACE_EVENT_CONFIGURE,
                42,
            );

            // 5. Verify pong(99), ack_configure(42), attach, damage, and first frame commit.
            let mut saw_pong = false;
            let mut saw_ack = false;
            let mut saw_attach = false;
            let mut saw_damage = false;
            loop {
                let (h, pl) = read_msg(&mut server_sock);
                match (h.object_id, h.opcode) {
                    (OBJ_XDG_WM_BASE, XDG_WM_BASE_PONG) => {
                        assert_eq!(u32::from_le_bytes(pl[0..4].try_into().unwrap()), 99);
                        saw_pong = true;
                    }
                    (OBJ_XDG_SURFACE, XDG_SURFACE_ACK_CONFIGURE) => {
                        assert_eq!(u32::from_le_bytes(pl[0..4].try_into().unwrap()), 42);
                        saw_ack = true;
                    }
                    (OBJ_SURFACE, WL_SURFACE_ATTACH) => saw_attach = true,
                    (OBJ_SURFACE, WL_SURFACE_DAMAGE_BUFFER) => saw_damage = true,
                    (OBJ_SURFACE, WL_SURFACE_COMMIT) => break,
                    _ => {}
                }
            }
            assert!(saw_pong && saw_ack && saw_attach && saw_damage);

            // 6. Click Tab 2 (ZFS Leases) at (300, 56) and wait for the redrawn frame commit.
            let mut motion = [0u8; 12];
            motion[4..8].copy_from_slice(&(300i32 << 8).to_le_bytes());
            motion[8..12].copy_from_slice(&(56i32 << 8).to_le_bytes());
            server_sock
                .write_all(&encode_message(OBJ_POINTER, WL_POINTER_EVENT_MOTION, &motion).unwrap())
                .unwrap();
            let mut btn = [0u8; 16];
            btn[8..12].copy_from_slice(&BTN_LEFT.to_le_bytes());
            btn[12..16].copy_from_slice(&WL_POINTER_BUTTON_PRESSED.to_le_bytes());
            server_sock
                .write_all(&encode_message(OBJ_POINTER, WL_POINTER_EVENT_BUTTON, &btn).unwrap())
                .unwrap();
            loop {
                let (h, _) = read_msg(&mut server_sock);
                if (h.object_id, h.opcode) == (OBJ_SURFACE, WL_SURFACE_COMMIT) {
                    break;
                }
            }

            // 7. Drive keyboard delete guard: '1' -> Down -> Down -> 'd' -> 'y' -> 'q'.
            for key in [2u32, 108, 108, 32, 21, 16] {
                let mut kp = [0u8; 16];
                kp[8..12].copy_from_slice(&key.to_le_bytes());
                kp[12..16].copy_from_slice(&WL_KEYBOARD_KEY_PRESSED.to_le_bytes());
                server_sock
                    .write_all(&encode_message(OBJ_KEYBOARD, WL_KEYBOARD_EVENT_KEY, &kp).unwrap())
                    .unwrap();
            }

            // Keep the server read end open until the client finishes handling
            // all 6 keys (including any intermediate redraw commits when keys
            // arrive in separate reads) and drops its socket.
            let _ = server_sock.shutdown(std::net::Shutdown::Write);
            let mut sink = [0u8; 256];
            while let Ok(n) = server_sock.read(&mut sink) {
                if n == 0 {
                    break;
                }
            }
        });

        let mut client = WaylandClient::new(client_sock);
        let mut state = CtrState::preview_default();
        let mut cfg = GuiConfig::new(800, 500, 1);
        client
            .run_event_loop(&mut state, &mut cfg, false)
            .expect("event loop");
        let pointer_bound = client.session.pointer_bound;
        let keyboard_bound = client.session.keyboard_bound;
        let frames_committed = client.session.frames_committed;
        let last_configure_serial = client.session.last_configure_serial;
        let last_ping_serial = client.session.last_ping_serial;
        drop(client);
        server.join().expect("mock compositor thread");

        assert_eq!((cfg.width, cfg.height), (1024, 640));
        assert!(pointer_bound && keyboard_bound);
        assert!(frames_committed >= 2);
        assert_eq!(last_configure_serial, Some(42));
        assert_eq!(last_ping_serial, Some(99));
        assert_eq!(state.snapshot.containers[2].state, ContainerState::Deleted);
        assert!(state.should_quit);
    }

    #[test]
    fn xdg_toplevel_close_exits_cleanly() {
        let (client_sock, mut server_sock) = UnixStream::pair().unwrap();
        let mut client = WaylandClient::new(client_sock);
        let mut state = CtrState::preview_default();
        let mut cfg = GuiConfig::new(800, 500, 1);
        server_sock
            .write_all(&encode_message(OBJ_XDG_TOPLEVEL, XDG_TOPLEVEL_EVENT_CLOSE, &[]).unwrap())
            .unwrap();
        assert!(
            client
                .read_and_dispatch(&mut state, &mut cfg, false)
                .unwrap()
        );
        assert!(state.should_quit);
    }
}
