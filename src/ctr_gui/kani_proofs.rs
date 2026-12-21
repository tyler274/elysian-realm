//! Zero-`kani::assume` formal proofs for `elysia-ctr-gui` (`DAB-604`, `M8.7e`).

use crate::ctr_gui::render::clipped_row_slice_range;
use crate::ctr_gui::scene::{GuiConfig, Rect, hit_test_tab, solve_layout};
use crate::ctr_gui::wayland::{
    WAYLAND_HEADER_LEN, WaylandHeader, decode_header, encode_header, map_evdev_key_to_ctr,
    wl_fixed_to_u32,
};

#[kani::proof]
#[kani::solver(cadical)]
fn gui_layout_non_overlapping_and_in_bounds() {
    let w: u32 = kani::any();
    let h: u32 = kani::any();
    let scale: u32 = kani::any();
    let cfg = GuiConfig::new(w, h, scale);
    assert!(cfg.scale >= 1 && cfg.scale <= 3);

    let l = solve_layout(cfg.width, cfg.height);
    assert!(l.header.y == 0);
    assert!(l.tabs.y == l.header.h);
    assert!(l.body.y == l.tabs.y + l.tabs.h);
    assert!(l.footer.y == l.body.y + l.body.h);
    assert!(l.footer.y + l.footer.h == cfg.height);
    assert!(l.header.w == cfg.width && l.tabs.w == cfg.width);
    assert!(l.body.w == cfg.width && l.footer.w == cfg.width);
}

#[kani::proof]
#[kani::solver(cadical)]
fn pixel_row_slice_range_strictly_bounded() {
    let fb_w: u8 = kani::any();
    let fb_h: u8 = kani::any();
    let rect = Rect {
        x: kani::any(),
        y: kani::any(),
        w: kani::any(),
        h: kani::any(),
    };
    let y: u32 = kani::any();
    let total = (fb_w as usize) * (fb_h as usize);
    if let Some((start, end)) = clipped_row_slice_range(fb_w as u32, fb_h as u32, rect, y) {
        assert!(start <= end);
        assert!(end <= total);
    }
}

#[kani::proof]
#[kani::solver(cadical)]
fn wayland_header_roundtrip_exact() {
    let object_id: u32 = kani::any();
    let opcode: u16 = kani::any();
    let size: u16 = kani::any();
    let h = WaylandHeader {
        object_id,
        opcode,
        size,
    };
    if let Ok(bytes) = encode_header(h) {
        let decoded = decode_header(&bytes).unwrap();
        assert_eq!(decoded, h);
        assert!(decoded.size >= WAYLAND_HEADER_LEN as u16);
        assert_eq!(decoded.size & 3, 0);
    }
}

#[kani::proof]
#[kani::solver(cadical)]
fn pointer_hit_test_always_valid_tab() {
    let w: u32 = kani::any();
    let h: u32 = kani::any();
    let x: u32 = kani::any();
    let y: u32 = kani::any();
    let cfg = GuiConfig::new(w, h, 1);
    if let Some(tab) = hit_test_tab(&cfg, x, y) {
        assert!(tab.index() < 4);
    }
}

#[kani::proof]
#[kani::solver(cadical)]
fn wl_fixed_to_u32_clamps_negative_and_scales() {
    let f: i32 = kani::any();
    let v = wl_fixed_to_u32(f);
    if f <= 0 {
        assert_eq!(v, 0);
    } else {
        assert_eq!(v, (f >> 8) as u32);
    }
}

#[kani::proof]
#[kani::solver(cadical)]
fn map_evdev_key_total_and_safe() {
    let key: u32 = kani::any();
    let _ = map_evdev_key_to_ctr(key);
}
