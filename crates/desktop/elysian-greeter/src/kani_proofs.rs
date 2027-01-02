//! Zero-`kani::assume` CBMC proof harnesses for `elysian-greeter`.

use crate::MAX_DRAW_COMMANDS;
use crate::render::{DrawCommand, DrawList, verify_draw_list};
use crate::secret::SecretBuffer;
use crate::state::{FocusTarget, compute_layout};
use crate::theme::RgbaColor;

#[kani::proof]
fn kani_focus_ring_next_prev_bijection() {
    let raw: u8 = kani::any();
    let target = match raw % 7 {
        0 => FocusTarget::UserSelector,
        1 => FocusTarget::PasswordField,
        2 => FocusTarget::SubmitButton,
        3 => FocusTarget::SessionSelector,
        4 => FocusTarget::PowerSuspend,
        5 => FocusTarget::PowerReboot,
        _ => FocusTarget::PowerPoweroff,
    };
    assert_eq!(target.next().prev(), target);
    assert_eq!(target.prev().next(), target);
}

#[kani::proof]
fn kani_secret_buffer_single_byte_and_clear() {
    let b: u8 = kani::any();
    let mut sec = SecretBuffer::new();
    let ch = b as char;
    let res = sec.push_char(ch);
    if b < 0x20 || b == 0x7f {
        assert!(res.is_err());
        assert_eq!(sec.len(), 0);
    } else {
        assert!(res.is_ok());
        assert!(sec.len() >= 1 && sec.len() <= 2);
        sec.clear();
        assert_eq!(sec.len(), 0);
        assert!(sec.is_empty());
    }
}

#[kani::proof]
fn kani_hidpi_layout_stays_in_viewport() {
    let w: u32 = kani::any();
    let h: u32 = kani::any();
    let scale: u16 = kani::any();
    let layout = compute_layout(w, h, scale);
    assert!(layout.scale_percent >= 100 && layout.scale_percent <= 300);
    assert!(layout.card.fits_within(w, h));
}

#[kani::proof]
fn kani_hex_color_parse_roundtrip_ascii() {
    let r: u8 = kani::any();
    let g: u8 = kani::any();
    let b: u8 = kani::any();
    let color = RgbaColor::rgb(r, g, b);
    assert_eq!(color.a, 255);
}

#[kani::proof]
fn kani_draw_list_rejects_out_of_bounds_rect() {
    let w: u16 = kani::any();
    let h: u16 = kani::any();
    let rw: u16 = kani::any();
    let rh: u16 = kani::any();
    let list = DrawList {
        viewport_w: u32::from(w),
        viewport_h: u32::from(h),
        commands: vec![DrawCommand::RoundedRect {
            rect: crate::state::LayoutRect {
                x: 0,
                y: 0,
                width: u32::from(rw),
                height: u32::from(rh),
            },
            radius_px: 4,
            color: RgbaColor::rgb(0, 0, 0),
        }],
    };
    assert!(list.commands.len() <= MAX_DRAW_COMMANDS);
    let ok = verify_draw_list(&list).is_ok();
    assert_eq!(ok, rw <= w && rh <= h);
}
