//! Assumption-free Kani verification harnesses for `elysian-kwin`.

use crate::effects::{EFFECT_PROGRESS_MAX, compute_progress_permille, smoothstep_permille};
use crate::geometry::{
    QuickTileZone, Rect, apply_magnetic_snap, clamp_to_bounds, compute_quick_tile,
};
use crate::workspace::StackLayer;
use crate::xwayland::{MAX_X11_DISPLAY, XWaylandBridge, XWaylandState};

#[kani::proof]
fn kani_quick_tile_within_work_area() {
    let x: i16 = kani::any();
    let y: i16 = kani::any();
    let w: u16 = kani::any();
    let h: u16 = kani::any();
    let area = Rect::new(i32::from(x), i32::from(y), u32::from(w), u32::from(h));
    let zones = [
        QuickTileZone::None,
        QuickTileZone::Left,
        QuickTileZone::Right,
        QuickTileZone::Top,
        QuickTileZone::Bottom,
        QuickTileZone::TopLeft,
        QuickTileZone::TopRight,
        QuickTileZone::BottomLeft,
        QuickTileZone::BottomRight,
        QuickTileZone::Maximize,
    ];
    let idx: usize = kani::any();
    let zone = zones[idx % zones.len()];
    let tiled = compute_quick_tile(area, zone);
    assert!(tiled.is_within(area));
}

#[kani::proof]
fn kani_clamp_and_snap_within_non_empty_bounds() {
    let bx: i16 = kani::any();
    let by: i16 = kani::any();
    let bw: u16 = kani::any();
    let bh: u16 = kani::any();
    if bw == 0 || bh == 0 {
        return;
    }
    let bounds = Rect::new(i32::from(bx), i32::from(by), u32::from(bw), u32::from(bh));
    let cx: i16 = kani::any();
    let cy: i16 = kani::any();
    let cw: u16 = kani::any();
    let ch: u16 = kani::any();
    let cand = Rect::new(i32::from(cx), i32::from(cy), u32::from(cw), u32::from(ch));
    let thresh: u8 = kani::any();

    let clamped = clamp_to_bounds(cand, bounds);
    assert!(clamped.is_within(bounds));
    let (snapped, _) = apply_magnetic_snap(cand, bounds, &[], u32::from(thresh));
    assert!(snapped.is_within(bounds));
}

#[kani::proof]
fn kani_effect_progress_and_easing_bounded() {
    let elapsed: u32 = kani::any();
    let duration: u32 = kani::any();
    let p = compute_progress_permille(elapsed, duration);
    assert!(p <= EFFECT_PROGRESS_MAX);
    let eased = smoothstep_permille(p);
    assert!(eased <= EFFECT_PROGRESS_MAX);
    if duration == 0 || elapsed >= duration {
        assert_eq!(p, EFFECT_PROGRESS_MAX);
        assert_eq!(eased, EFFECT_PROGRESS_MAX);
    }
}

#[kani::proof]
fn kani_stack_layer_order_total() {
    let layers = [
        StackLayer::Desktop,
        StackLayer::Below,
        StackLayer::Normal,
        StackLayer::Above,
        StackLayer::Dock,
        StackLayer::Notification,
        StackLayer::Overlay,
        StackLayer::ActiveFullscreen,
        StackLayer::CriticalNotification,
    ];
    let a: usize = kani::any();
    let b: usize = kani::any();
    let ia = a % layers.len();
    let ib = b % layers.len();
    assert_eq!(layers[ia] < layers[ib], ia < ib);
}

#[kani::proof]
fn kani_xwayland_display_validation() {
    let mut bridge = XWaylandBridge::new(true);
    let display: u16 = kani::any();
    let res = bridge.begin_start(display);
    if display > MAX_X11_DISPLAY {
        assert!(res.is_err());
        assert_eq!(bridge.state(), XWaylandState::Stopped);
    } else {
        assert!(res.is_ok());
        assert_eq!(bridge.state(), XWaylandState::Starting { display });
    }
}
