//! Integration and round-trip tests for `elysian-wayland-core` (`DAB-3666`, `M66.1`).

#![forbid(unsafe_code)]

use std::collections::BTreeSet;
use std::sync::Arc;
use std::thread;

use elysian_wayland_core::error::WaylandError;
use elysian_wayland_core::input::{
    AccelProfile, GestureKind, GestureState, PointerConfig, PointerState, ScrollAxis, ScrollSource,
};
use elysian_wayland_core::latch::WaylandSessionLatch;
use elysian_wayland_core::registry::{DEFAULT_GLOBALS, ObjectRegistry, WL_DISPLAY_ID, WlInterface};
use elysian_wayland_core::wire::{
    ArgType, FdBudget, WlArg, WlFixed, WlFrameStream, WlHeader, align_up_4, decode_message,
    encode_message,
};
use elysian_wayland_core::xkb::{
    KEYSYM_RETURN, KeyState, MAX_PRESSED_KEYS, MOD_CTRL, MOD_LOCK, MOD_SHIFT, XkbState,
};
use elysian_wayland_core::{MAX_WL_FDS_PER_MSG, MAX_WL_MSG_BYTES, MAX_WL_OBJECTS};

#[test]
fn wire_header_and_all_arg_types_roundtrip() {
    assert_eq!(align_up_4(0), Some(0));
    assert_eq!(align_up_4(1), Some(4));
    assert_eq!(align_up_4(4), Some(4));
    assert_eq!(align_up_4(5), Some(8));
    assert_eq!(align_up_4(usize::MAX), None);

    let fx = WlFixed::from_f64(-12.5).unwrap();
    assert!((fx.to_f64() + 12.5).abs() < 1e-6);
    assert_eq!(fx.to_int_trunc(), -12);
    assert!(WlFixed::from_f64(f64::NAN).is_err());
    assert!(WlFixed::from_f64(f64::INFINITY).is_err());

    let args = [
        WlArg::Int(-42),
        WlArg::Uint(99),
        WlArg::Fixed(fx),
        WlArg::Object(0),
        WlArg::NewId(7),
        WlArg::String("xdg_wm_base".to_string()),
        WlArg::Array(vec![1, 2, 3, 4, 5]),
        WlArg::Fd,
    ];
    let sig = [
        ArgType::Int,
        ArgType::Uint,
        ArgType::Fixed,
        ArgType::Object,
        ArgType::NewId,
        ArgType::String,
        ArgType::Array,
        ArgType::Fd,
    ];
    let (frame, fds) = encode_message(2, 1, &args).unwrap();
    assert_eq!(fds, 1);
    assert_eq!(frame.len() % 4, 0);

    let decoded = decode_message(&frame, &sig, fds).unwrap();
    assert_eq!(decoded.header.object_id, 2);
    assert_eq!(decoded.header.opcode, 1);
    assert_eq!(decoded.fd_count, 1);
    assert_eq!(decoded.args, args);

    // Reject FD count mismatch, bad object ID, misaligned size, and interior NUL.
    assert!(matches!(
        decode_message(&frame, &sig, 0),
        Err(WaylandError::FdCountMismatch { .. })
    ));
    assert!(matches!(
        encode_message(0, 0, &[]),
        Err(WaylandError::ObjectIdZero)
    ));
    assert!(matches!(
        WlHeader {
            object_id: 1,
            opcode: 0,
            size: 10,
        }
        .encode(),
        Err(WaylandError::UnalignedSize(10))
    ));
    assert!(matches!(
        encode_message(1, 0, &[WlArg::String("bad\0str".to_string())]),
        Err(WaylandError::StringMissingNul)
    ));
    assert!(matches!(
        encode_message(1, 0, &[WlArg::Array(vec![0u8; MAX_WL_MSG_BYTES])]),
        Err(WaylandError::ArrayTooLarge { .. })
    ));
}

#[test]
fn frame_stream_and_fd_budget_enforce_bounds() {
    let (f1, _) = encode_message(1, 0, &[WlArg::Uint(10)]).unwrap();
    let (f2, _) = encode_message(2, 3, &[WlArg::String("ok".to_string())]).unwrap();

    let mut stream = WlFrameStream::new();
    stream.push(&f1[..5]).unwrap();
    assert!(stream.next_frame().unwrap().is_none());
    stream.push(&f1[5..]).unwrap();
    stream.push(&f2).unwrap();

    let got1 = stream.next_frame().unwrap().unwrap();
    let got2 = stream.next_frame().unwrap().unwrap();
    assert_eq!(got1, f1);
    assert_eq!(got2, f2);
    assert!(stream.next_frame().unwrap().is_none());
    assert_eq!(stream.buffered_len(), 0);

    let mut budget = FdBudget::new(MAX_WL_FDS_PER_MSG, 20);
    budget.reserve(MAX_WL_FDS_PER_MSG).unwrap();
    assert!(budget.reserve(5).is_err());
    assert!(budget.reserve(MAX_WL_FDS_PER_MSG + 1).is_err());
    assert_eq!(budget.available(), 4);
    budget.release(10).unwrap();
    assert_eq!(budget.in_flight(), 6);
    assert!(matches!(budget.release(7), Err(WaylandError::FdUnderflow)));
}

#[test]
fn registry_covers_all_required_interfaces_and_bounds() {
    let mut reg = ObjectRegistry::with_default_globals();
    assert_eq!(reg.globals().count(), DEFAULT_GLOBALS.len());
    assert_eq!(
        reg.get(WL_DISPLAY_ID).unwrap().interface,
        WlInterface::WlDisplay
    );

    let required = [
        "wl_compositor",
        "wl_shm",
        "wl_seat",
        "wl_output",
        "xdg_wm_base",
        "zwp_linux_dmabuf_v1",
        "wp_presentation",
        "wp_tearing_control_v1",
        "wp_fractional_scale_v1",
        "wp_color_management_v1",
        "ext_session_lock_v1",
        "zwlr_layer_shell_v1",
        "org_kde_plasma_shell",
        "org_kde_kwin_server_decoration_manager",
    ];
    for name in required {
        let iface = WlInterface::from_name(name).unwrap();
        assert_eq!(iface.as_str(), name);
        let global = reg
            .globals()
            .find(|g| g.interface == iface)
            .copied()
            .unwrap();
        assert!(global.version >= 1);
    }

    let g_comp = reg
        .globals()
        .find(|g| g.interface == WlInterface::WlCompositor)
        .copied()
        .unwrap();
    let bound = reg.bind_global(g_comp.name, 2, g_comp.version).unwrap();
    assert_eq!(bound.id, 2);
    assert!(matches!(
        reg.bind_global(g_comp.name, 2, 1),
        Err(WaylandError::ObjectAlreadyExists(2))
    ));
    assert!(matches!(
        reg.bind_global(g_comp.name, 3, g_comp.version + 1),
        Err(WaylandError::VersionMismatch { .. })
    ));
    assert!(matches!(
        reg.bind_global(g_comp.name, 0, 1),
        Err(WaylandError::ObjectIdZero)
    ));

    let srv = reg.allocate_server_id(WlInterface::WlDataOffer, 1).unwrap();
    assert!(srv.id >= 0xFF00_0000);
    assert!(reg.destroy(WL_DISPLAY_ID).is_err());
    reg.destroy(srv.id).unwrap();
    assert!(reg.get(srv.id).is_none());

    // Fill remaining capacity up to MAX_WL_OBJECTS.
    let mut id = 10u32;
    while reg.live_count() < MAX_WL_OBJECTS {
        reg.insert_object(id, WlInterface::WlSurface, 1).unwrap();
        id += 1;
    }
    assert!(reg.is_full());
    assert!(matches!(
        reg.insert_object(id, WlInterface::WlSurface, 1),
        Err(WaylandError::RegistryFull { .. })
    ));
}

#[test]
fn xkb_keymap_shift_capslock_xor_and_reset() {
    let mut xkb = XkbState::default();
    let a = xkb.process_key(30, KeyState::Pressed).unwrap();
    assert_eq!(a.keysym, u32::from(b'a'));
    xkb.process_key(30, KeyState::Released).unwrap();

    let shift = xkb.process_key(42, KeyState::Pressed).unwrap();
    assert!(shift.mods_changed);
    assert_eq!(shift.mods.depressed, MOD_SHIFT);
    let big_a = xkb.process_key(30, KeyState::Pressed).unwrap();
    assert_eq!(big_a.keysym, u32::from(b'A'));
    xkb.process_key(30, KeyState::Released).unwrap();

    // Holding both Shifts and releasing one must keep MOD_SHIFT asserted.
    xkb.process_key(54, KeyState::Pressed).unwrap();
    xkb.process_key(42, KeyState::Released).unwrap();
    assert!(xkb.modifiers().is_shift());

    // CapsLock XOR Shift produces lowercase 'a'.
    let caps = xkb.process_key(58, KeyState::Pressed).unwrap();
    assert_eq!(caps.mods.locked, MOD_LOCK);
    xkb.process_key(58, KeyState::Released).unwrap();
    let xor_a = xkb.process_key(30, KeyState::Pressed).unwrap();
    assert_eq!(xor_a.keysym, u32::from(b'a'));
    xkb.process_key(30, KeyState::Released).unwrap();
    xkb.process_key(54, KeyState::Released).unwrap();

    let ret = xkb.process_key(28, KeyState::Pressed).unwrap();
    assert_eq!(ret.keysym, KEYSYM_RETURN);
    xkb.process_key(29, KeyState::Pressed).unwrap();
    assert_eq!(xkb.modifiers().depressed, MOD_CTRL);
    xkb.reset_focus();
    assert_eq!(xkb.pressed_count(), 0);
    assert_eq!(xkb.modifiers().depressed, 0);
    assert_eq!(xkb.modifiers().locked, MOD_LOCK);

    for code in 100..(100 + MAX_PRESSED_KEYS as u32) {
        xkb.process_key(code, KeyState::Pressed).unwrap();
    }
    assert!(matches!(
        xkb.process_key(200, KeyState::Pressed),
        Err(WaylandError::TooManyPressedKeys { .. })
    ));
}

#[test]
fn pointer_accel_scroll_and_gesture_transitions() {
    let mut ptr = PointerState::new(PointerConfig {
        profile: AccelProfile::Flat,
        speed: 0.0,
        natural_scroll: true,
        ..PointerConfig::default()
    })
    .unwrap();
    let (dx, dy) = ptr.apply_motion(10.0, -5.0, 8.0).unwrap();
    assert!((dx - 10.0).abs() < 1e-9);
    assert!((dy + 5.0).abs() < 1e-9);
    assert!(ptr.apply_motion(f64::NAN, 0.0, 8.0).is_err());
    assert!(ptr.apply_motion(1.0, 1.0, 0.0).is_err());

    let scroll = ptr
        .apply_scroll(ScrollAxis::Vertical, 15.0, 120, ScrollSource::Wheel)
        .unwrap();
    assert_eq!(scroll.delta, -15.0);
    assert_eq!(scroll.discrete_steps, -120);

    ptr.set_button(0x110, true).unwrap();
    assert_eq!(ptr.pressed_button_count(), 1);
    ptr.set_button(0x110, false).unwrap();
    assert_eq!(ptr.pressed_button_count(), 0);

    assert!(ptr.update_swipe(1.0, 1.0).is_err());
    ptr.begin_gesture(GestureKind::Swipe, 3).unwrap();
    assert_eq!(
        ptr.update_swipe(4.0, -2.0).unwrap(),
        GestureState::Swipe {
            fingers: 3,
            dx: 4.0,
            dy: -2.0,
        }
    );
    assert!(ptr.begin_gesture(GestureKind::Pinch, 2).is_err());
    ptr.end_gesture().unwrap();
    ptr.begin_gesture(GestureKind::Pinch, 2).unwrap();
    assert!(ptr.update_pinch(0.0, 1.0).is_err());
    assert_eq!(
        ptr.update_pinch(1.5, 15.0).unwrap(),
        GestureState::Pinch {
            fingers: 2,
            scale: 1.5,
            rotation_deg: 15.0,
        }
    );
    ptr.end_gesture().unwrap();
    assert_eq!(ptr.gesture(), GestureState::Idle);
}

#[test]
fn session_latch_serials_unique_and_disconnect_absorbing() {
    let latch = Arc::new(WaylandSessionLatch::new());
    let mut handles = Vec::new();
    for _ in 0..4 {
        let l = Arc::clone(&latch);
        handles.push(thread::spawn(move || {
            let mut seen = Vec::with_capacity(64);
            for _ in 0..64 {
                seen.push(l.next_serial());
                let _ = l.record_commit();
            }
            seen
        }));
    }
    let mut unique = BTreeSet::new();
    for h in handles {
        for serial in h.join().unwrap() {
            assert!(unique.insert(serial));
        }
    }
    assert_eq!(unique.len(), 256);
    assert_eq!(latch.commit_count(), 256);
    assert!(!latch.is_disconnected());
    latch.disconnect();
    assert!(latch.is_disconnected());
}
