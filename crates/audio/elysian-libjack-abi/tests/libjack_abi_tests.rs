//! Host and Miri integration tests for `elysian-libjack-abi`.

use core::ffi::{c_int, c_void};
use core::mem::{align_of, offset_of, size_of};

use elysian_libjack_abi::core::{
    AtomicJackAbiLatch, JACK_DEFAULT_BUFFER_SIZE, JACK_DEFAULT_SAMPLE_RATE, JACK_MAX_CSTR_BYTES,
    JACK_PORT_IS_INPUT, JACK_PORT_IS_OUTPUT, JACK_PORT_IS_TERMINAL, JACK_PORT_TYPE_MIDI,
    JackAbiRuntime, JackMidiEvent, scan_cstr_bounded, validate_buffer_size, validate_sample_rate,
};
use elysian_libjack_abi::ffi::{
    jack_activate, jack_client_close, jack_client_open, jack_connect, jack_deactivate,
    jack_disconnect, jack_get_buffer_size, jack_get_sample_rate, jack_midi_clear_buffer,
    jack_midi_get_event_count, jack_port_flags, jack_port_is_mine, jack_port_name,
    jack_port_register, jack_set_buffer_size, jack_set_process_callback, jack_set_sample_rate,
    jack_transport_query, jack_transport_start, jack_transport_stop,
};

extern "C" fn dummy_cb(_nframes: u32, _arg: *mut c_void) -> c_int {
    0
}

#[test]
fn jack_runtime_midi_and_absorbing_latch() {
    let mut rt = JackAbiRuntime::new();
    let c = rt.client_open().expect("open");
    let p_out = rt
        .port_register(c, JACK_PORT_IS_OUTPUT | JACK_PORT_TYPE_MIDI)
        .expect("out");
    let p_in = rt
        .port_register(c, JACK_PORT_IS_INPUT | JACK_PORT_TYPE_MIDI)
        .expect("in");
    rt.connect(p_out, p_in).expect("connect");
    assert_eq!(rt.midi_push_event(p_out), Ok(1));
    assert_eq!(rt.midi_event_count(p_out), Some(1));
    rt.midi_clear_buffer(p_out).expect("clear");
    assert_eq!(rt.midi_event_count(p_out), Some(0));
    rt.disconnect(p_out, p_in).expect("disconnect");
    rt.client_close(c).expect("close");

    let latch = AtomicJackAbiLatch::new();
    latch.latch_fault();
    let ep = latch.bump_epoch();
    assert!(latch.snapshot().0);
    assert!(ep >= 2);
}

#[test]
fn jack_ffi_lifecycle_and_null_guards() {
    let c = jack_client_open(core::ptr::null(), 0);
    assert!(c > 0);
    let p_out = jack_port_register(c, core::ptr::null(), JACK_PORT_IS_OUTPUT);
    let p_in = jack_port_register(c, core::ptr::null(), JACK_PORT_IS_INPUT);
    let p_midi = jack_port_register(
        c,
        core::ptr::null(),
        JACK_PORT_IS_OUTPUT | JACK_PORT_TYPE_MIDI,
    );
    assert!(p_out > 0 && p_in > 0 && p_midi > 0);
    assert!(!jack_port_name(p_out).is_null());
    assert!(jack_port_name(0).is_null());
    assert_eq!(jack_port_flags(p_out), JACK_PORT_IS_OUTPUT);
    assert_eq!(jack_connect(p_out, p_in), 0);
    assert_eq!(
        jack_set_process_callback(c, None, core::ptr::null_mut()),
        -1
    );
    assert_eq!(
        jack_set_process_callback(c, Some(dummy_cb), core::ptr::null_mut()),
        0
    );
    assert_eq!(jack_activate(c), 0);
    assert_eq!(jack_midi_get_event_count(p_midi), 0);
    assert_eq!(jack_midi_clear_buffer(p_midi), 0);
    jack_transport_start();
    assert_eq!(jack_transport_query(), 2);
    jack_transport_stop();
    assert_eq!(jack_transport_query(), 0);
    assert_eq!(jack_deactivate(c), 0);
    assert_eq!(jack_disconnect(p_out, p_in), 0);
    assert_eq!(jack_client_close(0), -1);
    assert_eq!(jack_client_close(c), 0);
}

#[test]
fn jack_layout_ownership_and_rate_buffer_bounds() {
    assert_eq!(size_of::<JackMidiEvent>(), 24);
    assert_eq!(align_of::<JackMidiEvent>(), 8);
    assert_eq!(offset_of!(JackMidiEvent, time), 0);
    assert_eq!(offset_of!(JackMidiEvent, size), 8);
    assert_eq!(offset_of!(JackMidiEvent, buffer), 16);

    assert!(validate_buffer_size(256));
    assert!(!validate_buffer_size(0));
    assert!(!validate_buffer_size(300));
    assert!(!validate_buffer_size(16_384));
    assert!(validate_sample_rate(48_000));
    assert!(!validate_sample_rate(1_000));

    let c1 = jack_client_open(core::ptr::null(), 0);
    let c2 = jack_client_open(core::ptr::null(), 0);
    assert!(c1 > 0 && c2 > 0);
    let p = jack_port_register(
        c1,
        core::ptr::null(),
        JACK_PORT_IS_OUTPUT | JACK_PORT_IS_TERMINAL,
    );
    assert!(p > 0);
    assert_eq!(
        jack_port_flags(p),
        JACK_PORT_IS_OUTPUT | JACK_PORT_IS_TERMINAL
    );
    assert_eq!(jack_port_is_mine(c1, p), 1);
    assert_eq!(jack_port_is_mine(c2, p), 0);

    assert_eq!(jack_get_sample_rate(c1), JACK_DEFAULT_SAMPLE_RATE);
    assert_eq!(jack_set_sample_rate(c1, 100), -1);
    assert_eq!(jack_set_sample_rate(c1, 96_000), 0);
    assert_eq!(jack_get_sample_rate(c1), 96_000);

    assert_eq!(jack_get_buffer_size(c1), JACK_DEFAULT_BUFFER_SIZE);
    assert_eq!(jack_set_buffer_size(c1, 300), -1);
    assert_eq!(jack_set_buffer_size(c1, 512), 0);
    assert_eq!(jack_get_buffer_size(c1), 512);

    assert_eq!(jack_client_close(c1), 0);
    assert_eq!(jack_port_flags(p), 0);
    assert_eq!(jack_port_is_mine(c1, p), 0);
    assert_eq!(jack_client_close(c2), 0);
}

#[test]
fn jack_bounded_cstr_scanner_and_transport_midi_wrappers() {
    assert_eq!(scan_cstr_bounded(b"synth_out\0", 64), Some("synth_out"));
    assert_eq!(scan_cstr_bounded(b"\0", 64), Some(""));
    assert_eq!(scan_cstr_bounded(b"no_nul", 64), None);
    assert_eq!(scan_cstr_bounded(b"too_long\0", 4), None);
    assert_eq!(scan_cstr_bounded(b"bad\nctrl\0", 64), None);
    assert_eq!(scan_cstr_bounded(&[0xFF, 0xFE, 0], 64), None);

    let mut huge = vec![b'a'; JACK_MAX_CSTR_BYTES + 2];
    huge[JACK_MAX_CSTR_BYTES + 1] = 0;
    assert_eq!(scan_cstr_bounded(&huge, JACK_MAX_CSTR_BYTES * 2), None);

    let c = jack_client_open(b"client\0".as_ptr().cast(), 0);
    assert!(c > 0);
    let midi = jack_port_register(
        c,
        b"midi_out\0".as_ptr().cast(),
        JACK_PORT_IS_OUTPUT | JACK_PORT_TYPE_MIDI,
    );
    assert!(midi > 0);
    assert_eq!(jack_midi_get_event_count(0), 0);
    assert_eq!(jack_midi_clear_buffer(0), -1);
    assert_eq!(jack_midi_get_event_count(midi), 0);
    assert_eq!(jack_midi_clear_buffer(midi), 0);
    jack_transport_start();
    assert_eq!(jack_transport_query(), 2);
    jack_transport_stop();
    assert_eq!(jack_transport_query(), 0);
    assert_eq!(jack_client_close(c), 0);
}
