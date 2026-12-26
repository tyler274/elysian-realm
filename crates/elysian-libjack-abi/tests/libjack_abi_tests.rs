//! Host and Miri integration tests for `elysian-libjack-abi`.

use core::ffi::{c_int, c_void};

use elysian_libjack_abi::core::{
    AtomicJackAbiLatch, JACK_PORT_IS_INPUT, JACK_PORT_IS_OUTPUT, JACK_PORT_TYPE_MIDI,
    JackAbiRuntime,
};
use elysian_libjack_abi::ffi::{
    jack_activate, jack_client_close, jack_client_open, jack_connect, jack_deactivate,
    jack_disconnect, jack_midi_clear_buffer, jack_midi_get_event_count, jack_port_flags,
    jack_port_name, jack_port_register, jack_set_process_callback, jack_transport_query,
    jack_transport_start, jack_transport_stop,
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
