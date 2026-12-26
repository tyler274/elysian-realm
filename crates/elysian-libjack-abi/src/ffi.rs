//! Isolated `extern "C"` FFI boundary exporting `libjack.so.0` entry points
//! using integer handle IDs, null checks, `catch_unwind`, and zero `unsafe` blocks.

use core::ffi::{c_char, c_int, c_void};
use std::panic::{AssertUnwindSafe, catch_unwind};

#[cfg(not(all(test, loom)))]
use crate::core::GLOBAL_JACK_LATCH;
use crate::core::global_runtime;

/// Process callback signature matching JACK's `JackProcessCallback`.
pub type JackProcessCallback = Option<extern "C" fn(nframes: u32, arg: *mut c_void) -> c_int>;

const ELYSIAN_PORT_NAME: &[u8] = b"elysian_port\0";

fn with_rt<F: FnOnce(&mut crate::core::JackAbiRuntime) -> c_int>(f: F) -> c_int {
    #[cfg(not(all(test, loom)))]
    if GLOBAL_JACK_LATCH.snapshot().0 {
        return -1;
    }
    catch_unwind(AssertUnwindSafe(|| match global_runtime().lock() {
        Ok(mut guard) => f(&mut guard),
        Err(_) => -1,
    }))
    .unwrap_or(-1)
}

/// Opens a new client and returns its integer handle ID (`>= 1`), or `0` on failure.
#[unsafe(no_mangle)]
pub extern "C" fn jack_client_open(_name: *const c_char, _options: c_int) -> u32 {
    let rc = with_rt(|rt| match rt.client_open() {
        Ok(id) => id.saturating_add(1) as c_int,
        Err(_) => 0,
    });
    if rc > 0 { rc as u32 } else { 0 }
}

/// Closes a client handle ID (`>= 1`). Returns `0` on success, `-1` on error.
#[unsafe(no_mangle)]
pub extern "C" fn jack_client_close(client_handle: u32) -> c_int {
    if client_handle == 0 {
        return -1;
    }
    with_rt(|rt| {
        if rt.client_close(client_handle - 1).is_ok() {
            0
        } else {
            -1
        }
    })
}

/// Registers a port for `client_handle` and returns its port handle ID (`>= 1`), or `0`.
#[unsafe(no_mangle)]
pub extern "C" fn jack_port_register(
    client_handle: u32,
    _port_name: *const c_char,
    flags: u32,
) -> u32 {
    if client_handle == 0 {
        return 0;
    }
    let rc = with_rt(|rt| match rt.port_register(client_handle - 1, flags) {
        Ok(pid) => pid.saturating_add(1) as c_int,
        Err(_) => 0,
    });
    if rc > 0 { rc as u32 } else { 0 }
}

/// Returns a static NUL-terminated port name pointer for valid port handles, else null.
#[unsafe(no_mangle)]
pub extern "C" fn jack_port_name(port_handle: u32) -> *const c_char {
    if port_handle == 0 {
        return core::ptr::null();
    }
    let exists = with_rt(|rt| {
        if rt.port_flags(port_handle - 1).is_some() {
            1
        } else {
            0
        }
    });
    if exists == 1 {
        ELYSIAN_PORT_NAME.as_ptr().cast::<c_char>()
    } else {
        core::ptr::null()
    }
}

/// Returns JACK port flag bits for `port_handle`, or `0` if invalid.
#[unsafe(no_mangle)]
pub extern "C" fn jack_port_flags(port_handle: u32) -> u32 {
    if port_handle == 0 {
        return 0;
    }
    let rc = with_rt(|rt| rt.port_flags(port_handle - 1).unwrap_or(0) as c_int);
    if rc > 0 { rc as u32 } else { 0 }
}

/// Connects two compatible port handles (`Output -> Input`). Returns `0` on success.
#[unsafe(no_mangle)]
pub extern "C" fn jack_connect(src_handle: u32, dst_handle: u32) -> c_int {
    if src_handle == 0 || dst_handle == 0 {
        return -1;
    }
    with_rt(|rt| {
        if rt.connect(src_handle - 1, dst_handle - 1).is_ok() {
            0
        } else {
            -1
        }
    })
}

/// Disconnects two port handles. Returns `0` on success.
#[unsafe(no_mangle)]
pub extern "C" fn jack_disconnect(src_handle: u32, dst_handle: u32) -> c_int {
    if src_handle == 0 || dst_handle == 0 {
        return -1;
    }
    with_rt(|rt| {
        if rt.disconnect(src_handle - 1, dst_handle - 1).is_ok() {
            0
        } else {
            -1
        }
    })
}

/// Registers a non-null process callback for `client_handle`.
#[unsafe(no_mangle)]
pub extern "C" fn jack_set_process_callback(
    client_handle: u32,
    cb: JackProcessCallback,
    _arg: *mut c_void,
) -> c_int {
    if client_handle == 0 {
        return -1;
    }
    let Some(func) = cb else {
        return -1;
    };
    let addr = func as usize;
    with_rt(|rt| {
        if rt.set_process_callback(client_handle - 1, addr).is_ok() {
            0
        } else {
            -1
        }
    })
}

/// Activates `client_handle`.
#[unsafe(no_mangle)]
pub extern "C" fn jack_activate(client_handle: u32) -> c_int {
    if client_handle == 0 {
        return -1;
    }
    with_rt(|rt| {
        if rt.activate(client_handle - 1).is_ok() {
            0
        } else {
            -1
        }
    })
}

/// Deactivates `client_handle`.
#[unsafe(no_mangle)]
pub extern "C" fn jack_deactivate(client_handle: u32) -> c_int {
    if client_handle == 0 {
        return -1;
    }
    with_rt(|rt| {
        if rt.deactivate(client_handle - 1).is_ok() {
            0
        } else {
            -1
        }
    })
}

/// Returns queued MIDI event count on `port_handle`, or `0` if invalid.
#[unsafe(no_mangle)]
pub extern "C" fn jack_midi_get_event_count(port_handle: u32) -> u32 {
    if port_handle == 0 {
        return 0;
    }
    let rc = with_rt(|rt| rt.midi_event_count(port_handle - 1).unwrap_or(0) as c_int);
    if rc > 0 { rc as u32 } else { 0 }
}

/// Clears the MIDI event buffer on `port_handle`.
#[unsafe(no_mangle)]
pub extern "C" fn jack_midi_clear_buffer(port_handle: u32) -> c_int {
    if port_handle == 0 {
        return -1;
    }
    with_rt(|rt| {
        if rt.midi_clear_buffer(port_handle - 1).is_ok() {
            0
        } else {
            -1
        }
    })
}

/// Starts transport rolling.
#[unsafe(no_mangle)]
pub extern "C" fn jack_transport_start() {
    let _ = with_rt(|rt| {
        rt.transport_start();
        0
    });
}

/// Stops transport.
#[unsafe(no_mangle)]
pub extern "C" fn jack_transport_stop() {
    let _ = with_rt(|rt| {
        rt.transport_stop();
        0
    });
}

/// Queries the current transport state code.
#[unsafe(no_mangle)]
pub extern "C" fn jack_transport_query() -> u8 {
    let rc = with_rt(|rt| rt.transport_query() as c_int);
    if rc >= 0 { rc as u8 } else { 0 }
}
