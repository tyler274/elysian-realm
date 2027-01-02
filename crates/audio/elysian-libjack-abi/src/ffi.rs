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

fn with_rt_u32<F: FnOnce(&mut crate::core::JackAbiRuntime) -> u32>(f: F) -> u32 {
    #[cfg(not(all(test, loom)))]
    if GLOBAL_JACK_LATCH.snapshot().0 {
        return 0;
    }
    catch_unwind(AssertUnwindSafe(|| match global_runtime().lock() {
        Ok(mut guard) => f(&mut guard),
        Err(_) => 0,
    }))
    .unwrap_or(0)
}

/// Opens a new client and returns its integer handle ID (`>= 1`), or `0` on failure.
///
/// `_name` is intentionally not dereferenced so this crate maintains zero
/// `unsafe { ... }` blocks (`formal/unsafe-ratchet.json`). Callers holding a
/// byte slice should validate names with [`crate::core::scan_cstr_bounded`].
#[unsafe(no_mangle)]
pub extern "C" fn jack_client_open(_name: *const c_char, _options: c_int) -> u32 {
    with_rt_u32(|rt| match rt.client_open() {
        Ok(id) => id.checked_add(1).unwrap_or(0),
        Err(_) => 0,
    })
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
///
/// `_port_name` is intentionally not dereferenced so this crate maintains zero
/// `unsafe { ... }` blocks (`formal/unsafe-ratchet.json`). Callers holding a
/// byte slice should validate names with [`crate::core::scan_cstr_bounded`].
#[unsafe(no_mangle)]
pub extern "C" fn jack_port_register(
    client_handle: u32,
    _port_name: *const c_char,
    flags: u32,
) -> u32 {
    if client_handle == 0 {
        return 0;
    }
    with_rt_u32(|rt| match rt.port_register(client_handle - 1, flags) {
        Ok(pid) => pid.checked_add(1).unwrap_or(0),
        Err(_) => 0,
    })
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
    with_rt_u32(|rt| rt.port_flags(port_handle - 1).unwrap_or(0))
}

/// Returns `1` if `port_handle` is owned by `client_handle`, else `0`.
#[unsafe(no_mangle)]
pub extern "C" fn jack_port_is_mine(client_handle: u32, port_handle: u32) -> c_int {
    if client_handle == 0 || port_handle == 0 {
        return 0;
    }
    with_rt(|rt| i32::from(rt.port_is_mine(client_handle - 1, port_handle - 1)))
}

/// Returns the configured server sample rate in Hz.
#[unsafe(no_mangle)]
pub extern "C" fn jack_get_sample_rate(_client_handle: u32) -> u32 {
    with_rt_u32(|rt| rt.sample_rate())
}

/// Sets the sample rate if within `[8000, 384000]` Hz.
#[unsafe(no_mangle)]
pub extern "C" fn jack_set_sample_rate(_client_handle: u32, hz: u32) -> c_int {
    with_rt(|rt| {
        if rt.set_sample_rate(hz).is_ok() {
            0
        } else {
            -1
        }
    })
}

/// Returns the configured cycle buffer size in frames.
#[unsafe(no_mangle)]
pub extern "C" fn jack_get_buffer_size(_client_handle: u32) -> u32 {
    with_rt_u32(|rt| rt.buffer_size())
}

/// Sets the cycle buffer size if it is a power of two within `[16, 8192]`.
#[unsafe(no_mangle)]
pub extern "C" fn jack_set_buffer_size(_client_handle: u32, nframes: u32) -> c_int {
    with_rt(|rt| {
        if rt.set_buffer_size(nframes).is_ok() {
            0
        } else {
            -1
        }
    })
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
    with_rt_u32(|rt| rt.midi_event_count(port_handle - 1).unwrap_or(0))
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
