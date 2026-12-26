//! Isolated `extern "C"` FFI boundary exporting `libpipewire-0.3.so.0`
//! entry points with null checks and `catch_unwind` on every call.

use core::ffi::{CStr, c_char, c_int, c_void};
use std::panic::{AssertUnwindSafe, catch_unwind};

#[cfg(not(all(test, loom)))]
use crate::core::GLOBAL_LATCH;
use crate::core::{ABI_PROP_MAX_BYTES, GLOBAL_RUNTIME, HandleKind};

/// Opaque `pw_main_loop` handle.
#[repr(C)]
pub struct PwMainLoop {
    _private: [u8; 0],
}

/// Opaque `pw_thread_loop` handle.
#[repr(C)]
pub struct PwThreadLoop {
    _private: [u8; 0],
}

/// Opaque `pw_context` handle.
#[repr(C)]
pub struct PwContext {
    _private: [u8; 0],
}

/// Opaque `pw_core` handle.
#[repr(C)]
pub struct PwCore {
    _private: [u8; 0],
}

/// Opaque `pw_stream` handle.
#[repr(C)]
pub struct PwStream {
    _private: [u8; 0],
}

/// Opaque `pw_filter` handle.
#[repr(C)]
pub struct PwFilter {
    _private: [u8; 0],
}

/// Opaque `pw_properties` handle.
#[repr(C)]
pub struct PwPropertiesHandle {
    _private: [u8; 0],
}

/// Opaque `pw_registry` handle.
#[repr(C)]
pub struct PwRegistry {
    _private: [u8; 0],
}

fn read_cstr_checked(ptr: *const c_char) -> Option<String> {
    if ptr.is_null() {
        return None;
    }
    // SAFETY: `ptr` is non-null; caller must supply valid NUL-terminated memory
    // because `CStr::from_ptr` scans until NUL before the `ABI_PROP_MAX_BYTES`
    // length check executes.
    let bytes = unsafe { CStr::from_ptr(ptr).to_bytes() };
    if bytes.len() > ABI_PROP_MAX_BYTES {
        return None;
    }
    core::str::from_utf8(bytes).ok().map(String::from)
}

fn alloc_handle<T>(kind: HandleKind) -> *mut T {
    catch_unwind(AssertUnwindSafe(|| {
        GLOBAL_RUNTIME
            .lock()
            .ok()
            .and_then(|mut rt| rt.alloc(kind).ok())
            .map(core::ptr::without_provenance_mut)
            .unwrap_or(core::ptr::null_mut())
    }))
    .unwrap_or(core::ptr::null_mut())
}

fn destroy_handle<T>(ptr: *mut T, kind: HandleKind) {
    if ptr.is_null() {
        return;
    }
    let _ = catch_unwind(AssertUnwindSafe(|| {
        if let Ok(mut rt) = GLOBAL_RUNTIME.lock() {
            let _ = rt.destroy(ptr.addr(), kind);
        }
    }));
}

fn set_handle_active<T>(ptr: *mut T, kind: HandleKind, active: bool) -> c_int {
    if ptr.is_null() {
        return -22; // -EINVAL
    }
    catch_unwind(AssertUnwindSafe(|| {
        GLOBAL_RUNTIME
            .lock()
            .ok()
            .and_then(|mut rt| rt.set_active(ptr.addr(), kind, active).ok())
            .map(|()| 0)
            .unwrap_or(-22)
    }))
    .unwrap_or(-14) // -EFAULT
}

/// Initializes the `libpipewire-0.3` runtime.
#[unsafe(no_mangle)]
pub extern "C" fn pw_init(_argc: *mut c_int, _argv: *mut *mut *mut c_char) {
    #[cfg(not(all(test, loom)))]
    let _ = catch_unwind(AssertUnwindSafe(|| {
        let _ = GLOBAL_LATCH.init();
    }));
}

/// Deinitializes the `libpipewire-0.3` runtime.
#[unsafe(no_mangle)]
pub extern "C" fn pw_deinit() {
    #[cfg(not(all(test, loom)))]
    let _ = catch_unwind(AssertUnwindSafe(|| {
        let _ = GLOBAL_LATCH.deinit();
    }));
}

/// Allocates a new `pw_main_loop`.
#[unsafe(no_mangle)]
pub extern "C" fn pw_main_loop_new(_props: *const c_void) -> *mut PwMainLoop {
    alloc_handle(HandleKind::MainLoop)
}

/// Runs a `pw_main_loop` instance.
#[unsafe(no_mangle)]
pub extern "C" fn pw_main_loop_run(l: *mut PwMainLoop) -> c_int {
    set_handle_active(l, HandleKind::MainLoop, true)
}

/// Signals a `pw_main_loop` instance to quit.
#[unsafe(no_mangle)]
pub extern "C" fn pw_main_loop_quit(l: *mut PwMainLoop) -> c_int {
    set_handle_active(l, HandleKind::MainLoop, false)
}

/// Destroys a `pw_main_loop` instance.
#[unsafe(no_mangle)]
pub extern "C" fn pw_main_loop_destroy(l: *mut PwMainLoop) {
    destroy_handle(l, HandleKind::MainLoop);
}

/// Allocates a new `pw_thread_loop`.
#[unsafe(no_mangle)]
pub extern "C" fn pw_thread_loop_new(
    _name: *const c_char,
    _props: *const c_void,
) -> *mut PwThreadLoop {
    alloc_handle(HandleKind::ThreadLoop)
}

/// Starts a `pw_thread_loop`.
#[unsafe(no_mangle)]
pub extern "C" fn pw_thread_loop_start(l: *mut PwThreadLoop) -> c_int {
    set_handle_active(l, HandleKind::ThreadLoop, true)
}

/// Stops a `pw_thread_loop`.
#[unsafe(no_mangle)]
pub extern "C" fn pw_thread_loop_stop(l: *mut PwThreadLoop) {
    let _ = set_handle_active(l, HandleKind::ThreadLoop, false);
}

/// Destroys a `pw_thread_loop`.
#[unsafe(no_mangle)]
pub extern "C" fn pw_thread_loop_destroy(l: *mut PwThreadLoop) {
    destroy_handle(l, HandleKind::ThreadLoop);
}

/// Allocates a new `pw_context`.
#[unsafe(no_mangle)]
pub extern "C" fn pw_context_new(
    _loop_ptr: *mut c_void,
    _props: *mut PwPropertiesHandle,
    _user_data_size: usize,
) -> *mut PwContext {
    alloc_handle(HandleKind::Context)
}

/// Connects a `pw_context` and returns a `pw_core` handle.
#[unsafe(no_mangle)]
pub extern "C" fn pw_context_connect(
    ctx: *mut PwContext,
    _props: *mut PwPropertiesHandle,
    _user_data_size: usize,
) -> *mut PwCore {
    if ctx.is_null() {
        return core::ptr::null_mut();
    }
    alloc_handle(HandleKind::Core)
}

/// Destroys a `pw_context`.
#[unsafe(no_mangle)]
pub extern "C" fn pw_context_destroy(ctx: *mut PwContext) {
    destroy_handle(ctx, HandleKind::Context);
}

/// Disconnects and destroys a `pw_core`.
#[unsafe(no_mangle)]
pub extern "C" fn pw_core_disconnect(core_ptr: *mut PwCore) -> c_int {
    if core_ptr.is_null() {
        return -22;
    }
    destroy_handle(core_ptr, HandleKind::Core);
    0
}

/// Allocates a new `pw_stream`.
#[unsafe(no_mangle)]
pub extern "C" fn pw_stream_new(
    core_ptr: *mut PwCore,
    _name: *const c_char,
    _props: *mut PwPropertiesHandle,
) -> *mut PwStream {
    if core_ptr.is_null() {
        return core::ptr::null_mut();
    }
    alloc_handle(HandleKind::Stream)
}

/// Connects a `pw_stream`.
#[unsafe(no_mangle)]
pub extern "C" fn pw_stream_connect(
    stream: *mut PwStream,
    _direction: c_int,
    _target_id: u32,
    _flags: c_int,
    _params: *const *const c_void,
    _n_params: u32,
) -> c_int {
    set_handle_active(stream, HandleKind::Stream, true)
}

/// Disconnects a `pw_stream`.
#[unsafe(no_mangle)]
pub extern "C" fn pw_stream_disconnect(stream: *mut PwStream) -> c_int {
    set_handle_active(stream, HandleKind::Stream, false)
}

/// Destroys a `pw_stream`.
#[unsafe(no_mangle)]
pub extern "C" fn pw_stream_destroy(stream: *mut PwStream) {
    destroy_handle(stream, HandleKind::Stream);
}

/// Allocates a new `pw_filter`.
#[unsafe(no_mangle)]
pub extern "C" fn pw_filter_new(
    core_ptr: *mut PwCore,
    _name: *const c_char,
    _props: *mut PwPropertiesHandle,
) -> *mut PwFilter {
    if core_ptr.is_null() {
        return core::ptr::null_mut();
    }
    alloc_handle(HandleKind::Filter)
}

/// Connects a `pw_filter`.
#[unsafe(no_mangle)]
pub extern "C" fn pw_filter_connect(
    filter: *mut PwFilter,
    _flags: c_int,
    _params: *const *const c_void,
    _n_params: u32,
) -> c_int {
    set_handle_active(filter, HandleKind::Filter, true)
}

/// Disconnects a `pw_filter`.
#[unsafe(no_mangle)]
pub extern "C" fn pw_filter_disconnect(filter: *mut PwFilter) -> c_int {
    set_handle_active(filter, HandleKind::Filter, false)
}

/// Destroys a `pw_filter`.
#[unsafe(no_mangle)]
pub extern "C" fn pw_filter_destroy(filter: *mut PwFilter) {
    destroy_handle(filter, HandleKind::Filter);
}

/// Allocates a new `pw_properties` dictionary.
#[unsafe(no_mangle)]
pub extern "C" fn pw_properties_new(
    _key: *const c_char,
    _value: *const c_char,
) -> *mut PwPropertiesHandle {
    alloc_handle(HandleKind::Properties)
}

/// Inserts or updates a UTF-8 key/value pair on `pw_properties`.
#[unsafe(no_mangle)]
pub extern "C" fn pw_properties_set(
    props: *mut PwPropertiesHandle,
    key: *const c_char,
    value: *const c_char,
) -> c_int {
    if props.is_null() {
        return -22;
    }
    catch_unwind(AssertUnwindSafe(|| {
        let Some(k) = read_cstr_checked(key) else {
            return -22;
        };
        let Some(v) = read_cstr_checked(value) else {
            return -22;
        };
        GLOBAL_RUNTIME
            .lock()
            .ok()
            .and_then(|mut rt| rt.prop_set(props.addr(), &k, &v).ok())
            .map(|()| 0)
            .unwrap_or(-22)
    }))
    .unwrap_or(-14)
}

/// Looks up a property value pointer by key on `pw_properties`.
///
/// The returned pointer is invalidated by `pw_properties_set` on the same key
/// or `pw_properties_free`; concurrent readers/writers require external sync.
#[unsafe(no_mangle)]
pub extern "C" fn pw_properties_get(
    props: *mut PwPropertiesHandle,
    key: *const c_char,
) -> *const c_char {
    if props.is_null() {
        return core::ptr::null();
    }
    catch_unwind(AssertUnwindSafe(|| {
        let Some(k) = read_cstr_checked(key) else {
            return core::ptr::null();
        };
        GLOBAL_RUNTIME
            .lock()
            .ok()
            .and_then(|rt| rt.prop_get(props.addr(), &k))
            .unwrap_or(core::ptr::null())
    }))
    .unwrap_or(core::ptr::null())
}

/// Frees a `pw_properties` dictionary.
#[unsafe(no_mangle)]
pub extern "C" fn pw_properties_free(props: *mut PwPropertiesHandle) {
    destroy_handle(props, HandleKind::Properties);
}

/// Allocates a registry binding handle.
#[unsafe(no_mangle)]
pub extern "C" fn pw_registry_bind(
    reg: *mut PwRegistry,
    _id: u32,
    _type_uri: *const c_char,
    _version: u32,
    _user_data_size: usize,
) -> *mut c_void {
    if reg.is_null() {
        return core::ptr::null_mut();
    }
    alloc_handle(HandleKind::Stream)
}

/// Destroys a `pw_registry` handle.
#[unsafe(no_mangle)]
pub extern "C" fn pw_registry_destroy(reg: *mut PwRegistry) {
    destroy_handle(reg, HandleKind::Registry);
}
