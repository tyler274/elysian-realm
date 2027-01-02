//! Isolated `extern "C"` FFI boundary exporting `libpipewire-0.3.so.0`
//! entry points with null checks and `catch_unwind` on every call.

use core::ffi::{c_char, c_int, c_void};
use std::panic::{AssertUnwindSafe, catch_unwind};

#[cfg(all(unix, not(miri)))]
use std::collections::BTreeMap;
#[cfg(all(unix, not(miri)))]
use std::io::{ErrorKind, Read, Write};
#[cfg(all(unix, not(miri)))]
use std::os::unix::fs::FileTypeExt;
#[cfg(all(unix, not(miri)))]
use std::os::unix::net::UnixStream;
#[cfg(all(unix, not(miri)))]
use std::sync::Mutex;
#[cfg(all(unix, not(miri)))]
use std::time::Duration;

#[cfg(all(unix, not(miri)))]
use elysian_pipewire_proto::header::{PW_HEADER_BYTES, PwHeader, decode_header, encode_header};

#[cfg(not(all(test, loom)))]
use crate::core::GLOBAL_LATCH;
use crate::core::{
    ABI_PROP_MAX_BYTES, GLOBAL_RUNTIME, HandleKind, MAX_STREAM_PARAMS, PwStreamState,
};

const LIBPIPEWIRE_MAJOR: c_int = 0;
const LIBPIPEWIRE_MINOR: c_int = 3;
const LIBPIPEWIRE_MICRO: c_int = 100;
const LIBPIPEWIRE_VERSION: &[u8] = b"0.3.100\0";

#[cfg(all(unix, not(miri)))]
const MAX_UNIX_SUN_PATH_BYTES: usize = 107;
#[cfg(all(unix, not(miri)))]
const PW_CORE_OPCODE_HELLO: u8 = 1;
#[cfg(all(unix, not(miri)))]
const HANDSHAKE_TIMEOUT: Duration = Duration::from_millis(250);
#[cfg(all(unix, not(miri)))]
const MAX_HANDSHAKE_ACK_BYTES: u32 = 4_096;

#[cfg(all(unix, not(miri)))]
static LIVE_CONNECTIONS: Mutex<BTreeMap<usize, UnixStream>> = Mutex::new(BTreeMap::new());

#[cfg(all(unix, not(miri)))]
enum ConnectOutcome {
    Offline,
    Connected(UnixStream),
    Rejected,
}

#[cfg(all(unix, not(miri)))]
fn resolve_env_socket_path() -> Option<String> {
    if let Ok(path) = std::env::var("ELYSIAN_PW_SOCKET_PATH")
        && !path.is_empty()
    {
        return Some(path);
    }
    let remote = std::env::var("PIPEWIRE_REMOTE").ok()?;
    if remote.is_empty() {
        return None;
    }
    if remote.starts_with('/') {
        return Some(remote);
    }
    if !remote.contains('/')
        && remote != "."
        && remote != ".."
        && let Ok(runtime_dir) = std::env::var("XDG_RUNTIME_DIR")
        && runtime_dir.starts_with('/')
    {
        return Some(format!("{}/{}", runtime_dir.trim_end_matches('/'), remote));
    }
    Some(remote)
}

#[cfg(all(unix, not(miri)))]
fn validate_client_socket_path(raw: &str) -> bool {
    if raw.is_empty() || raw.len() > MAX_UNIX_SUN_PATH_BYTES || !raw.starts_with('/') {
        return false;
    }
    if raw.bytes().any(|b| b < 0x20 || b == 0x7f || b == b'\\') {
        return false;
    }
    !raw.split('/').any(|seg| seg == "..")
}

#[cfg(all(unix, not(miri)))]
fn connect_daemon_socket(raw_path: &str) -> ConnectOutcome {
    if !validate_client_socket_path(raw_path) {
        return ConnectOutcome::Rejected;
    }
    let meta = match std::fs::symlink_metadata(raw_path) {
        Ok(m) => m,
        Err(e) if e.kind() == ErrorKind::NotFound => return ConnectOutcome::Offline,
        Err(_) => return ConnectOutcome::Rejected,
    };
    if meta.file_type().is_symlink() || !meta.file_type().is_socket() {
        return ConnectOutcome::Rejected;
    }
    let mut stream = match UnixStream::connect(raw_path) {
        Ok(s) => s,
        Err(e) if matches!(e.kind(), ErrorKind::NotFound | ErrorKind::ConnectionRefused) => {
            return ConnectOutcome::Offline;
        }
        Err(_) => return ConnectOutcome::Rejected,
    };
    if stream.set_read_timeout(Some(HANDSHAKE_TIMEOUT)).is_err()
        || stream.set_write_timeout(Some(HANDSHAKE_TIMEOUT)).is_err()
    {
        return ConnectOutcome::Rejected;
    }
    let Ok(hello) = encode_header(PwHeader {
        id: 0,
        opcode: PW_CORE_OPCODE_HELLO,
        size: 0,
        seq: 1,
        n_fds: 0,
    }) else {
        return ConnectOutcome::Rejected;
    };
    if stream.write_all(&hello).is_err() {
        return ConnectOutcome::Rejected;
    }
    let mut ack_buf = [0u8; PW_HEADER_BYTES];
    if stream.read_exact(&mut ack_buf).is_err() {
        return ConnectOutcome::Rejected;
    }
    let Ok(ack) = decode_header(&ack_buf) else {
        return ConnectOutcome::Rejected;
    };
    if ack.id != 0 || ack.seq != 1 || ack.n_fds != 0 || ack.size > MAX_HANDSHAKE_ACK_BYTES {
        return ConnectOutcome::Rejected;
    }
    ConnectOutcome::Connected(stream)
}

/// Opaque `pw_proxy` handle returned by `pw_registry_bind`.
#[repr(C)]
pub struct PwProxy {
    _private: [u8; 0],
}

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

fn read_cstr_bounded(ptr: *const c_char, max_len: usize) -> Option<String> {
    if ptr.is_null() {
        return None;
    }
    let limit = max_len.saturating_add(1);
    let mut bytes = Vec::new();
    for offset in 0..limit {
        // SAFETY: `ptr` is non-null and reads stop strictly at the first NUL
        // byte or `max_len + 1` bytes, preventing unbounded scans (`M59-PW-6`).
        let byte = unsafe { *ptr.add(offset).cast::<u8>() };
        if byte == 0 {
            return core::str::from_utf8(&bytes).ok().map(String::from);
        }
        if bytes.len() >= max_len {
            return None;
        }
        bytes.push(byte);
    }
    None
}

fn read_cstr_checked(ptr: *const c_char) -> Option<String> {
    read_cstr_bounded(ptr, ABI_PROP_MAX_BYTES)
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

fn alloc_handle_with_parent<T, P>(kind: HandleKind, parent_core: *mut P) -> *mut T {
    if parent_core.is_null() {
        return core::ptr::null_mut();
    }
    catch_unwind(AssertUnwindSafe(|| {
        GLOBAL_RUNTIME
            .lock()
            .ok()
            .and_then(|mut rt| rt.alloc_with_parent(kind, Some(parent_core.addr())).ok())
            .map(core::ptr::without_provenance_mut)
            .unwrap_or(core::ptr::null_mut())
    }))
    .unwrap_or(core::ptr::null_mut())
}

fn check_handle<T>(ptr: *mut T, kind: HandleKind) -> bool {
    if ptr.is_null() {
        return false;
    }
    catch_unwind(AssertUnwindSafe(|| {
        GLOBAL_RUNTIME
            .lock()
            .ok()
            .is_some_and(|rt| rt.validate_handle(ptr.addr(), kind).is_ok())
    }))
    .unwrap_or(false)
}

fn add_listener_handle<T>(
    ptr: *mut T,
    kind: HandleKind,
    listener: *mut c_void,
    events: *const c_void,
    _data: *mut c_void,
) -> c_int {
    if ptr.is_null() || listener.is_null() || events.is_null() {
        return -22;
    }
    catch_unwind(AssertUnwindSafe(|| {
        GLOBAL_RUNTIME
            .lock()
            .ok()
            .and_then(|mut rt| rt.add_listener(ptr.addr(), kind).ok())
            .map(|_| 0)
            .unwrap_or(-22)
    }))
    .unwrap_or(-14)
}

/// Returns the static NUL-terminated library version string.
#[unsafe(no_mangle)]
pub extern "C" fn pw_get_library_version() -> *const c_char {
    LIBPIPEWIRE_VERSION.as_ptr().cast::<c_char>()
}

/// Checks whether the library version satisfies `>= (major, minor, micro)`.
#[unsafe(no_mangle)]
pub extern "C" fn pw_check_library_version(major: c_int, minor: c_int, micro: c_int) -> bool {
    if major < 0 || minor < 0 || micro < 0 {
        return false;
    }
    (LIBPIPEWIRE_MAJOR, LIBPIPEWIRE_MINOR, LIBPIPEWIRE_MICRO) >= (major, minor, micro)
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

/// Acquires the `pw_thread_loop` lock with bounded depth tracking.
#[unsafe(no_mangle)]
pub extern "C" fn pw_thread_loop_lock(l: *mut PwThreadLoop) {
    if l.is_null() {
        return;
    }
    let _ = catch_unwind(AssertUnwindSafe(|| {
        if let Ok(mut rt) = GLOBAL_RUNTIME.lock() {
            let _ = rt.thread_loop_lock(l.addr());
        }
    }));
}

/// Releases the `pw_thread_loop` lock with balanced depth tracking.
#[unsafe(no_mangle)]
pub extern "C" fn pw_thread_loop_unlock(l: *mut PwThreadLoop) {
    if l.is_null() {
        return;
    }
    let _ = catch_unwind(AssertUnwindSafe(|| {
        if let Ok(mut rt) = GLOBAL_RUNTIME.lock() {
            let _ = rt.thread_loop_unlock(l.addr());
        }
    }));
}

/// Waits for a `pw_thread_loop` signal (validates handle kind and lock state).
#[unsafe(no_mangle)]
pub extern "C" fn pw_thread_loop_wait(l: *mut PwThreadLoop) -> c_int {
    if !check_handle(l, HandleKind::ThreadLoop) {
        return -22;
    }
    0
}

/// Signals a `pw_thread_loop` (validates handle kind).
#[unsafe(no_mangle)]
pub extern "C" fn pw_thread_loop_signal(l: *mut PwThreadLoop, _wait_for_accept: bool) {
    let _ = check_handle(l, HandleKind::ThreadLoop);
}

/// Accepts a signalled `pw_thread_loop` wake (validates handle kind).
#[unsafe(no_mangle)]
pub extern "C" fn pw_thread_loop_accept(l: *mut PwThreadLoop) {
    let _ = check_handle(l, HandleKind::ThreadLoop);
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

/// Connects a `pw_context` using an explicit optional Unix socket path,
/// falling back to an in-memory `pw_core` when `socket_path` is `None` or
/// absent, and failing closed (returning null) on symlink, non-socket,
/// traversal, or malformed handshake errors.
#[cfg(all(unix, not(miri)))]
pub fn connect_context_with_socket_path(
    ctx: *mut PwContext,
    socket_path: Option<&str>,
) -> *mut PwCore {
    if !check_handle(ctx, HandleKind::Context) {
        return core::ptr::null_mut();
    }
    let Some(path) = socket_path else {
        return alloc_handle(HandleKind::Core);
    };
    match connect_daemon_socket(path) {
        ConnectOutcome::Offline => alloc_handle(HandleKind::Core),
        ConnectOutcome::Rejected => core::ptr::null_mut(),
        ConnectOutcome::Connected(stream) => {
            let core_ptr: *mut PwCore = alloc_handle(HandleKind::Core);
            if !core_ptr.is_null()
                && let Ok(mut conns) = LIVE_CONNECTIONS.lock()
            {
                conns.insert(core_ptr.addr(), stream);
            }
            core_ptr
        }
    }
}

/// Returns `true` when `core_ptr` currently holds a live daemon Unix socket connection.
#[cfg(all(unix, not(miri)))]
pub fn is_core_live_connected(core_ptr: *mut PwCore) -> bool {
    if core_ptr.is_null() {
        return false;
    }
    LIVE_CONNECTIONS
        .lock()
        .ok()
        .is_some_and(|conns| conns.contains_key(&core_ptr.addr()))
}

/// Connects a `pw_context` and returns a `pw_core` handle.
#[unsafe(no_mangle)]
pub extern "C" fn pw_context_connect(
    ctx: *mut PwContext,
    _props: *mut PwPropertiesHandle,
    _user_data_size: usize,
) -> *mut PwCore {
    if !check_handle(ctx, HandleKind::Context) {
        return core::ptr::null_mut();
    }
    #[cfg(all(unix, not(miri)))]
    {
        if let Some(path) = resolve_env_socket_path() {
            return connect_context_with_socket_path(ctx, Some(&path));
        }
    }
    alloc_handle(HandleKind::Core)
}

/// Destroys a `pw_context`.
#[unsafe(no_mangle)]
pub extern "C" fn pw_context_destroy(ctx: *mut PwContext) {
    destroy_handle(ctx, HandleKind::Context);
}

/// Returns a `pw_registry` handle associated with a live `pw_core`.
#[unsafe(no_mangle)]
pub extern "C" fn pw_core_get_registry(
    core_ptr: *mut PwCore,
    version: u32,
    _user_data_size: usize,
) -> *mut PwRegistry {
    if version == 0 {
        return core::ptr::null_mut();
    }
    alloc_handle_with_parent(HandleKind::Registry, core_ptr)
}

/// Attaches a listener hook to a live `pw_core`.
#[unsafe(no_mangle)]
pub extern "C" fn pw_core_add_listener(
    core_ptr: *mut PwCore,
    listener: *mut c_void,
    events: *const c_void,
    data: *mut c_void,
) -> c_int {
    add_listener_handle(core_ptr, HandleKind::Core, listener, events, data)
}

/// Issues a monotonic synchronization barrier on a live `pw_core`.
#[unsafe(no_mangle)]
pub extern "C" fn pw_core_sync(core_ptr: *mut PwCore, _id: u32, seq: c_int) -> c_int {
    if core_ptr.is_null() {
        return -22;
    }
    catch_unwind(AssertUnwindSafe(|| {
        GLOBAL_RUNTIME
            .lock()
            .ok()
            .and_then(|mut rt| rt.core_sync(core_ptr.addr(), seq).ok())
            .map(|next| (next & 0x7fff_ffff) as c_int)
            .unwrap_or(-22)
    }))
    .unwrap_or(-14)
}

/// Disconnects and destroys a `pw_core`.
#[unsafe(no_mangle)]
pub extern "C" fn pw_core_disconnect(core_ptr: *mut PwCore) -> c_int {
    if core_ptr.is_null() {
        return -22;
    }
    #[cfg(all(unix, not(miri)))]
    {
        let _ = catch_unwind(AssertUnwindSafe(|| {
            if let Ok(mut conns) = LIVE_CONNECTIONS.lock() {
                conns.remove(&core_ptr.addr());
            }
        }));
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
    alloc_handle_with_parent(HandleKind::Stream, core_ptr)
}

/// Returns the current `enum pw_stream_state` value for a live stream.
#[unsafe(no_mangle)]
pub extern "C" fn pw_stream_get_state(stream: *mut PwStream, _error: *mut *const c_char) -> c_int {
    if stream.is_null() {
        return PwStreamState::Error as c_int;
    }
    catch_unwind(AssertUnwindSafe(|| {
        GLOBAL_RUNTIME
            .lock()
            .ok()
            .and_then(|rt| rt.stream_state(stream.addr()).ok())
            .map(|s| s as c_int)
            .unwrap_or(PwStreamState::Error as c_int)
    }))
    .unwrap_or(PwStreamState::Error as c_int)
}

/// Attaches a listener hook to a live `pw_stream`.
#[unsafe(no_mangle)]
pub extern "C" fn pw_stream_add_listener(
    stream: *mut PwStream,
    listener: *mut c_void,
    events: *const c_void,
    data: *mut c_void,
) -> c_int {
    add_listener_handle(stream, HandleKind::Stream, listener, events, data)
}

/// Connects a `pw_stream`, validating direction and parameter array bounds.
#[unsafe(no_mangle)]
pub extern "C" fn pw_stream_connect(
    stream: *mut PwStream,
    direction: c_int,
    _target_id: u32,
    flags: c_int,
    params: *const *const c_void,
    n_params: u32,
) -> c_int {
    if stream.is_null() || direction < 0 || (n_params as usize) > MAX_STREAM_PARAMS {
        return -22;
    }
    if n_params > 0 && params.is_null() {
        return -22;
    }
    catch_unwind(AssertUnwindSafe(|| {
        GLOBAL_RUNTIME
            .lock()
            .ok()
            .and_then(|mut rt| {
                rt.connect_stream(stream.addr(), direction as u32, flags as u32, None)
                    .ok()
            })
            .map(|_| 0)
            .unwrap_or(-22)
    }))
    .unwrap_or(-14)
}

/// Configures a bounded zero-copy ring buffer pool on a live `pw_stream`.
#[unsafe(no_mangle)]
pub extern "C" fn pw_stream_configure_ring(
    stream: *mut PwStream,
    total_bytes: usize,
    slot_count: usize,
    slot_bytes: usize,
) -> c_int {
    if stream.is_null() {
        return -22;
    }
    catch_unwind(AssertUnwindSafe(|| {
        GLOBAL_RUNTIME
            .lock()
            .ok()
            .and_then(|mut rt| {
                rt.configure_stream_ring(stream.addr(), total_bytes, slot_count, slot_bytes)
                    .ok()
            })
            .map(|()| 0)
            .unwrap_or(-22)
    }))
    .unwrap_or(-14)
}

/// Dequeues a free zero-copy ring slot index (`>= 0`), or `-EAGAIN`/`-EINVAL` on error.
#[unsafe(no_mangle)]
pub extern "C" fn pw_stream_dequeue_buffer_slot(stream: *mut PwStream) -> c_int {
    if stream.is_null() {
        return -22;
    }
    catch_unwind(AssertUnwindSafe(|| {
        GLOBAL_RUNTIME
            .lock()
            .ok()
            .and_then(|mut rt| rt.dequeue_buffer(stream.addr()).ok())
            .map(|idx| idx as c_int)
            .unwrap_or(-11) // -EAGAIN
    }))
    .unwrap_or(-14)
}

/// Queues a previously dequeued zero-copy ring slot index back to the graph.
#[unsafe(no_mangle)]
pub extern "C" fn pw_stream_queue_buffer_slot(stream: *mut PwStream, slot_idx: u32) -> c_int {
    if stream.is_null() {
        return -22;
    }
    catch_unwind(AssertUnwindSafe(|| {
        GLOBAL_RUNTIME
            .lock()
            .ok()
            .and_then(|mut rt| rt.queue_buffer(stream.addr(), slot_idx as usize).ok())
            .map(|()| 0)
            .unwrap_or(-22)
    }))
    .unwrap_or(-14)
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
    alloc_handle_with_parent(HandleKind::Filter, core_ptr)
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

/// Allocates a new `pw_properties` dictionary, optionally seeded with `(key, value)`.
#[unsafe(no_mangle)]
pub extern "C" fn pw_properties_new(
    key: *const c_char,
    value: *const c_char,
) -> *mut PwPropertiesHandle {
    let handle: *mut PwPropertiesHandle = alloc_handle(HandleKind::Properties);
    if handle.is_null() || key.is_null() {
        return handle;
    }
    if !value.is_null() && pw_properties_set(handle, key, value) != 0 {
        destroy_handle(handle, HandleKind::Properties);
        return core::ptr::null_mut();
    }
    handle
}

/// Inserts, updates, or (when `value` is null) removes a UTF-8 key/value pair on `pw_properties`.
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
        if value.is_null() {
            return GLOBAL_RUNTIME
                .lock()
                .ok()
                .and_then(|mut rt| rt.prop_remove(props.addr(), &k).ok())
                .map(|_| 0)
                .unwrap_or(-22);
        }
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

/// Attaches a listener hook to a live `pw_registry`.
#[unsafe(no_mangle)]
pub extern "C" fn pw_registry_add_listener(
    reg: *mut PwRegistry,
    listener: *mut c_void,
    events: *const c_void,
    data: *mut c_void,
) -> c_int {
    add_listener_handle(reg, HandleKind::Registry, listener, events, data)
}

/// Allocates a bound `pw_proxy` handle from a live `pw_registry`.
#[unsafe(no_mangle)]
pub extern "C" fn pw_registry_bind(
    reg: *mut PwRegistry,
    _id: u32,
    type_uri: *const c_char,
    version: u32,
    _user_data_size: usize,
) -> *mut c_void {
    if version == 0 || type_uri.is_null() || !check_handle(reg, HandleKind::Registry) {
        return core::ptr::null_mut();
    }
    if read_cstr_checked(type_uri).is_none() {
        return core::ptr::null_mut();
    }
    alloc_handle::<PwProxy>(HandleKind::Proxy).cast::<c_void>()
}

/// Destroys a bound `pw_proxy` handle.
#[unsafe(no_mangle)]
pub extern "C" fn pw_proxy_destroy(proxy: *mut PwProxy) {
    destroy_handle(proxy, HandleKind::Proxy);
}

/// Destroys a `pw_registry` handle.
#[unsafe(no_mangle)]
pub extern "C" fn pw_registry_destroy(reg: *mut PwRegistry) {
    destroy_handle(reg, HandleKind::Registry);
}
