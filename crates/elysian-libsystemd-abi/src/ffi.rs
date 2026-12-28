//! Isolated `extern "C"` boundary exporting version-scripted `libsystemd.so.0`
//! (`LIBSYSTEMD_209+`) symbols with integer handle IDs, strict `NULL`/bounds/UTF-8
//! checks, `catch_unwind` isolation, and zero raw heap pointer dereferences.

use core::ffi::{c_char, c_int};
use core::ptr;
use std::panic::{AssertUnwindSafe, catch_unwind};

use elysian_systemd_client::{
    JournalPriority, MAX_BUS_NAME_LEN, MAX_NOTIFY_BYTES, parse_listen_env,
};

use crate::core::{
    AbiRuntime, SD_ERR_BADF, SD_ERR_FAULT, SD_ERR_INVAL, SD_ERR_NOBUFS, SD_ERR_NOENT,
    client_err_to_errno, global_runtime,
};

/// Opaque C handle representing an `sd_journal*` slot ID.
#[repr(C)]
pub struct SdJournalHandle {
    _private: [u8; 0],
}

/// Opaque C handle representing an `sd_bus*` slot ID.
#[repr(C)]
pub struct SdBusHandle {
    _private: [u8; 0],
}

/// Opaque C handle representing an `sd_event*` slot ID.
#[repr(C)]
pub struct SdEventHandle {
    _private: [u8; 0],
}

fn with_rt<F: FnOnce(&mut AbiRuntime) -> c_int>(f: F) -> c_int {
    catch_unwind(AssertUnwindSafe(|| match global_runtime().lock() {
        Ok(mut guard) => f(&mut guard),
        Err(_) => SD_ERR_FAULT,
    }))
    .unwrap_or(SD_ERR_FAULT)
}

fn handle_id<T>(ptr: *mut T) -> Option<usize> {
    let id = ptr.addr();
    if id == 0 { None } else { Some(id) }
}

/// Safely reads a bounded NUL-terminated UTF-8 C string.
///
/// # Safety
/// If `ptr` is non-null, it must point to valid readable memory containing a
/// NUL byte within `max_len + 1` bytes.
unsafe fn read_c_str_bounded<'a>(ptr: *const c_char, max_len: usize) -> Result<&'a str, c_int> {
    if ptr.is_null() {
        return Err(SD_ERR_INVAL);
    }
    let mut len = 0usize;
    while len <= max_len {
        // SAFETY: Caller guarantees `ptr` is readable up to the terminating NUL
        // byte within `max_len + 1` bytes.
        let b = unsafe { *ptr.add(len) as u8 };
        if b == 0 {
            // SAFETY: Bytes `0..len` were verified readable and non-NUL above.
            let slice = unsafe { core::slice::from_raw_parts(ptr.cast::<u8>(), len) };
            return core::str::from_utf8(slice).map_err(|_| SD_ERR_INVAL);
        }
        len += 1;
    }
    Err(SD_ERR_INVAL)
}

/// Safely copies a UTF-8 string plus trailing NUL byte into a caller buffer.
///
/// # Safety
/// If `dst` is non-null, it must be writable for at least `cap` bytes.
unsafe fn write_c_str(dst: *mut c_char, cap: usize, s: &str) -> c_int {
    if dst.is_null() || cap == 0 {
        return SD_ERR_INVAL;
    }
    let bytes = s.as_bytes();
    if bytes.len().saturating_add(1) > cap {
        return SD_ERR_NOBUFS;
    }
    let Ok(written) = c_int::try_from(bytes.len()) else {
        return SD_ERR_NOBUFS;
    };
    // SAFETY: Caller guarantees `dst` is writable for `cap >= bytes.len() + 1` bytes.
    unsafe {
        ptr::copy_nonoverlapping(bytes.as_ptr(), dst.cast::<u8>(), bytes.len());
        *dst.add(bytes.len()) = 0;
    }
    written
}

/// Exports `sd_notify(unset_environment, state)`.
///
/// # Safety
/// `state` must be `NULL` or a valid NUL-terminated string within [`MAX_NOTIFY_BYTES`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn sd_notify(unset_environment: c_int, state: *const c_char) -> c_int {
    // SAFETY: Forwarded with identical preconditions.
    unsafe { sd_pid_notify(0, unset_environment, state) }
}

/// Exports `sd_pid_notify(pid, unset_environment, state)`.
///
/// # Safety
/// `state` must be `NULL` or a valid NUL-terminated string within [`MAX_NOTIFY_BYTES`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn sd_pid_notify(
    pid: c_int,
    unset_environment: c_int,
    state: *const c_char,
) -> c_int {
    if pid < 0 {
        return SD_ERR_INVAL;
    }
    // SAFETY: Caller guarantees `state` is readable through NUL within `MAX_NOTIFY_BYTES`.
    let text = match unsafe { read_c_str_bounded(state, MAX_NOTIFY_BYTES) } {
        Ok(s) => s,
        Err(rc) => return rc,
    };
    with_rt(|rt| {
        match rt
            .notify
            .sd_pid_notify(pid as u32, unset_environment != 0, text)
        {
            Ok(true) => 1,
            Ok(false) => 0,
            Err(e) => client_err_to_errno(e),
        }
    })
}

/// Exports `sd_notify_barrier(unset_environment, timeout_usec)`.
#[unsafe(no_mangle)]
pub extern "C" fn sd_notify_barrier(unset_environment: c_int, timeout_usec: u64) -> c_int {
    with_rt(|rt| {
        if rt
            .notify
            .sd_notify_barrier(unset_environment != 0, timeout_usec)
        {
            1
        } else {
            0
        }
    })
}

/// Exports `sd_listen_fds(unset_environment)`.
#[unsafe(no_mangle)]
pub extern "C" fn sd_listen_fds(_unset_environment: c_int) -> c_int {
    catch_unwind(AssertUnwindSafe(|| {
        let cur_pid = std::process::id();
        let pid_env = std::env::var("LISTEN_PID").ok();
        let fds_env = std::env::var("LISTEN_FDS").ok();
        let names_env = std::env::var("LISTEN_FDNAMES").ok();
        match parse_listen_env(
            cur_pid,
            pid_env.as_deref(),
            fds_env.as_deref(),
            names_env.as_deref(),
        ) {
            Ok(entries) => entries.len() as c_int,
            Err(e) => client_err_to_errno(e),
        }
    }))
    .unwrap_or(SD_ERR_FAULT)
}

/// Exports `sd_listen_fds_with_names(unset_environment, names_out)`.
///
/// # Safety
/// If `names_out` is non-null, it must be writable for a single pointer value.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn sd_listen_fds_with_names(
    unset_environment: c_int,
    names_out: *mut *mut *mut c_char,
) -> c_int {
    if !names_out.is_null() {
        // SAFETY: Caller guarantees `names_out` is a valid writable pointer slot.
        unsafe {
            *names_out = ptr::null_mut();
        }
    }
    sd_listen_fds(unset_environment)
}

/// Exports `sd_journal_open(ret, flags)`.
///
/// # Safety
/// `ret` must be `NULL` or a valid writable pointer slot.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn sd_journal_open(ret: *mut *mut SdJournalHandle, _flags: c_int) -> c_int {
    if ret.is_null() {
        return SD_ERR_INVAL;
    }
    let mut created_id = 0usize;
    let rc = with_rt(|rt| match rt.open_journal() {
        Ok(id) => {
            created_id = id;
            0
        }
        Err(e) => client_err_to_errno(e),
    });
    if rc == 0 {
        // SAFETY: `ret` was verified non-null and caller guarantees writability.
        unsafe {
            *ret = ptr::without_provenance_mut(created_id);
        }
    }
    rc
}

/// Exports `sd_journal_close(j)`.
#[unsafe(no_mangle)]
pub extern "C" fn sd_journal_close(j: *mut SdJournalHandle) {
    if let Some(id) = handle_id(j) {
        let _ = with_rt(|rt| {
            rt.close_journal(id);
            0
        });
    }
}

/// Exports `sd_journal_next(j)`.
///
/// Advances the cursor for journal `j` and invalidates pointers previously
/// returned by [`sd_journal_get_data`] for that same handle `j` (matching
/// `libsystemd`'s documented cursor lifetime contract).
#[unsafe(no_mangle)]
pub extern "C" fn sd_journal_next(j: *mut SdJournalHandle) -> c_int {
    let Some(id) = handle_id(j) else {
        return SD_ERR_INVAL;
    };
    with_rt(|rt| {
        rt.journal_data_cache.remove(&id);
        match rt.journals.get_mut(&id) {
            Some(journal) => c_int::from(journal.next_entry()),
            None => SD_ERR_BADF,
        }
    })
}

/// Exports `sd_journal_print_str(priority, msg)` (non-variadic safe companion).
///
/// # Safety
/// `msg` must be `NULL` or a valid NUL-terminated UTF-8 string within [`MAX_NOTIFY_BYTES`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn sd_journal_print_str(priority: c_int, msg: *const c_char) -> c_int {
    let Some(prio) = JournalPriority::from_i32(priority) else {
        return SD_ERR_INVAL;
    };
    // SAFETY: Caller guarantees `msg` is readable through NUL within `MAX_NOTIFY_BYTES`.
    let text = match unsafe { read_c_str_bounded(msg, MAX_NOTIFY_BYTES) } {
        Ok(s) => s,
        Err(rc) => return rc,
    };
    with_rt(|rt| {
        if let Some((_, j)) = rt.journals.iter_mut().next() {
            match j.print(prio, text) {
                Ok(_) => 0,
                Err(e) => client_err_to_errno(e),
            }
        } else {
            0
        }
    })
}

/// Exports `sd_journal_get_data(j, field, data, length)`.
///
/// Returned bytes are stored as an immutable per-journal `Box<[u8]>` at a
/// fixed heap address, so pointers remain valid across multiple field lookups
/// on the same entry and across concurrent calls on other journal handles.
///
/// # Safety
/// - `field` must be a valid NUL-terminated string, and `data`/`length` must
///   be writable pointer slots when non-null.
/// - Callers must not dereference `*data` after calling [`sd_journal_next`] or
///   [`sd_journal_close`] on the same handle `j`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn sd_journal_get_data(
    j: *mut SdJournalHandle,
    field: *const c_char,
    data: *mut *const u8,
    length: *mut usize,
) -> c_int {
    let Some(id) = handle_id(j) else {
        return SD_ERR_INVAL;
    };
    if data.is_null() || length.is_null() {
        return SD_ERR_INVAL;
    }
    // SAFETY: Caller guarantees `field` is readable through NUL within 64 bytes.
    let key = match unsafe { read_c_str_bounded(field, 64) } {
        Ok(s) => s,
        Err(rc) => return rc,
    };
    let mut out_ptr: *const u8 = ptr::null();
    let mut out_len: usize = 0;
    let rc = with_rt(|rt| match rt.get_journal_data(id, key) {
        Ok((p, l)) => {
            out_ptr = p;
            out_len = l;
            0
        }
        Err(e) => e,
    });
    if rc == 0 {
        // SAFETY: `data` and `length` were verified non-null and writable.
        unsafe {
            *data = out_ptr;
            *length = out_len;
        }
    }
    rc
}

/// Exports `sd_bus_open(ret)`.
///
/// # Safety
/// `ret` must be `NULL` or a valid writable pointer slot.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn sd_bus_open(ret: *mut *mut SdBusHandle) -> c_int {
    if ret.is_null() {
        return SD_ERR_INVAL;
    }
    let mut created_id = 0usize;
    let rc = with_rt(|rt| match rt.open_bus() {
        Ok(id) => {
            created_id = id;
            0
        }
        Err(e) => client_err_to_errno(e),
    });
    if rc == 0 {
        // SAFETY: `ret` was verified non-null and writable.
        unsafe {
            *ret = ptr::without_provenance_mut(created_id);
        }
    }
    rc
}

/// Exports `sd_bus_ref(bus)`.
#[unsafe(no_mangle)]
pub extern "C" fn sd_bus_ref(bus: *mut SdBusHandle) -> *mut SdBusHandle {
    let Some(id) = handle_id(bus) else {
        return ptr::null_mut();
    };
    let rc = with_rt(|rt| match rt.buses.get_mut(&id) {
        Some(b) => match b.add_ref() {
            Ok(_) => 0,
            Err(e) => client_err_to_errno(e),
        },
        None => SD_ERR_BADF,
    });
    if rc == 0 { bus } else { ptr::null_mut() }
}

/// Exports `sd_bus_unref(bus)`.
#[unsafe(no_mangle)]
pub extern "C" fn sd_bus_unref(bus: *mut SdBusHandle) -> *mut SdBusHandle {
    let Some(id) = handle_id(bus) else {
        return ptr::null_mut();
    };
    let _ = with_rt(|rt| {
        let should_drop = rt.buses.get_mut(&id).is_some_and(|b| b.unref());
        if should_drop {
            rt.buses.remove(&id);
            crate::core::GLOBAL_LATCH.release_handle();
        }
        0
    });
    ptr::null_mut()
}

/// Exports `sd_bus_close(bus)`.
#[unsafe(no_mangle)]
pub extern "C" fn sd_bus_close(bus: *mut SdBusHandle) {
    if let Some(id) = handle_id(bus) {
        let _ = with_rt(|rt| {
            if let Some(b) = rt.buses.get_mut(&id) {
                b.close();
            }
            0
        });
    }
}

/// Exports `sd_bus_is_open(bus)`.
#[unsafe(no_mangle)]
pub extern "C" fn sd_bus_is_open(bus: *mut SdBusHandle) -> c_int {
    let Some(id) = handle_id(bus) else {
        return 0;
    };
    with_rt(|rt| c_int::from(rt.buses.get(&id).is_some_and(|b| b.is_open())))
}

/// Exports `sd_bus_send_method_call(bus, dest, path, iface, member)`.
///
/// # Safety
/// String parameters must be valid NUL-terminated UTF-8 strings within [`MAX_BUS_NAME_LEN`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn sd_bus_send_method_call(
    bus: *mut SdBusHandle,
    dest: *const c_char,
    path: *const c_char,
    iface: *const c_char,
    member: *const c_char,
) -> c_int {
    let Some(id) = handle_id(bus) else {
        return SD_ERR_INVAL;
    };
    // SAFETY: Caller guarantees each string is readable through NUL within `MAX_BUS_NAME_LEN`.
    let (d, p, i, m) = unsafe {
        let d = match read_c_str_bounded(dest, MAX_BUS_NAME_LEN) {
            Ok(s) => s,
            Err(rc) => return rc,
        };
        let p = match read_c_str_bounded(path, MAX_BUS_NAME_LEN) {
            Ok(s) => s,
            Err(rc) => return rc,
        };
        let i = match read_c_str_bounded(iface, MAX_BUS_NAME_LEN) {
            Ok(s) => s,
            Err(rc) => return rc,
        };
        let m = match read_c_str_bounded(member, MAX_BUS_NAME_LEN) {
            Ok(s) => s,
            Err(rc) => return rc,
        };
        (d, p, i, m)
    };
    with_rt(|rt| match rt.buses.get_mut(&id) {
        Some(b) => match b.send_method_call(d, p, i, m, &[]) {
            Ok(()) => 0,
            Err(e) => client_err_to_errno(e),
        },
        None => SD_ERR_BADF,
    })
}

/// Exports `sd_pid_get_session(pid, ret_buf, buf_len)` writing into caller buffer.
///
/// # Safety
/// `ret_buf` must be writable for at least `buf_len` bytes when non-null.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn sd_pid_get_session(
    pid: c_int,
    ret_buf: *mut c_char,
    buf_len: usize,
) -> c_int {
    if pid <= 0 {
        return SD_ERR_INVAL;
    }
    with_rt(|rt| match rt.login.pid_get_session(pid as u32) {
        // SAFETY: Caller guarantees `ret_buf` is writable for `buf_len` bytes.
        Some(s) => unsafe { write_c_str(ret_buf, buf_len, s) },
        None => SD_ERR_NOENT,
    })
}

/// Exports `sd_pid_get_unit(pid, ret_buf, buf_len)` writing into caller buffer.
///
/// # Safety
/// `ret_buf` must be writable for at least `buf_len` bytes when non-null.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn sd_pid_get_unit(
    pid: c_int,
    ret_buf: *mut c_char,
    buf_len: usize,
) -> c_int {
    if pid <= 0 {
        return SD_ERR_INVAL;
    }
    with_rt(|rt| match rt.login.pid_get_unit(pid as u32) {
        // SAFETY: Caller guarantees `ret_buf` is writable for `buf_len` bytes.
        Some(s) => unsafe { write_c_str(ret_buf, buf_len, s) },
        None => SD_ERR_NOENT,
    })
}

/// Exports `sd_session_is_active(session)`.
///
/// # Safety
/// `session` must be `NULL` or a valid NUL-terminated UTF-8 string within [`MAX_BUS_NAME_LEN`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn sd_session_is_active(session: *const c_char) -> c_int {
    // SAFETY: Caller guarantees `session` is readable through NUL within `MAX_BUS_NAME_LEN`.
    let sid = match unsafe { read_c_str_bounded(session, MAX_BUS_NAME_LEN) } {
        Ok(s) => s,
        Err(rc) => return rc,
    };
    with_rt(|rt| match rt.login.session_is_active(sid) {
        Some(active) => c_int::from(active),
        None => SD_ERR_NOENT,
    })
}

/// Exports `sd_seat_can_graphical(seat)`.
///
/// # Safety
/// `seat` must be `NULL` or a valid NUL-terminated UTF-8 string within [`MAX_BUS_NAME_LEN`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn sd_seat_can_graphical(seat: *const c_char) -> c_int {
    // SAFETY: Caller guarantees `seat` is readable through NUL within `MAX_BUS_NAME_LEN`.
    let sid = match unsafe { read_c_str_bounded(seat, MAX_BUS_NAME_LEN) } {
        Ok(s) => s,
        Err(rc) => return rc,
    };
    with_rt(|rt| match rt.login.seat_can_graphical(sid) {
        Some(ok) => c_int::from(ok),
        None => SD_ERR_NOENT,
    })
}

/// Exports `sd_event_new(ret)`.
///
/// # Safety
/// `ret` must be `NULL` or a valid writable pointer slot.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn sd_event_new(ret: *mut *mut SdEventHandle) -> c_int {
    if ret.is_null() {
        return SD_ERR_INVAL;
    }
    let mut created_id = 0usize;
    let rc = with_rt(|rt| match rt.new_event() {
        Ok(id) => {
            created_id = id;
            0
        }
        Err(e) => client_err_to_errno(e),
    });
    if rc == 0 {
        // SAFETY: `ret` was verified non-null and writable.
        unsafe {
            *ret = ptr::without_provenance_mut(created_id);
        }
    }
    rc
}

/// Exports `sd_event_ref(e)`.
#[unsafe(no_mangle)]
pub extern "C" fn sd_event_ref(e: *mut SdEventHandle) -> *mut SdEventHandle {
    let Some(id) = handle_id(e) else {
        return ptr::null_mut();
    };
    let rc = with_rt(|rt| match rt.events.get_mut(&id) {
        Some(ev) => match ev.add_ref() {
            Ok(_) => 0,
            Err(err) => client_err_to_errno(err),
        },
        None => SD_ERR_BADF,
    });
    if rc == 0 { e } else { ptr::null_mut() }
}

/// Exports `sd_event_unref(e)`.
#[unsafe(no_mangle)]
pub extern "C" fn sd_event_unref(e: *mut SdEventHandle) -> *mut SdEventHandle {
    let Some(id) = handle_id(e) else {
        return ptr::null_mut();
    };
    let _ = with_rt(|rt| {
        let should_drop = rt.events.get_mut(&id).is_some_and(|ev| ev.unref());
        if should_drop {
            rt.events.remove(&id);
            crate::core::GLOBAL_LATCH.release_handle();
        }
        0
    });
    ptr::null_mut()
}

/// Exports `sd_event_exit(e, code)`.
#[unsafe(no_mangle)]
pub extern "C" fn sd_event_exit(e: *mut SdEventHandle, code: c_int) -> c_int {
    let Some(id) = handle_id(e) else {
        return SD_ERR_INVAL;
    };
    with_rt(|rt| match rt.events.get_mut(&id) {
        Some(ev) => {
            ev.exit(code);
            0
        }
        None => SD_ERR_BADF,
    })
}

/// Exports `sd_event_get_exit_code(e, code_out)`.
///
/// # Safety
/// `code_out` must be `NULL` or a valid writable `c_int` slot.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn sd_event_get_exit_code(
    e: *mut SdEventHandle,
    code_out: *mut c_int,
) -> c_int {
    let Some(id) = handle_id(e) else {
        return SD_ERR_INVAL;
    };
    if code_out.is_null() {
        return SD_ERR_INVAL;
    }
    let mut val = 0i32;
    let rc = with_rt(|rt| match rt.events.get(&id) {
        Some(ev) => match ev.exit_code() {
            Some(c) => {
                val = c;
                0
            }
            None => SD_ERR_NOENT,
        },
        None => SD_ERR_BADF,
    });
    if rc == 0 {
        // SAFETY: `code_out` was verified non-null and writable.
        unsafe {
            *code_out = val;
        }
    }
    rc
}

/// Exports `sd_event_now(e, clock, usec_out)`.
///
/// # Safety
/// `usec_out` must be `NULL` or a valid writable `u64` slot.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn sd_event_now(
    e: *mut SdEventHandle,
    clock: c_int,
    usec_out: *mut u64,
) -> c_int {
    let Some(id) = handle_id(e) else {
        return SD_ERR_INVAL;
    };
    if usec_out.is_null() {
        return SD_ERR_INVAL;
    }
    let mut val = 0u64;
    let rc = with_rt(|rt| match rt.events.get(&id) {
        Some(ev) => match ev.now(clock) {
            Ok(ts) => {
                val = ts;
                0
            }
            Err(err) => client_err_to_errno(err),
        },
        None => SD_ERR_BADF,
    });
    if rc == 0 {
        // SAFETY: `usec_out` was verified non-null and writable.
        unsafe {
            *usec_out = val;
        }
    }
    rc
}
