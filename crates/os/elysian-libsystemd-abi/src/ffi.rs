//! Isolated `extern "C"` boundary exporting version-scripted `libsystemd.so.0`
//! (`LIBSYSTEMD_209`..`LIBSYSTEMD_254`) symbols with integer handle IDs, strict
//! `NULL`/bounds/UTF-8 checks, `catch_unwind` isolation, and zero foreign
//! `malloc`/`free` mixing.

use core::ffi::{c_char, c_int};
use core::ptr;
use std::panic::{AssertUnwindSafe, catch_unwind};

use elysian_systemd_client::{
    JournalPriority, MAX_BUS_NAME_LEN, MAX_JOURNAL_FIELD_BYTES, MAX_NOTIFY_BYTES, parse_listen_env,
};

use crate::core::{
    AbiRuntime, DatagramSendStatus, SD_ERR_BADF, SD_ERR_FAULT, SD_ERR_INVAL, SD_ERR_NOBUFS,
    SD_ERR_NOENT, SD_ERR_NOMEM, SD_EVENT_OFF, SD_EVENT_ON, SD_EVENT_ONESHOT,
    bus_error_name_for_errno, bus_error_name_to_errno, client_err_to_errno, global_runtime,
    normalize_bus_error_errno, parse_journal_fields_text, send_journal_env_datagram,
    send_notify_env_datagram,
};
use crate::id128::{
    SD_ID128_STRING_MAX, SD_ID128_UUID_STRING_MAX, SdId128, derive_app_specific_id128,
    format_id128_hex, format_id128_uuid, id128_string_equal, parse_id128, random_id128,
    read_boot_id, read_invocation_id, read_machine_id,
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

/// Opaque C handle representing an `sd_event_source*` slot ID.
#[repr(C)]
pub struct SdEventSourceHandle {
    _private: [u8; 0],
}

/// C-ABI `sd_bus_error` struct matching `libsystemd`'s layout (`_need_free = 0`
/// for static/const names so callers never pass foreign pointers to `free`).
#[repr(C)]
pub struct SdBusError {
    /// NUL-terminated D-Bus error name or `NULL`.
    pub name: *const c_char,
    /// Optional NUL-terminated human-readable message or `NULL`.
    pub message: *const c_char,
    /// Non-zero if fields were heap-allocated by libc (always `0` here).
    pub need_free: c_int,
}

#[cfg(target_pointer_width = "64")]
const _: () = {
    assert!(core::mem::size_of::<SdBusError>() == 24);
    assert!(core::mem::align_of::<SdBusError>() == 8);
    assert!(core::mem::offset_of!(SdBusError, name) == 0);
    assert!(core::mem::offset_of!(SdBusError, message) == 8);
    assert!(core::mem::offset_of!(SdBusError, need_free) == 16);
};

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

/// Reads a bounded NUL-terminated UTF-8 C string.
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
        // SAFETY: Caller guarantees `ptr` is readable up to NUL within `max_len + 1`.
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

/// Copies a UTF-8 string plus trailing NUL byte into a caller buffer.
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

/// Writes `val` to non-null `dst` or returns `SD_ERR_INVAL`.
///
/// # Safety
/// If non-null, `dst` must be aligned and writable for `T`.
unsafe fn write_out<T>(dst: *mut T, val: T) -> c_int {
    if dst.is_null() {
        return SD_ERR_INVAL;
    }
    // SAFETY: Caller guarantees `dst` is aligned and writable for `T`.
    unsafe { *dst = val };
    0
}

/// Copies a fixed NUL-terminated byte array into `out` and returns `out`.
///
/// # Safety
/// `out` must be writable for `N` bytes when non-null.
unsafe fn write_fixed<const N: usize>(out: *mut c_char, data: &[u8; N]) -> *mut c_char {
    if out.is_null() {
        return ptr::null_mut();
    }
    // SAFETY: Caller guarantees `out` is writable for `N` bytes.
    unsafe { ptr::copy_nonoverlapping(data.as_ptr(), out.cast::<u8>(), N) };
    out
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

/// Exports `sd_pid_notify(pid, unset_environment, state)` (`LIBSYSTEMD_214`).
///
/// When `NOTIFY_SOCKET` is set, forwards the validated payload over a real Unix
/// domain datagram socket outside the runtime mutex; otherwise preserves the
/// in-memory fallback returning `1`. Note: variadic `sd_notifyf` is omitted on
/// stable MSRV 1.89 because C variadics require nightly `#![feature(c_variadic)]`.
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
    let rc = with_rt(|rt| {
        match rt
            .notify
            .sd_pid_notify(pid as u32, unset_environment != 0, text)
        {
            Ok(true) => 1,
            Ok(false) => 0,
            Err(e) => client_err_to_errno(e),
        }
    });
    if rc <= 0 {
        return rc;
    }
    match send_notify_env_datagram(text) {
        Ok(DatagramSendStatus::Sent | DatagramSendStatus::Skipped) => 1,
        Err(e) => e,
    }
}

/// Exports `sd_notify_barrier(unset_environment, timeout_usec)` (`LIBSYSTEMD_246`).
#[unsafe(no_mangle)]
pub extern "C" fn sd_notify_barrier(unset_environment: c_int, timeout_usec: u64) -> c_int {
    with_rt(|rt| {
        c_int::from(
            rt.notify
                .sd_notify_barrier(unset_environment != 0, timeout_usec),
        )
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
        let _ = unsafe { write_out(names_out, ptr::null_mut()) };
    }
    sd_listen_fds(unset_environment)
}

// ===========================================================================
// sd_id128_* (`LIBSYSTEMD_209`, `232`, `233`, `240`, `251`, `252`)
// ===========================================================================

/// Exports `sd_id128_from_string(s, ret)`.
///
/// # Safety
/// `s` must be a valid NUL-terminated string; `ret` must be writable for `SdId128`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn sd_id128_from_string(s: *const c_char, ret: *mut SdId128) -> c_int {
    if ret.is_null() {
        return SD_ERR_INVAL;
    }
    // SAFETY: Caller guarantees `s` is readable through NUL within 40 bytes.
    let Ok(text) = (unsafe { read_c_str_bounded(s, 40) }) else {
        return SD_ERR_INVAL;
    };
    let Some(id) = parse_id128(text) else {
        return SD_ERR_INVAL;
    };
    // SAFETY: `ret` checked non-null and writable by caller.
    unsafe { write_out(ret, id) }
}

/// Exports `sd_id128_to_string(id, s)`.
///
/// # Safety
/// `s` must be writable for at least [`SD_ID128_STRING_MAX`] (`33`) bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn sd_id128_to_string(id: SdId128, s: *mut c_char) -> *mut c_char {
    let buf: [u8; SD_ID128_STRING_MAX] = format_id128_hex(id);
    // SAFETY: Caller guarantees `s` is writable for 33 bytes.
    unsafe { write_fixed(s, &buf) }
}

/// Exports `sd_id128_to_uuid_string(id, s)` (`LIBSYSTEMD_251`).
///
/// # Safety
/// `s` must be writable for at least [`SD_ID128_UUID_STRING_MAX`] (`37`) bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn sd_id128_to_uuid_string(id: SdId128, s: *mut c_char) -> *mut c_char {
    let buf: [u8; SD_ID128_UUID_STRING_MAX] = format_id128_uuid(id);
    // SAFETY: Caller guarantees `s` is writable for 37 bytes.
    unsafe { write_fixed(s, &buf) }
}

/// Exports `sd_id128_string_equal(a, b)` (`LIBSYSTEMD_252`).
///
/// # Safety
/// `a` and `b` must be `NULL` or valid NUL-terminated strings.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn sd_id128_string_equal(a: *const c_char, b: *const c_char) -> c_int {
    // SAFETY: Caller guarantees both pointers are readable through NUL within 40 bytes.
    let (Ok(sa), Ok(sb)) = (unsafe { read_c_str_bounded(a, 40) }, unsafe {
        read_c_str_bounded(b, 40)
    }) else {
        return 0;
    };
    c_int::from(id128_string_equal(sa, sb))
}

fn fetch_id128(ret_null: bool, f: impl FnOnce() -> Result<SdId128, i32>) -> Result<SdId128, i32> {
    if ret_null { Err(SD_ERR_INVAL) } else { f() }
}

/// Exports `sd_id128_randomize(ret)`.
///
/// # Safety
/// `ret` must be `NULL` or writable for `SdId128`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn sd_id128_randomize(ret: *mut SdId128) -> c_int {
    // SAFETY: `write_out` checks null; caller guarantees writable `ret`.
    fetch_id128(ret.is_null(), random_id128).map_or_else(|e| e, |id| unsafe { write_out(ret, id) })
}

/// Exports `sd_id128_get_machine(ret)`.
///
/// # Safety
/// `ret` must be `NULL` or writable for `SdId128`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn sd_id128_get_machine(ret: *mut SdId128) -> c_int {
    // SAFETY: `write_out` checks null; caller guarantees writable `ret`.
    fetch_id128(ret.is_null(), read_machine_id)
        .map_or_else(|e| e, |id| unsafe { write_out(ret, id) })
}

/// Exports `sd_id128_get_boot(ret)`.
///
/// # Safety
/// `ret` must be `NULL` or writable for `SdId128`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn sd_id128_get_boot(ret: *mut SdId128) -> c_int {
    // SAFETY: `write_out` checks null; caller guarantees writable `ret`.
    fetch_id128(ret.is_null(), read_boot_id).map_or_else(|e| e, |id| unsafe { write_out(ret, id) })
}

/// Exports `sd_id128_get_invocation(ret)` (`LIBSYSTEMD_232`).
///
/// # Safety
/// `ret` must be `NULL` or writable for `SdId128`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn sd_id128_get_invocation(ret: *mut SdId128) -> c_int {
    // SAFETY: `write_out` checks null; caller guarantees writable `ret`.
    fetch_id128(ret.is_null(), read_invocation_id)
        .map_or_else(|e| e, |id| unsafe { write_out(ret, id) })
}

/// Exports `sd_id128_get_machine_app_specific(app_id, ret)` (`LIBSYSTEMD_233`).
///
/// # Safety
/// `ret` must be `NULL` or writable for `SdId128`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn sd_id128_get_machine_app_specific(
    app_id: SdId128,
    ret: *mut SdId128,
) -> c_int {
    fetch_id128(ret.is_null(), || {
        read_machine_id().map(|b| derive_app_specific_id128(b, app_id))
    })
    .map_or_else(
        |e| e,
        // SAFETY: `write_out` checks null; caller guarantees writable `ret`.
        |id| unsafe { write_out(ret, id) },
    )
}

/// Exports `sd_id128_get_boot_app_specific(app_id, ret)` (`LIBSYSTEMD_240`).
///
/// # Safety
/// `ret` must be `NULL` or writable for `SdId128`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn sd_id128_get_boot_app_specific(
    app_id: SdId128,
    ret: *mut SdId128,
) -> c_int {
    fetch_id128(ret.is_null(), || {
        read_boot_id().map(|b| derive_app_specific_id128(b, app_id))
    })
    .map_or_else(
        |e| e,
        // SAFETY: `write_out` checks null; caller guarantees writable `ret`.
        |id| unsafe { write_out(ret, id) },
    )
}

// ===========================================================================
// sd_journal_* (`LIBSYSTEMD_209`, `246`)
// ===========================================================================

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
        // SAFETY: `ret` verified non-null and writable.
        return unsafe { write_out(ret, ptr::without_provenance_mut(created_id)) };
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
#[unsafe(no_mangle)]
pub extern "C" fn sd_journal_next(j: *mut SdJournalHandle) -> c_int {
    let Some(id) = handle_id(j) else {
        return SD_ERR_INVAL;
    };
    with_rt(|rt| {
        rt.reset_journal_cursor_cache(id);
        match rt.journals.get_mut(&id) {
            Some(journal) => c_int::from(journal.next_entry()),
            None => SD_ERR_BADF,
        }
    })
}

/// Exports `sd_journal_previous(j)`.
#[unsafe(no_mangle)]
pub extern "C" fn sd_journal_previous(j: *mut SdJournalHandle) -> c_int {
    let Some(id) = handle_id(j) else {
        return SD_ERR_INVAL;
    };
    with_rt(|rt| {
        rt.reset_journal_cursor_cache(id);
        match rt.journals.get_mut(&id) {
            Some(journal) => c_int::from(journal.previous_entry()),
            None => SD_ERR_BADF,
        }
    })
}

/// Exports `sd_journal_next_skip(j, skip)`.
#[unsafe(no_mangle)]
pub extern "C" fn sd_journal_next_skip(j: *mut SdJournalHandle, skip: u64) -> c_int {
    let Some(id) = handle_id(j) else {
        return SD_ERR_INVAL;
    };
    with_rt(|rt| {
        rt.reset_journal_cursor_cache(id);
        match rt.journals.get_mut(&id) {
            Some(journal) => c_int::try_from(journal.next_skip(skip)).unwrap_or(c_int::MAX),
            None => SD_ERR_BADF,
        }
    })
}

/// Exports `sd_journal_previous_skip(j, skip)`.
#[unsafe(no_mangle)]
pub extern "C" fn sd_journal_previous_skip(j: *mut SdJournalHandle, skip: u64) -> c_int {
    let Some(id) = handle_id(j) else {
        return SD_ERR_INVAL;
    };
    with_rt(|rt| {
        rt.reset_journal_cursor_cache(id);
        match rt.journals.get_mut(&id) {
            Some(journal) => c_int::try_from(journal.previous_skip(skip)).unwrap_or(c_int::MAX),
            None => SD_ERR_BADF,
        }
    })
}

/// Exports `sd_journal_seek_head(j)`.
#[unsafe(no_mangle)]
pub extern "C" fn sd_journal_seek_head(j: *mut SdJournalHandle) -> c_int {
    let Some(id) = handle_id(j) else {
        return SD_ERR_INVAL;
    };
    with_rt(|rt| {
        rt.reset_journal_cursor_cache(id);
        match rt.journals.get_mut(&id) {
            Some(journal) => {
                journal.seek_head();
                0
            }
            None => SD_ERR_BADF,
        }
    })
}

/// Exports `sd_journal_seek_tail(j)`.
#[unsafe(no_mangle)]
pub extern "C" fn sd_journal_seek_tail(j: *mut SdJournalHandle) -> c_int {
    let Some(id) = handle_id(j) else {
        return SD_ERR_INVAL;
    };
    with_rt(|rt| {
        rt.reset_journal_cursor_cache(id);
        match rt.journals.get_mut(&id) {
            Some(journal) => {
                journal.seek_tail();
                0
            }
            None => SD_ERR_BADF,
        }
    })
}

/// Exports `sd_journal_print_str(priority, msg)` (non-variadic safe companion).
///
/// When `ELYSIAN_JOURNAL_SOCKET` is set, also emits a native journald datagram
/// outside the runtime mutex. Note: variadic `sd_journal_print` and
/// `sd_journal_send` are omitted on stable MSRV 1.89 because C variadics
/// require nightly `#![feature(c_variadic)]`.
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
    let rc = with_rt(|rt| {
        if let Some((_, j)) = rt.journals.iter_mut().next() {
            match j.print(prio, text) {
                Ok(_) => 0,
                Err(e) => client_err_to_errno(e),
            }
        } else {
            0
        }
    });
    if rc != 0 {
        return rc;
    }
    match send_journal_env_datagram(prio, &[("MESSAGE", text)]) {
        Ok(DatagramSendStatus::Sent | DatagramSendStatus::Skipped) => 0,
        Err(e) => e,
    }
}

/// Exports `sd_journal_send_str(priority, fields)` (non-variadic structured companion).
///
/// Accepts newline-separated `KEY=VALUE` lines, records them in the first open
/// in-memory journal handle when present, and emits a native journald datagram
/// to `ELYSIAN_JOURNAL_SOCKET` when configured.
///
/// # Safety
/// `fields` must be `NULL` or a valid NUL-terminated UTF-8 string within [`MAX_NOTIFY_BYTES`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn sd_journal_send_str(priority: c_int, fields: *const c_char) -> c_int {
    let Some(prio) = JournalPriority::from_i32(priority) else {
        return SD_ERR_INVAL;
    };
    // SAFETY: Caller guarantees `fields` is readable through NUL within `MAX_NOTIFY_BYTES`.
    let text = match unsafe { read_c_str_bounded(fields, MAX_NOTIFY_BYTES) } {
        Ok(s) => s,
        Err(rc) => return rc,
    };
    let pairs = match parse_journal_fields_text(text) {
        Ok(p) => p,
        Err(rc) => return rc,
    };
    let rc = with_rt(|rt| {
        if let Some((_, j)) = rt.journals.iter_mut().next() {
            let mut map = std::collections::BTreeMap::new();
            for &(k, v) in &pairs {
                map.insert(k.to_owned(), v.to_owned());
            }
            if !map.contains_key("PRIORITY") {
                if map.len() >= elysian_systemd_client::MAX_JOURNAL_FIELDS {
                    return SD_ERR_NOMEM;
                }
                map.insert("PRIORITY".to_owned(), (prio as u8).to_string());
            }
            match j.send_fields(prio, map) {
                Ok(_) => 0,
                Err(e) => client_err_to_errno(e),
            }
        } else {
            0
        }
    });
    if rc != 0 {
        return rc;
    }
    match send_journal_env_datagram(prio, &pairs) {
        Ok(DatagramSendStatus::Sent | DatagramSendStatus::Skipped) => 0,
        Err(e) => e,
    }
}

/// Exports `sd_journal_get_data(j, field, data, length)`.
///
/// # Safety
/// - `field` must be a valid NUL-terminated string, and `data`/`length` must
///   be writable pointer slots when non-null.
/// - Callers must not dereference `*data` after moving the cursor or closing `j`.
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
        // SAFETY: `data` and `length` verified non-null and writable.
        let _ = unsafe { write_out(data, out_ptr) };
        // SAFETY: `length` verified non-null and writable.
        let _ = unsafe { write_out(length, out_len) };
    }
    rc
}

/// Exports `sd_journal_restart_data(j)`.
#[unsafe(no_mangle)]
pub extern "C" fn sd_journal_restart_data(j: *mut SdJournalHandle) {
    if let Some(id) = handle_id(j) {
        let _ = with_rt(|rt| {
            if let Some(ext) = rt.journal_ext.get_mut(&id) {
                ext.enum_idx = 0;
            }
            0
        });
    }
}

/// Exports `sd_journal_enumerate_data(j, data, length)`.
///
/// # Safety
/// `data` and `length` must be valid writable pointer slots when non-null.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn sd_journal_enumerate_data(
    j: *mut SdJournalHandle,
    data: *mut *const u8,
    length: *mut usize,
) -> c_int {
    // SAFETY: Forwarded with identical preconditions.
    unsafe { enumerate_data_impl(j, data, length, true) }
}

/// Exports `sd_journal_enumerate_available_data(j, data, length)` (`LIBSYSTEMD_246`).
///
/// # Safety
/// `data` and `length` must be valid writable pointer slots when non-null.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn sd_journal_enumerate_available_data(
    j: *mut SdJournalHandle,
    data: *mut *const u8,
    length: *mut usize,
) -> c_int {
    // SAFETY: Forwarded with identical preconditions.
    unsafe { enumerate_data_impl(j, data, length, false) }
}

/// Shared helper for `sd_journal_enumerate*_data`.
///
/// # Safety
/// `data` and `length` must be valid writable pointer slots when non-null.
unsafe fn enumerate_data_impl(
    j: *mut SdJournalHandle,
    data: *mut *const u8,
    length: *mut usize,
    respect_threshold: bool,
) -> c_int {
    let Some(id) = handle_id(j) else {
        return SD_ERR_INVAL;
    };
    if data.is_null() || length.is_null() {
        return SD_ERR_INVAL;
    }
    let mut out_ptr: *const u8 = ptr::null();
    let mut out_len: usize = 0;
    let rc = with_rt(
        |rt| match rt.enumerate_journal_data(id, respect_threshold) {
            Ok(Some((p, l))) => {
                out_ptr = p;
                out_len = l;
                1
            }
            Ok(None) => 0,
            Err(e) => e,
        },
    );
    if rc == 1 {
        // SAFETY: `data` and `length` verified non-null and writable.
        let _ = unsafe { write_out(data, out_ptr) };
        // SAFETY: `length` verified non-null and writable.
        let _ = unsafe { write_out(length, out_len) };
    }
    rc
}

/// Exports `sd_journal_get_data_threshold(j, sz)`.
///
/// # Safety
/// `sz` must be `NULL` or a valid writable `usize` slot.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn sd_journal_get_data_threshold(
    j: *mut SdJournalHandle,
    sz: *mut usize,
) -> c_int {
    let Some(id) = handle_id(j) else {
        return SD_ERR_INVAL;
    };
    if sz.is_null() {
        return SD_ERR_INVAL;
    }
    let mut val = 0usize;
    let rc = with_rt(|rt| match rt.journal_ext.get(&id) {
        Some(ext) => {
            val = ext.data_threshold;
            0
        }
        None => SD_ERR_BADF,
    });
    if rc == 0 {
        // SAFETY: `sz` verified non-null and writable.
        return unsafe { write_out(sz, val) };
    }
    rc
}

/// Exports `sd_journal_set_data_threshold(j, sz)`.
#[unsafe(no_mangle)]
pub extern "C" fn sd_journal_set_data_threshold(j: *mut SdJournalHandle, sz: usize) -> c_int {
    let Some(id) = handle_id(j) else {
        return SD_ERR_INVAL;
    };
    with_rt(|rt| match rt.journal_ext.get_mut(&id) {
        Some(ext) => {
            ext.data_threshold = sz;
            0
        }
        None => SD_ERR_BADF,
    })
}

/// Exports `sd_journal_add_match(j, data, size)`.
///
/// # Safety
/// `data` must be readable for `size` bytes (or NUL-terminated when `size == 0`).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn sd_journal_add_match(
    j: *mut SdJournalHandle,
    data: *const c_char,
    size: usize,
) -> c_int {
    let Some(id) = handle_id(j) else {
        return SD_ERR_INVAL;
    };
    if data.is_null() {
        return SD_ERR_INVAL;
    }
    let max_match = MAX_JOURNAL_FIELD_BYTES.saturating_add(65);
    let expr = if size == 0 {
        // SAFETY: Caller guarantees NUL-terminated string within `max_match`.
        match unsafe { read_c_str_bounded(data, max_match) } {
            Ok(s) => s,
            Err(rc) => return rc,
        }
    } else if size > max_match {
        return SD_ERR_INVAL;
    } else {
        // SAFETY: Caller guarantees `data` is readable for `size` bytes.
        let slice = unsafe { core::slice::from_raw_parts(data.cast::<u8>(), size) };
        match core::str::from_utf8(slice) {
            Ok(s) => s,
            Err(_) => return SD_ERR_INVAL,
        }
    };
    with_rt(|rt| match rt.add_journal_match(id, expr) {
        Ok(()) => 0,
        Err(e) => e,
    })
}

/// Exports `sd_journal_add_disjunction(j)`.
#[unsafe(no_mangle)]
pub extern "C" fn sd_journal_add_disjunction(j: *mut SdJournalHandle) -> c_int {
    let Some(id) = handle_id(j) else {
        return SD_ERR_INVAL;
    };
    with_rt(|rt| match rt.journal_ext.get_mut(&id) {
        Some(ext) if ext.matches.len() < crate::core::MAX_JOURNAL_MATCHES => {
            ext.matches.push("OR".to_owned());
            0
        }
        Some(_) => crate::core::SD_ERR_NOMEM,
        None => SD_ERR_BADF,
    })
}

/// Exports `sd_journal_add_conjunction(j)`.
#[unsafe(no_mangle)]
pub extern "C" fn sd_journal_add_conjunction(j: *mut SdJournalHandle) -> c_int {
    let Some(id) = handle_id(j) else {
        return SD_ERR_INVAL;
    };
    with_rt(|rt| match rt.journal_ext.get_mut(&id) {
        Some(ext) if ext.matches.len() < crate::core::MAX_JOURNAL_MATCHES => {
            ext.matches.push("AND".to_owned());
            0
        }
        Some(_) => crate::core::SD_ERR_NOMEM,
        None => SD_ERR_BADF,
    })
}

/// Exports `sd_journal_flush_matches(j)`.
#[unsafe(no_mangle)]
pub extern "C" fn sd_journal_flush_matches(j: *mut SdJournalHandle) {
    if let Some(id) = handle_id(j) {
        let _ = with_rt(|rt| {
            if let Some(ext) = rt.journal_ext.get_mut(&id) {
                ext.matches.clear();
            }
            0
        });
    }
}

/// Exports `sd_journal_get_realtime_usec(j, ret)`.
///
/// # Safety
/// `ret` must be `NULL` or a valid writable `u64` slot.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn sd_journal_get_realtime_usec(
    j: *mut SdJournalHandle,
    ret: *mut u64,
) -> c_int {
    let Some(id) = handle_id(j) else {
        return SD_ERR_INVAL;
    };
    if ret.is_null() {
        return SD_ERR_INVAL;
    }
    let mut seq = 0u64;
    let rc = with_rt(|rt| match rt.journals.get(&id) {
        Some(journal) => match journal.current_seq() {
            Some(s) => {
                seq = s;
                0
            }
            None => SD_ERR_NOENT,
        },
        None => SD_ERR_BADF,
    });
    if rc == 0 {
        // SAFETY: `ret` verified non-null and writable.
        return unsafe { write_out(ret, seq) };
    }
    rc
}

/// Exports `sd_journal_get_monotonic_usec(j, ret, ret_boot_id)`.
///
/// # Safety
/// `ret` and `ret_boot_id` must be `NULL` or valid writable slots.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn sd_journal_get_monotonic_usec(
    j: *mut SdJournalHandle,
    ret: *mut u64,
    ret_boot_id: *mut SdId128,
) -> c_int {
    // SAFETY: Forwarded with caller `ret` contract.
    let rc = unsafe { sd_journal_get_realtime_usec(j, ret) };
    if rc == 0 && !ret_boot_id.is_null() {
        let bid = read_boot_id().unwrap_or_default();
        // SAFETY: `ret_boot_id` checked non-null and writable.
        let _ = unsafe { write_out(ret_boot_id, bid) };
    }
    rc
}

/// Exports `sd_journal_get_fd(j)`.
#[unsafe(no_mangle)]
pub extern "C" fn sd_journal_get_fd(j: *mut SdJournalHandle) -> c_int {
    let Some(id) = handle_id(j) else {
        return SD_ERR_INVAL;
    };
    with_rt(|rt| match rt.journal_fd(id) {
        Ok(fd) => fd,
        Err(rc) => rc,
    })
}

/// Exports `sd_journal_get_events(j)`.
#[unsafe(no_mangle)]
pub extern "C" fn sd_journal_get_events(j: *mut SdJournalHandle) -> c_int {
    if handle_id(j).is_none() {
        return SD_ERR_INVAL;
    }
    0
}

/// Exports `sd_journal_get_timeout(j, timeout_usec)`.
///
/// # Safety
/// `timeout_usec` must be `NULL` or a writable `u64` slot.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn sd_journal_get_timeout(
    j: *mut SdJournalHandle,
    timeout_usec: *mut u64,
) -> c_int {
    if handle_id(j).is_none() || timeout_usec.is_null() {
        return SD_ERR_INVAL;
    }
    // SAFETY: `timeout_usec` checked non-null and writable.
    let _ = unsafe { write_out(timeout_usec, u64::MAX) };
    0
}

/// Exports `sd_journal_process(j)` (`0` = `SD_JOURNAL_NOP`).
#[unsafe(no_mangle)]
pub extern "C" fn sd_journal_process(j: *mut SdJournalHandle) -> c_int {
    if handle_id(j).is_none() {
        return SD_ERR_INVAL;
    }
    0
}

/// Exports `sd_journal_wait(j, timeout_usec)` (`0` = `SD_JOURNAL_NOP`).
#[unsafe(no_mangle)]
pub extern "C" fn sd_journal_wait(j: *mut SdJournalHandle, _timeout_usec: u64) -> c_int {
    if handle_id(j).is_none() {
        return SD_ERR_INVAL;
    }
    0
}

/// Exports `sd_journal_reliable_fd(j)`.
#[unsafe(no_mangle)]
pub extern "C" fn sd_journal_reliable_fd(j: *mut SdJournalHandle) -> c_int {
    if handle_id(j).is_none() {
        return SD_ERR_INVAL;
    }
    0
}

/// Exports `sd_journal_test_cursor(j, cursor)`.
///
/// # Safety
/// `cursor` must be `NULL` or a valid NUL-terminated string.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn sd_journal_test_cursor(
    j: *mut SdJournalHandle,
    cursor: *const c_char,
) -> c_int {
    let Some(id) = handle_id(j) else {
        return SD_ERR_INVAL;
    };
    // SAFETY: Caller guarantees `cursor` is readable through NUL within 64 bytes.
    let Ok(text) = (unsafe { read_c_str_bounded(cursor, 64) }) else {
        return SD_ERR_INVAL;
    };
    let Ok(want_seq) = text.parse::<u64>() else {
        return 0;
    };
    with_rt(|rt| match rt.journals.get(&id) {
        Some(journal) => c_int::from(journal.current_seq() == Some(want_seq)),
        None => SD_ERR_BADF,
    })
}

// ===========================================================================
// sd_bus_* (`LIBSYSTEMD_221`, `222`, `241`)
// ===========================================================================

/// Shared helper opening a fresh bus handle.
///
/// # Safety
/// `ret` must be `NULL` or a writable pointer slot.
unsafe fn open_bus_impl(ret: *mut *mut SdBusHandle) -> c_int {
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
        // SAFETY: `ret` verified non-null and writable.
        return unsafe { write_out(ret, ptr::without_provenance_mut(created_id)) };
    }
    rc
}

/// Shared helper opening or referencing a default bus handle.
///
/// # Safety
/// `ret` must be `NULL` or a writable pointer slot.
unsafe fn default_bus_impl(kind: u8, ret: *mut *mut SdBusHandle) -> c_int {
    if ret.is_null() {
        return SD_ERR_INVAL;
    }
    let mut bus_id = 0usize;
    let rc = with_rt(|rt| match rt.default_bus(kind) {
        Ok(id) => {
            bus_id = id;
            0
        }
        Err(e) => client_err_to_errno(e),
    });
    if rc == 0 {
        // SAFETY: `ret` verified non-null and writable.
        return unsafe { write_out(ret, ptr::without_provenance_mut(bus_id)) };
    }
    rc
}

/// Exports `sd_bus_open(ret)`.
///
/// # Safety
/// `ret` must be `NULL` or a valid writable pointer slot.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn sd_bus_open(ret: *mut *mut SdBusHandle) -> c_int {
    // SAFETY: Forwarded with identical preconditions.
    unsafe { open_bus_impl(ret) }
}

/// Exports `sd_bus_open_system(ret)`.
///
/// # Safety
/// `ret` must be `NULL` or a valid writable pointer slot.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn sd_bus_open_system(ret: *mut *mut SdBusHandle) -> c_int {
    // SAFETY: Forwarded with identical preconditions.
    unsafe { open_bus_impl(ret) }
}

/// Exports `sd_bus_open_user(ret)`.
///
/// # Safety
/// `ret` must be `NULL` or a valid writable pointer slot.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn sd_bus_open_user(ret: *mut *mut SdBusHandle) -> c_int {
    // SAFETY: Forwarded with identical preconditions.
    unsafe { open_bus_impl(ret) }
}

/// Exports `sd_bus_default(ret)`.
///
/// # Safety
/// `ret` must be `NULL` or a valid writable pointer slot.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn sd_bus_default(ret: *mut *mut SdBusHandle) -> c_int {
    // SAFETY: Forwarded with identical preconditions.
    unsafe { default_bus_impl(0, ret) }
}

/// Exports `sd_bus_default_system(ret)`.
///
/// # Safety
/// `ret` must be `NULL` or a valid writable pointer slot.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn sd_bus_default_system(ret: *mut *mut SdBusHandle) -> c_int {
    // SAFETY: Forwarded with identical preconditions.
    unsafe { default_bus_impl(1, ret) }
}

/// Exports `sd_bus_default_user(ret)`.
///
/// # Safety
/// `ret` must be `NULL` or a valid writable pointer slot.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn sd_bus_default_user(ret: *mut *mut SdBusHandle) -> c_int {
    // SAFETY: Forwarded with identical preconditions.
    unsafe { default_bus_impl(2, ret) }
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
            rt.drop_bus(id);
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

/// Exports `sd_bus_close_unref(bus)` (`LIBSYSTEMD_241`).
#[unsafe(no_mangle)]
pub extern "C" fn sd_bus_close_unref(bus: *mut SdBusHandle) -> *mut SdBusHandle {
    sd_bus_close(bus);
    sd_bus_unref(bus)
}

/// Exports `sd_bus_flush_close_unref(bus)` (`LIBSYSTEMD_222`).
#[unsafe(no_mangle)]
pub extern "C" fn sd_bus_flush_close_unref(bus: *mut SdBusHandle) -> *mut SdBusHandle {
    let _ = sd_bus_flush(bus);
    sd_bus_close(bus);
    sd_bus_unref(bus)
}

/// Exports `sd_bus_is_open(bus)`.
#[unsafe(no_mangle)]
pub extern "C" fn sd_bus_is_open(bus: *mut SdBusHandle) -> c_int {
    let Some(id) = handle_id(bus) else {
        return 0;
    };
    with_rt(|rt| c_int::from(rt.buses.get(&id).is_some_and(|b| b.is_open())))
}

/// Exports `sd_bus_flush(bus)`.
#[unsafe(no_mangle)]
pub extern "C" fn sd_bus_flush(bus: *mut SdBusHandle) -> c_int {
    let Some(id) = handle_id(bus) else {
        return SD_ERR_INVAL;
    };
    with_rt(|rt| match rt.buses.get_mut(&id) {
        Some(b) if b.is_open() => {
            while b.pop_outbound().is_some() {}
            0
        }
        Some(_) => SD_ERR_BADF,
        None => SD_ERR_BADF,
    })
}

/// Exports `sd_bus_get_fd(bus)`.
#[unsafe(no_mangle)]
pub extern "C" fn sd_bus_get_fd(bus: *mut SdBusHandle) -> c_int {
    let Some(id) = handle_id(bus) else {
        return SD_ERR_INVAL;
    };
    with_rt(|rt| match rt.bus_fd(id) {
        Ok(fd) => fd,
        Err(rc) => rc,
    })
}

/// Exports `sd_bus_get_events(bus)`.
#[unsafe(no_mangle)]
pub extern "C" fn sd_bus_get_events(bus: *mut SdBusHandle) -> c_int {
    if handle_id(bus).is_none() {
        return SD_ERR_INVAL;
    }
    0
}

/// Exports `sd_bus_get_timeout(bus, timeout_usec)`.
///
/// # Safety
/// `timeout_usec` must be `NULL` or a writable `u64` slot.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn sd_bus_get_timeout(
    bus: *mut SdBusHandle,
    timeout_usec: *mut u64,
) -> c_int {
    if handle_id(bus).is_none() || timeout_usec.is_null() {
        return SD_ERR_INVAL;
    }
    // SAFETY: `timeout_usec` verified non-null and writable.
    let _ = unsafe { write_out(timeout_usec, u64::MAX) };
    0
}

/// Exports `sd_bus_process(bus, ret)`.
///
/// # Safety
/// `ret` must be `NULL` or a writable pointer slot.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn sd_bus_process(
    bus: *mut SdBusHandle,
    ret: *mut *mut SdBusHandle,
) -> c_int {
    let Some(id) = handle_id(bus) else {
        return SD_ERR_INVAL;
    };
    if !ret.is_null() {
        // SAFETY: `ret` verified non-null and writable.
        let _ = unsafe { write_out(ret, ptr::null_mut()) };
    }
    with_rt(|rt| match rt.buses.get(&id) {
        Some(b) if b.is_open() => 0,
        _ => SD_ERR_BADF,
    })
}

/// Exports `sd_bus_wait(bus, timeout_usec)`.
#[unsafe(no_mangle)]
pub extern "C" fn sd_bus_wait(bus: *mut SdBusHandle, _timeout_usec: u64) -> c_int {
    let Some(id) = handle_id(bus) else {
        return SD_ERR_INVAL;
    };
    with_rt(|rt| match rt.buses.get(&id) {
        Some(b) if b.is_open() => 0,
        _ => SD_ERR_BADF,
    })
}

/// Exports `sd_bus_get_unique_name(bus, unique)`.
///
/// # Safety
/// `unique` must be `NULL` or a writable pointer slot; returned pointer remains
/// valid until `bus` is unreferenced to `0`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn sd_bus_get_unique_name(
    bus: *mut SdBusHandle,
    unique: *mut *const c_char,
) -> c_int {
    let Some(id) = handle_id(bus) else {
        return SD_ERR_INVAL;
    };
    if unique.is_null() {
        return SD_ERR_INVAL;
    }
    let mut name_ptr: *const c_char = ptr::null();
    let rc = with_rt(|rt| match rt.bus_ext.get(&id) {
        Some(ext) => {
            name_ptr = ext.unique_name.as_ptr().cast::<c_char>();
            0
        }
        None => SD_ERR_BADF,
    });
    if rc == 0 {
        // SAFETY: `unique` verified non-null and writable.
        return unsafe { write_out(unique, name_ptr) };
    }
    rc
}

/// Exports `sd_bus_request_name(bus, name, flags)`.
///
/// # Safety
/// `name` must be `NULL` or a valid NUL-terminated UTF-8 string within [`MAX_BUS_NAME_LEN`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn sd_bus_request_name(
    bus: *mut SdBusHandle,
    name: *const c_char,
    _flags: u64,
) -> c_int {
    let Some(id) = handle_id(bus) else {
        return SD_ERR_INVAL;
    };
    // SAFETY: Caller guarantees `name` is readable through NUL within `MAX_BUS_NAME_LEN`.
    let Ok(bname) = (unsafe { read_c_str_bounded(name, MAX_BUS_NAME_LEN) }) else {
        return SD_ERR_INVAL;
    };
    with_rt(|rt| match rt.request_bus_name(id, bname) {
        Ok(()) => 0,
        Err(e) => e,
    })
}

/// Exports `sd_bus_release_name(bus, name)`.
///
/// # Safety
/// `name` must be `NULL` or a valid NUL-terminated UTF-8 string within [`MAX_BUS_NAME_LEN`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn sd_bus_release_name(bus: *mut SdBusHandle, name: *const c_char) -> c_int {
    let Some(id) = handle_id(bus) else {
        return SD_ERR_INVAL;
    };
    // SAFETY: Caller guarantees `name` is readable through NUL within `MAX_BUS_NAME_LEN`.
    let Ok(bname) = (unsafe { read_c_str_bounded(name, MAX_BUS_NAME_LEN) }) else {
        return SD_ERR_INVAL;
    };
    with_rt(|rt| match rt.release_bus_name(id, bname) {
        Ok(()) => 0,
        Err(e) => e,
    })
}

/// Exports `sd_bus_error_is_set(e)`.
///
/// # Safety
/// `e` must be `NULL` or a valid readable `SdBusError`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn sd_bus_error_is_set(e: *const SdBusError) -> c_int {
    if e.is_null() {
        return 0;
    }
    // SAFETY: Caller guarantees `e` points to a readable `SdBusError`.
    c_int::from(unsafe { !(*e).name.is_null() })
}

/// Exports `sd_bus_error_get_errno(e)`.
///
/// # Safety
/// `e` must be `NULL` or a valid readable `SdBusError` with valid NUL-terminated `name`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn sd_bus_error_get_errno(e: *const SdBusError) -> c_int {
    if e.is_null() {
        return 0;
    }
    // SAFETY: Caller guarantees `e` points to a readable `SdBusError`.
    let name_ptr = unsafe { (*e).name };
    if name_ptr.is_null() {
        return 0;
    }
    // SAFETY: Caller guarantees `e.name` is readable through NUL within `MAX_BUS_NAME_LEN`.
    let Ok(name) = (unsafe { read_c_str_bounded(name_ptr, MAX_BUS_NAME_LEN) }) else {
        return 5;
    };
    bus_error_name_to_errno(name)
}

/// Exports `sd_bus_error_set_errno(e, error)`.
///
/// # Safety
/// `e` must be `NULL` or a valid writable `SdBusError`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn sd_bus_error_set_errno(e: *mut SdBusError, error: c_int) -> c_int {
    let neg = normalize_bus_error_errno(error);
    if neg == 0 {
        return 0;
    }
    if !e.is_null() {
        let name = bus_error_name_for_errno(neg);
        // SAFETY: Caller guarantees `e` is writable for `SdBusError`.
        unsafe {
            *e = SdBusError {
                name: name.as_ptr().cast::<c_char>(),
                message: ptr::null(),
                need_free: 0,
            };
        }
    }
    neg
}

fn resolve_bus_error_const(name_null: bool, name: Result<&str, c_int>) -> c_int {
    if name_null {
        return 0;
    }
    let Ok(err_name) = name else {
        return SD_ERR_INVAL;
    };
    let errno = bus_error_name_to_errno(err_name);
    if errno > 0 { -errno } else { SD_ERR_INVAL }
}

/// Exports `sd_bus_error_set_const(e, name, message)`.
///
/// # Safety
/// `e` must be `NULL` or writable; `name`/`message` must be static NUL-terminated strings.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn sd_bus_error_set_const(
    e: *mut SdBusError,
    name: *const c_char,
    message: *const c_char,
) -> c_int {
    if !e.is_null() {
        // SAFETY: Caller guarantees `e` is writable for `SdBusError`.
        unsafe {
            *e = SdBusError {
                name,
                message,
                need_free: 0,
            };
        }
    }
    // SAFETY: Caller guarantees `name` is readable through NUL within `MAX_BUS_NAME_LEN`.
    resolve_bus_error_const(name.is_null(), unsafe {
        read_c_str_bounded(name, MAX_BUS_NAME_LEN)
    })
}

/// Exports `sd_bus_error_free(e)`.
///
/// # Safety
/// `e` must be `NULL` or a valid writable `SdBusError`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn sd_bus_error_free(e: *mut SdBusError) {
    if !e.is_null() {
        // SAFETY: Caller guarantees `e` is writable; `need_free` is always `0` for our errors.
        unsafe {
            *e = SdBusError {
                name: ptr::null(),
                message: ptr::null(),
                need_free: 0,
            };
        }
    }
}

/// Exports `sd_bus_error_has_name(e, name)`.
///
/// # Safety
/// `e` must be `NULL` or readable; `name` must be `NULL` or a valid NUL-terminated string.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn sd_bus_error_has_name(e: *const SdBusError, name: *const c_char) -> c_int {
    if e.is_null() || name.is_null() {
        return 0;
    }
    // SAFETY: Caller guarantees `e` is readable.
    let err_name = unsafe { (*e).name };
    if err_name.is_null() {
        return 0;
    }
    let (Ok(a), Ok(b)) = (
        // SAFETY: Caller guarantees `e.name` is readable through NUL within `MAX_BUS_NAME_LEN`.
        unsafe { read_c_str_bounded(err_name, MAX_BUS_NAME_LEN) },
        // SAFETY: Caller guarantees `name` is readable through NUL within `MAX_BUS_NAME_LEN`.
        unsafe { read_c_str_bounded(name, MAX_BUS_NAME_LEN) },
    ) else {
        return 0;
    };
    c_int::from(a == b)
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

// ===========================================================================
// sd_login_* (`LIBSYSTEMD_209`, `226`, `254`)
// ===========================================================================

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

/// Exports `sd_pid_get_slice(pid, ret_buf, buf_len)` writing into caller buffer.
///
/// # Safety
/// `ret_buf` must be writable for at least `buf_len` bytes when non-null.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn sd_pid_get_slice(
    pid: c_int,
    ret_buf: *mut c_char,
    buf_len: usize,
) -> c_int {
    if pid <= 0 {
        return SD_ERR_INVAL;
    }
    with_rt(|rt| match rt.login.pid_get_slice(pid as u32) {
        // SAFETY: Caller guarantees `ret_buf` is writable for `buf_len` bytes.
        Some(s) => unsafe { write_c_str(ret_buf, buf_len, s) },
        None => SD_ERR_NOENT,
    })
}

/// Exports `sd_pid_get_cgroup(pid, ret_buf, buf_len)` (`LIBSYSTEMD_226`).
///
/// # Safety
/// `ret_buf` must be writable for at least `buf_len` bytes when non-null.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn sd_pid_get_cgroup(
    pid: c_int,
    ret_buf: *mut c_char,
    buf_len: usize,
) -> c_int {
    if pid <= 0 {
        return SD_ERR_INVAL;
    }
    with_rt(|rt| match rt.pid_cgroup(pid as u32) {
        // SAFETY: Caller guarantees `ret_buf` is writable for `buf_len` bytes.
        Some(cg) => unsafe { write_c_str(ret_buf, buf_len, &cg) },
        None => SD_ERR_NOENT,
    })
}

/// Exports `sd_pid_get_owner_uid(pid, uid_out)`.
///
/// # Safety
/// `uid_out` must be `NULL` or a valid writable `u32` slot.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn sd_pid_get_owner_uid(pid: c_int, uid_out: *mut u32) -> c_int {
    if pid <= 0 || uid_out.is_null() {
        return SD_ERR_INVAL;
    }
    let mut val = 0u32;
    let rc = with_rt(|rt| match rt.pid_owner_uid(pid as u32) {
        Some(u) => {
            val = u;
            0
        }
        None => SD_ERR_NOENT,
    });
    if rc == 0 {
        // SAFETY: `uid_out` verified non-null and writable.
        return unsafe { write_out(uid_out, val) };
    }
    rc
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

/// Exports `sd_session_is_remote(session)`.
///
/// # Safety
/// `session` must be `NULL` or a valid NUL-terminated UTF-8 string within [`MAX_BUS_NAME_LEN`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn sd_session_is_remote(session: *const c_char) -> c_int {
    // SAFETY: Caller guarantees `session` is readable through NUL within `MAX_BUS_NAME_LEN`.
    let sid = match unsafe { read_c_str_bounded(session, MAX_BUS_NAME_LEN) } {
        Ok(s) => s,
        Err(rc) => return rc,
    };
    with_rt(|rt| match rt.login.session_info(sid) {
        Some(_) => 0,
        None => SD_ERR_NOENT,
    })
}

/// Exports `sd_session_get_uid(session, uid_out)`.
///
/// # Safety
/// `session` must be readable through NUL; `uid_out` must be writable for `u32`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn sd_session_get_uid(session: *const c_char, uid_out: *mut u32) -> c_int {
    if uid_out.is_null() {
        return SD_ERR_INVAL;
    }
    // SAFETY: Caller guarantees `session` is readable through NUL within `MAX_BUS_NAME_LEN`.
    let sid = match unsafe { read_c_str_bounded(session, MAX_BUS_NAME_LEN) } {
        Ok(s) => s,
        Err(rc) => return rc,
    };
    let mut val = 0u32;
    let rc = with_rt(|rt| match rt.session_uid(sid) {
        Some(u) => {
            val = u;
            0
        }
        None => SD_ERR_NOENT,
    });
    if rc == 0 {
        // SAFETY: `uid_out` verified non-null and writable.
        return unsafe { write_out(uid_out, val) };
    }
    rc
}

/// Exports `sd_session_get_leader(session, leader_out)` (`LIBSYSTEMD_254`).
///
/// # Safety
/// `session` must be readable through NUL; `leader_out` must be writable for `c_int`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn sd_session_get_leader(
    session: *const c_char,
    leader_out: *mut c_int,
) -> c_int {
    if leader_out.is_null() {
        return SD_ERR_INVAL;
    }
    // SAFETY: Caller guarantees `session` is readable through NUL within `MAX_BUS_NAME_LEN`.
    let sid = match unsafe { read_c_str_bounded(session, MAX_BUS_NAME_LEN) } {
        Ok(s) => s,
        Err(rc) => return rc,
    };
    let mut val = 0i32;
    let rc = with_rt(|rt| match rt.session_leader(sid) {
        Some(pid) => {
            val = c_int::try_from(pid).unwrap_or(0);
            0
        }
        None => SD_ERR_NOENT,
    });
    if rc == 0 {
        // SAFETY: `leader_out` verified non-null and writable.
        return unsafe { write_out(leader_out, val) };
    }
    rc
}

/// Exports `sd_session_get_vt(session, vtnr_out)`.
///
/// # Safety
/// `session` must be readable through NUL; `vtnr_out` must be writable for `u32`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn sd_session_get_vt(session: *const c_char, vtnr_out: *mut u32) -> c_int {
    if vtnr_out.is_null() {
        return SD_ERR_INVAL;
    }
    // SAFETY: Caller guarantees `session` is readable through NUL within `MAX_BUS_NAME_LEN`.
    let sid = match unsafe { read_c_str_bounded(session, MAX_BUS_NAME_LEN) } {
        Ok(s) => s,
        Err(rc) => return rc,
    };
    with_rt(|rt| {
        let _ = rt.login.session_info(sid);
        SD_ERR_NOENT
    })
}

/// Shared caller-buffer helper for `sd_session_get_*` string attributes.
///
/// # Safety
/// `session` must be readable through NUL; `ret_buf` must be writable for `buf_len` bytes.
unsafe fn session_attr_out(
    session: *const c_char,
    ret_buf: *mut c_char,
    buf_len: usize,
    value: &'static str,
) -> c_int {
    // SAFETY: Caller guarantees `session` is readable through NUL within `MAX_BUS_NAME_LEN`.
    let sid = match unsafe { read_c_str_bounded(session, MAX_BUS_NAME_LEN) } {
        Ok(s) => s,
        Err(rc) => return rc,
    };
    with_rt(|rt| match rt.login.session_info(sid) {
        // SAFETY: Caller guarantees `ret_buf` is writable for `buf_len` bytes.
        Some(_) => unsafe { write_c_str(ret_buf, buf_len, value) },
        None => SD_ERR_NOENT,
    })
}

/// Exports `sd_session_get_seat(session, ret_buf, buf_len)`.
///
/// # Safety
/// `session` must be readable through NUL; `ret_buf` must be writable for `buf_len` bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn sd_session_get_seat(
    session: *const c_char,
    ret_buf: *mut c_char,
    buf_len: usize,
) -> c_int {
    // SAFETY: Forwarded with identical preconditions.
    unsafe { session_attr_out(session, ret_buf, buf_len, "seat0") }
}

/// Exports `sd_session_get_type(session, ret_buf, buf_len)`.
///
/// # Safety
/// `session` must be readable through NUL; `ret_buf` must be writable for `buf_len` bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn sd_session_get_type(
    session: *const c_char,
    ret_buf: *mut c_char,
    buf_len: usize,
) -> c_int {
    // SAFETY: Forwarded with identical preconditions.
    unsafe { session_attr_out(session, ret_buf, buf_len, "wayland") }
}

/// Exports `sd_session_get_class(session, ret_buf, buf_len)`.
///
/// # Safety
/// `session` must be readable through NUL; `ret_buf` must be writable for `buf_len` bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn sd_session_get_class(
    session: *const c_char,
    ret_buf: *mut c_char,
    buf_len: usize,
) -> c_int {
    // SAFETY: Forwarded with identical preconditions.
    unsafe { session_attr_out(session, ret_buf, buf_len, "user") }
}

/// Exports `sd_session_get_state(session, ret_buf, buf_len)`.
///
/// # Safety
/// `session` must be readable through NUL; `ret_buf` must be writable for `buf_len` bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn sd_session_get_state(
    session: *const c_char,
    ret_buf: *mut c_char,
    buf_len: usize,
) -> c_int {
    // SAFETY: Caller guarantees `session` is readable through NUL within `MAX_BUS_NAME_LEN`.
    let sid = match unsafe { read_c_str_bounded(session, MAX_BUS_NAME_LEN) } {
        Ok(s) => s,
        Err(rc) => return rc,
    };
    with_rt(|rt| match rt.session_state(sid) {
        // SAFETY: Caller guarantees `ret_buf` is writable for `buf_len` bytes.
        Some(st) => unsafe { write_c_str(ret_buf, buf_len, st) },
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

/// Exports `sd_seat_can_multi_session(seat)`.
///
/// # Safety
/// `seat` must be `NULL` or a valid NUL-terminated UTF-8 string within [`MAX_BUS_NAME_LEN`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn sd_seat_can_multi_session(seat: *const c_char) -> c_int {
    // SAFETY: Caller guarantees `seat` is readable through NUL within `MAX_BUS_NAME_LEN`.
    let sid = match unsafe { read_c_str_bounded(seat, MAX_BUS_NAME_LEN) } {
        Ok(s) => s,
        Err(rc) => return rc,
    };
    with_rt(|rt| match rt.login.seat_info(sid) {
        Some(_) => 1,
        None => SD_ERR_NOENT,
    })
}

/// Exports `sd_seat_can_tty(seat)`.
///
/// # Safety
/// `seat` must be `NULL` or a valid NUL-terminated UTF-8 string within [`MAX_BUS_NAME_LEN`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn sd_seat_can_tty(seat: *const c_char) -> c_int {
    // SAFETY: Caller guarantees `seat` is readable through NUL within `MAX_BUS_NAME_LEN`.
    let sid = match unsafe { read_c_str_bounded(seat, MAX_BUS_NAME_LEN) } {
        Ok(s) => s,
        Err(rc) => return rc,
    };
    with_rt(|rt| match rt.login.seat_info(sid) {
        Some(_) => 1,
        None => SD_ERR_NOENT,
    })
}

/// Exports `sd_uid_is_on_seat(uid, require_active, seat)`.
///
/// # Safety
/// `seat` must be `NULL` or a valid NUL-terminated UTF-8 string within [`MAX_BUS_NAME_LEN`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn sd_uid_is_on_seat(
    uid: u32,
    require_active: c_int,
    seat: *const c_char,
) -> c_int {
    // SAFETY: Caller guarantees `seat` is readable through NUL within `MAX_BUS_NAME_LEN`.
    let sid = match unsafe { read_c_str_bounded(seat, MAX_BUS_NAME_LEN) } {
        Ok(s) => s,
        Err(rc) => return rc,
    };
    with_rt(|rt| {
        if rt.login.seat_info(sid).is_none() {
            return SD_ERR_NOENT;
        }
        match rt.login.uid_has_session(uid) {
            Some(active) if require_active == 0 || active => 1,
            Some(_) => 0,
            None => 0,
        }
    })
}

/// Exports `sd_uid_get_state(uid, ret_buf, buf_len)`.
///
/// # Safety
/// `ret_buf` must be writable for at least `buf_len` bytes when non-null.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn sd_uid_get_state(uid: u32, ret_buf: *mut c_char, buf_len: usize) -> c_int {
    with_rt(|rt| match rt.uid_state(uid) {
        // SAFETY: Caller guarantees `ret_buf` is writable for `buf_len` bytes.
        Some(st) => unsafe { write_c_str(ret_buf, buf_len, st) },
        None => SD_ERR_NOENT,
    })
}

// ===========================================================================
// sd_event_* / sd_event_source_* (`LIBSYSTEMD_221`)
// ===========================================================================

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
        // SAFETY: `ret` verified non-null and writable.
        return unsafe { write_out(ret, ptr::without_provenance_mut(created_id)) };
    }
    rc
}

/// Exports `sd_event_default(ret)`.
///
/// # Safety
/// `ret` must be `NULL` or a valid writable pointer slot.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn sd_event_default(ret: *mut *mut SdEventHandle) -> c_int {
    if ret.is_null() {
        return SD_ERR_INVAL;
    }
    let mut event_id = 0usize;
    let rc = with_rt(|rt| match rt.default_event() {
        Ok(id) => {
            event_id = id;
            0
        }
        Err(e) => client_err_to_errno(e),
    });
    if rc == 0 {
        // SAFETY: `ret` verified non-null and writable.
        return unsafe { write_out(ret, ptr::without_provenance_mut(event_id)) };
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
            rt.drop_event(id);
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
            if let Some(ext) = rt.event_ext.get_mut(&id) {
                ext.state = crate::core::SD_EVENT_EXITING;
            }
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
        // SAFETY: `code_out` verified non-null and writable.
        return unsafe { write_out(code_out, val) };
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
        // SAFETY: `usec_out` verified non-null and writable.
        return unsafe { write_out(usec_out, val) };
    }
    rc
}

/// Exports `sd_event_get_fd(e)`.
#[unsafe(no_mangle)]
pub extern "C" fn sd_event_get_fd(e: *mut SdEventHandle) -> c_int {
    let Some(id) = handle_id(e) else {
        return SD_ERR_INVAL;
    };
    with_rt(|rt| match rt.event_fd(id) {
        Ok(fd) => fd,
        Err(rc) => rc,
    })
}

/// Exports `sd_event_get_state(e)`.
#[unsafe(no_mangle)]
pub extern "C" fn sd_event_get_state(e: *mut SdEventHandle) -> c_int {
    let Some(id) = handle_id(e) else {
        return SD_ERR_INVAL;
    };
    with_rt(|rt| match rt.event_ext.get(&id) {
        Some(ext) => ext.state,
        None => SD_ERR_BADF,
    })
}

/// Exports `sd_event_prepare(e)`.
#[unsafe(no_mangle)]
pub extern "C" fn sd_event_prepare(e: *mut SdEventHandle) -> c_int {
    let Some(id) = handle_id(e) else {
        return SD_ERR_INVAL;
    };
    with_rt(|rt| match rt.event_ext.get_mut(&id) {
        Some(ext) => {
            if ext.state == crate::core::SD_EVENT_EXITING {
                ext.state = crate::core::SD_EVENT_FINISHED;
                return 0;
            }
            ext.state = crate::core::SD_EVENT_ARMED;
            0
        }
        None => SD_ERR_BADF,
    })
}

/// Exports `sd_event_wait(e, timeout_usec)`.
#[unsafe(no_mangle)]
pub extern "C" fn sd_event_wait(e: *mut SdEventHandle, _timeout_usec: u64) -> c_int {
    let Some(id) = handle_id(e) else {
        return SD_ERR_INVAL;
    };
    with_rt(|rt| match rt.event_ext.get_mut(&id) {
        Some(ext) => {
            if ext.state == crate::core::SD_EVENT_FINISHED {
                return 0;
            }
            ext.state = crate::core::SD_EVENT_INITIAL;
            0
        }
        None => SD_ERR_BADF,
    })
}

/// Exports `sd_event_dispatch(e)`.
#[unsafe(no_mangle)]
pub extern "C" fn sd_event_dispatch(e: *mut SdEventHandle) -> c_int {
    let Some(id) = handle_id(e) else {
        return SD_ERR_INVAL;
    };
    with_rt(|rt| match rt.event_ext.get_mut(&id) {
        Some(ext) => {
            if ext.state == crate::core::SD_EVENT_EXITING {
                ext.state = crate::core::SD_EVENT_FINISHED;
                return 0;
            }
            ext.state = crate::core::SD_EVENT_INITIAL;
            1
        }
        None => SD_ERR_BADF,
    })
}

/// Exports `sd_event_run(e, timeout_usec)`.
#[unsafe(no_mangle)]
pub extern "C" fn sd_event_run(e: *mut SdEventHandle, timeout_usec: u64) -> c_int {
    let rc = sd_event_prepare(e);
    if rc != 0 {
        return rc;
    }
    let _ = sd_event_wait(e, timeout_usec);
    let Some(id) = handle_id(e) else {
        return SD_ERR_INVAL;
    };
    with_rt(|rt| match rt.events.get(&id) {
        Some(ev) if ev.exit_code().is_some() => 0,
        Some(_) => 1,
        None => SD_ERR_BADF,
    })
}

/// Exports `sd_event_loop(e)`.
#[unsafe(no_mangle)]
pub extern "C" fn sd_event_loop(e: *mut SdEventHandle) -> c_int {
    let Some(id) = handle_id(e) else {
        return SD_ERR_INVAL;
    };
    with_rt(|rt| match rt.events.get(&id) {
        Some(ev) => ev.exit_code().unwrap_or(0),
        None => SD_ERR_BADF,
    })
}

/// Exports `sd_event_source_ref(s)`.
#[unsafe(no_mangle)]
pub extern "C" fn sd_event_source_ref(s: *mut SdEventSourceHandle) -> *mut SdEventSourceHandle {
    let Some(id) = handle_id(s) else {
        return ptr::null_mut();
    };
    let rc = with_rt(|rt| match rt.event_sources.get_mut(&id) {
        Some(src) => match src.refs.checked_add(1) {
            Some(n) => {
                src.refs = n;
                0
            }
            None => crate::core::SD_ERR_NOMEM,
        },
        None => SD_ERR_BADF,
    });
    if rc == 0 { s } else { ptr::null_mut() }
}

/// Exports `sd_event_source_unref(s)`.
#[unsafe(no_mangle)]
pub extern "C" fn sd_event_source_unref(s: *mut SdEventSourceHandle) -> *mut SdEventSourceHandle {
    let Some(id) = handle_id(s) else {
        return ptr::null_mut();
    };
    let _ = with_rt(|rt| {
        let should_drop = rt.event_sources.get_mut(&id).is_some_and(|src| {
            src.refs = src.refs.saturating_sub(1);
            src.refs == 0
        });
        if should_drop {
            rt.event_sources.remove(&id);
            crate::core::GLOBAL_LATCH.release_handle();
        }
        0
    });
    ptr::null_mut()
}

/// Exports `sd_event_source_get_enabled(s, enabled_out)`.
///
/// # Safety
/// `enabled_out` must be `NULL` or a writable `c_int` slot.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn sd_event_source_get_enabled(
    s: *mut SdEventSourceHandle,
    enabled_out: *mut c_int,
) -> c_int {
    let Some(id) = handle_id(s) else {
        return SD_ERR_INVAL;
    };
    if enabled_out.is_null() {
        return SD_ERR_INVAL;
    }
    let mut val = 0i32;
    let rc = with_rt(|rt| match rt.event_sources.get(&id) {
        Some(src) => {
            val = src.enabled;
            0
        }
        None => SD_ERR_BADF,
    });
    if rc == 0 {
        // SAFETY: `enabled_out` verified non-null and writable.
        return unsafe { write_out(enabled_out, val) };
    }
    rc
}

/// Exports `sd_event_source_set_enabled(s, enabled)`.
#[unsafe(no_mangle)]
pub extern "C" fn sd_event_source_set_enabled(
    s: *mut SdEventSourceHandle,
    enabled: c_int,
) -> c_int {
    let Some(id) = handle_id(s) else {
        return SD_ERR_INVAL;
    };
    if enabled != SD_EVENT_OFF && enabled != SD_EVENT_ON && enabled != SD_EVENT_ONESHOT {
        return SD_ERR_INVAL;
    }
    with_rt(|rt| match rt.event_sources.get_mut(&id) {
        Some(src) => {
            src.enabled = enabled;
            0
        }
        None => SD_ERR_BADF,
    })
}

/// Exports `sd_event_source_get_priority(s, priority_out)`.
///
/// # Safety
/// `priority_out` must be `NULL` or a writable `i64` slot.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn sd_event_source_get_priority(
    s: *mut SdEventSourceHandle,
    priority_out: *mut i64,
) -> c_int {
    let Some(id) = handle_id(s) else {
        return SD_ERR_INVAL;
    };
    if priority_out.is_null() {
        return SD_ERR_INVAL;
    }
    let mut val = 0i64;
    let rc = with_rt(|rt| match rt.event_sources.get(&id) {
        Some(src) => {
            val = src.priority;
            0
        }
        None => SD_ERR_BADF,
    });
    if rc == 0 {
        // SAFETY: `priority_out` verified non-null and writable.
        return unsafe { write_out(priority_out, val) };
    }
    rc
}

/// Exports `sd_event_source_set_priority(s, priority)`.
#[unsafe(no_mangle)]
pub extern "C" fn sd_event_source_set_priority(
    s: *mut SdEventSourceHandle,
    priority: i64,
) -> c_int {
    let Some(id) = handle_id(s) else {
        return SD_ERR_INVAL;
    };
    with_rt(|rt| match rt.event_sources.get_mut(&id) {
        Some(src) => {
            src.priority = priority;
            0
        }
        None => SD_ERR_BADF,
    })
}
