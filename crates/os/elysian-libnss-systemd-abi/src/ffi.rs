//! Isolated `extern "C"` exports for `libnss_systemd.so.2` (`_nss_systemd_*`).

use core::ffi::{c_char, c_int};
use core::ptr;
use std::panic::{AssertUnwindSafe, catch_unwind};

use crate::core::{
    ERRNO_INVAL, ERRNO_RANGE, GroupRecord, MAX_NSS_FIELD_BYTES, NSS_STATUS_NOTFOUND,
    NSS_STATUS_SUCCESS, NSS_STATUS_TRYAGAIN, NSS_STATUS_UNAVAIL, NssPamRuntime, PasswdRecord,
    global_runtime,
};
use crate::iter::{enum_state, initgroups_write_cap, is_blocked, set_blocked};

/// glibc-compatible `struct passwd` layout.
#[repr(C)]
pub struct Passwd {
    /// Login name (`pw_name`).
    pub pw_name: *mut c_char,
    /// Password placeholder (`pw_passwd`).
    pub pw_passwd: *mut c_char,
    /// User ID (`pw_uid`).
    pub pw_uid: u32,
    /// Primary group ID (`pw_gid`).
    pub pw_gid: u32,
    /// Real name / GECOS (`pw_gecos`).
    pub pw_gecos: *mut c_char,
    /// Home directory (`pw_dir`).
    pub pw_dir: *mut c_char,
    /// Login shell (`pw_shell`).
    pub pw_shell: *mut c_char,
}

#[cfg(target_pointer_width = "64")]
const _: () = {
    assert!(core::mem::size_of::<Passwd>() == 48);
    assert!(core::mem::align_of::<Passwd>() == 8);
    assert!(core::mem::offset_of!(Passwd, pw_name) == 0);
    assert!(core::mem::offset_of!(Passwd, pw_passwd) == 8);
    assert!(core::mem::offset_of!(Passwd, pw_uid) == 16);
    assert!(core::mem::offset_of!(Passwd, pw_gid) == 20);
    assert!(core::mem::offset_of!(Passwd, pw_gecos) == 24);
    assert!(core::mem::offset_of!(Passwd, pw_dir) == 32);
    assert!(core::mem::offset_of!(Passwd, pw_shell) == 40);
};

/// glibc-compatible `struct group` layout.
#[repr(C)]
pub struct Group {
    /// Group name (`gr_name`).
    pub gr_name: *mut c_char,
    /// Password placeholder (`gr_passwd`).
    pub gr_passwd: *mut c_char,
    /// Group ID (`gr_gid`).
    pub gr_gid: u32,
    /// `NULL`-terminated array of member name pointers (`gr_mem`).
    pub gr_mem: *mut *mut c_char,
}

#[cfg(target_pointer_width = "64")]
const _: () = {
    assert!(core::mem::size_of::<Group>() == 32);
    assert!(core::mem::align_of::<Group>() == 8);
    assert!(core::mem::offset_of!(Group, gr_name) == 0);
    assert!(core::mem::offset_of!(Group, gr_passwd) == 8);
    assert!(core::mem::offset_of!(Group, gr_gid) == 16);
    assert!(core::mem::offset_of!(Group, gr_mem) == 24);
};

fn with_rt<F: FnOnce(&mut NssPamRuntime) -> c_int>(fail: c_int, f: F) -> c_int {
    catch_unwind(AssertUnwindSafe(|| match global_runtime().lock() {
        Ok(mut guard) => {
            if guard.is_faulted() {
                fail
            } else {
                f(&mut guard)
            }
        }
        Err(_) => fail,
    }))
    .unwrap_or(fail)
}

/// Writes `code` into `*errnop` when non-null.
///
/// # Safety
/// `errnop` must be `NULL` or writable for one `c_int`.
unsafe fn set_errno(errnop: *mut c_int, code: c_int) {
    if !errnop.is_null() {
        // SAFETY: Caller guarantees `errnop` is writable for one `c_int`.
        unsafe { *errnop = code };
    }
}

/// Reads a bounded NUL-terminated UTF-8 string.
///
/// # Safety
/// If non-null, `ptr` must be readable through NUL within `max_len + 1` bytes.
unsafe fn read_c_str_bounded<'a>(ptr: *const c_char, max_len: usize) -> Result<&'a str, c_int> {
    if ptr.is_null() {
        return Err(ERRNO_INVAL);
    }
    let mut len = 0usize;
    while len <= max_len {
        // SAFETY: Caller guarantees `ptr` is readable through NUL within `max_len + 1`.
        let b = unsafe { *ptr.add(len) as u8 };
        if b == 0 {
            // SAFETY: Bytes `0..len` were verified readable and non-NUL above.
            let slice = unsafe { core::slice::from_raw_parts(ptr.cast::<u8>(), len) };
            return core::str::from_utf8(slice).map_err(|_| ERRNO_INVAL);
        }
        len += 1;
    }
    Err(ERRNO_INVAL)
}

/// Copies a NUL-terminated string into `buffer[cursor..buflen]`.
///
/// # Safety
/// `buffer` must be writable for `buflen` bytes.
unsafe fn push_c_str(
    buffer: *mut c_char,
    buflen: usize,
    cursor: &mut usize,
    s: &str,
) -> Option<*mut c_char> {
    let bytes = s.as_bytes();
    let need = bytes.len().checked_add(1)?;
    let end = cursor.checked_add(need)?;
    if end > buflen {
        return None;
    }
    // SAFETY: Caller guarantees `buffer` is writable for `buflen >= end`.
    unsafe {
        let dst = buffer.add(*cursor);
        ptr::copy_nonoverlapping(bytes.as_ptr(), dst.cast::<u8>(), bytes.len());
        *dst.add(bytes.len()) = 0;
        *cursor = end;
        Some(dst)
    }
}

/// Packs a [`PasswdRecord`] wholly inside caller-supplied `buffer[0..buflen]`.
///
/// # Safety
/// `pwd` and `buffer` (`buflen` bytes) must be valid writable pointers.
unsafe fn fill_passwd(
    rec: &PasswdRecord,
    pwd: *mut Passwd,
    buffer: *mut c_char,
    buflen: usize,
    errnop: *mut c_int,
) -> c_int {
    let mut cursor = 0usize;
    // SAFETY: Caller guarantees `buffer` and `pwd` are writable.
    unsafe {
        let Some(pw_name) = push_c_str(buffer, buflen, &mut cursor, &rec.name) else {
            set_errno(errnop, ERRNO_RANGE);
            return NSS_STATUS_TRYAGAIN;
        };
        let Some(pw_passwd) = push_c_str(buffer, buflen, &mut cursor, "x") else {
            set_errno(errnop, ERRNO_RANGE);
            return NSS_STATUS_TRYAGAIN;
        };
        let Some(pw_gecos) = push_c_str(buffer, buflen, &mut cursor, &rec.gecos) else {
            set_errno(errnop, ERRNO_RANGE);
            return NSS_STATUS_TRYAGAIN;
        };
        let Some(pw_dir) = push_c_str(buffer, buflen, &mut cursor, &rec.dir) else {
            set_errno(errnop, ERRNO_RANGE);
            return NSS_STATUS_TRYAGAIN;
        };
        let Some(pw_shell) = push_c_str(buffer, buflen, &mut cursor, &rec.shell) else {
            set_errno(errnop, ERRNO_RANGE);
            return NSS_STATUS_TRYAGAIN;
        };
        *pwd = Passwd {
            pw_name,
            pw_passwd,
            pw_uid: rec.uid,
            pw_gid: rec.gid,
            pw_gecos,
            pw_dir,
            pw_shell,
        };
    }
    NSS_STATUS_SUCCESS
}

/// Packs a [`GroupRecord`] wholly inside caller-supplied `buffer[0..buflen]`.
///
/// # Safety
/// `grp` and `buffer` (`buflen` bytes) must be valid writable pointers.
unsafe fn fill_group(
    rec: &GroupRecord,
    grp: *mut Group,
    buffer: *mut c_char,
    buflen: usize,
    errnop: *mut c_int,
) -> c_int {
    let ptr_align = core::mem::align_of::<*mut c_char>();
    let ptr_size = core::mem::size_of::<*mut c_char>();
    let offset = buffer.addr() % ptr_align;
    let pad = if offset == 0 { 0 } else { ptr_align - offset };
    let slots = rec.members.len().checked_add(1);
    let arr_bytes = slots.and_then(|s| s.checked_mul(ptr_size));
    let Some(mut cursor) = arr_bytes
        .and_then(|a| pad.checked_add(a))
        .filter(|n| *n <= buflen)
    else {
        // SAFETY: Forwarded with caller `errnop` contract.
        unsafe { set_errno(errnop, ERRNO_RANGE) };
        return NSS_STATUS_TRYAGAIN;
    };
    // SAFETY: `buffer + pad` is aligned for `*mut c_char` and writable for `slots` entries.
    unsafe {
        let mem_ptr = buffer.add(pad).cast::<*mut c_char>();
        let Some(gr_name) = push_c_str(buffer, buflen, &mut cursor, &rec.name) else {
            set_errno(errnop, ERRNO_RANGE);
            return NSS_STATUS_TRYAGAIN;
        };
        let Some(gr_passwd) = push_c_str(buffer, buflen, &mut cursor, "x") else {
            set_errno(errnop, ERRNO_RANGE);
            return NSS_STATUS_TRYAGAIN;
        };
        for (idx, m) in rec.members.iter().enumerate() {
            let Some(mp) = push_c_str(buffer, buflen, &mut cursor, m) else {
                set_errno(errnop, ERRNO_RANGE);
                return NSS_STATUS_TRYAGAIN;
            };
            *mem_ptr.add(idx) = mp;
        }
        *mem_ptr.add(rec.members.len()) = ptr::null_mut();
        *grp = Group {
            gr_name,
            gr_passwd,
            gr_gid: rec.gid,
            gr_mem: mem_ptr,
        };
    }
    NSS_STATUS_SUCCESS
}

/// Exports `_nss_systemd_block(blocked)`.
#[unsafe(no_mangle)]
pub extern "C" fn _nss_systemd_block(blocked: c_int) {
    set_blocked(blocked != 0);
}

/// Exports `_nss_systemd_is_blocked()`.
#[unsafe(no_mangle)]
pub extern "C" fn _nss_systemd_is_blocked() -> c_int {
    c_int::from(is_blocked())
}

/// Exports `_nss_systemd_getpwnam_r`.
///
/// # Safety
/// `name`, `pwd`, `buffer` (`buflen` bytes), and `errnop` must be valid when non-null.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn _nss_systemd_getpwnam_r(
    name: *const c_char,
    pwd: *mut Passwd,
    buffer: *mut c_char,
    buflen: usize,
    errnop: *mut c_int,
) -> c_int {
    if is_blocked() {
        return NSS_STATUS_NOTFOUND;
    }
    if pwd.is_null() || buffer.is_null() {
        // SAFETY: Forwarded with caller `errnop` contract.
        unsafe { set_errno(errnop, ERRNO_INVAL) };
        return NSS_STATUS_UNAVAIL;
    }
    // SAFETY: Caller guarantees `name` is readable through NUL.
    let Ok(uname) = (unsafe { read_c_str_bounded(name, MAX_NSS_FIELD_BYTES) }) else {
        // SAFETY: Forwarded with caller `errnop` contract.
        unsafe { set_errno(errnop, ERRNO_INVAL) };
        return NSS_STATUS_NOTFOUND;
    };
    with_rt(NSS_STATUS_UNAVAIL, |rt| match rt.passwd_by_name(uname) {
        // SAFETY: Caller guarantees `pwd`, `buffer`, `errnop` are valid.
        Some(rec) => unsafe { fill_passwd(rec, pwd, buffer, buflen, errnop) },
        None => NSS_STATUS_NOTFOUND,
    })
}

/// Exports `_nss_systemd_getpwuid_r`.
///
/// # Safety
/// `pwd`, `buffer` (`buflen` bytes), and `errnop` must be valid when non-null.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn _nss_systemd_getpwuid_r(
    uid: u32,
    pwd: *mut Passwd,
    buffer: *mut c_char,
    buflen: usize,
    errnop: *mut c_int,
) -> c_int {
    if is_blocked() {
        return NSS_STATUS_NOTFOUND;
    }
    if pwd.is_null() || buffer.is_null() {
        // SAFETY: Forwarded with caller `errnop` contract.
        unsafe { set_errno(errnop, ERRNO_INVAL) };
        return NSS_STATUS_UNAVAIL;
    }
    with_rt(NSS_STATUS_UNAVAIL, |rt| match rt.passwd_by_uid(uid) {
        // SAFETY: Caller guarantees `pwd`, `buffer`, `errnop` are valid.
        Some(rec) => unsafe { fill_passwd(rec, pwd, buffer, buflen, errnop) },
        None => NSS_STATUS_NOTFOUND,
    })
}

/// Exports `_nss_systemd_getgrnam_r`.
///
/// # Safety
/// `name`, `grp`, `buffer` (`buflen` bytes), and `errnop` must be valid when non-null.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn _nss_systemd_getgrnam_r(
    name: *const c_char,
    grp: *mut Group,
    buffer: *mut c_char,
    buflen: usize,
    errnop: *mut c_int,
) -> c_int {
    if is_blocked() {
        return NSS_STATUS_NOTFOUND;
    }
    if grp.is_null() || buffer.is_null() {
        // SAFETY: Forwarded with caller `errnop` contract.
        unsafe { set_errno(errnop, ERRNO_INVAL) };
        return NSS_STATUS_UNAVAIL;
    }
    // SAFETY: Caller guarantees `name` is readable through NUL.
    let Ok(gname) = (unsafe { read_c_str_bounded(name, MAX_NSS_FIELD_BYTES) }) else {
        // SAFETY: Forwarded with caller `errnop` contract.
        unsafe { set_errno(errnop, ERRNO_INVAL) };
        return NSS_STATUS_NOTFOUND;
    };
    with_rt(NSS_STATUS_UNAVAIL, |rt| match rt.group_by_name(gname) {
        // SAFETY: Caller guarantees `grp`, `buffer`, `errnop` are valid.
        Some(rec) => unsafe { fill_group(rec, grp, buffer, buflen, errnop) },
        None => NSS_STATUS_NOTFOUND,
    })
}

/// Exports `_nss_systemd_getgrgid_r`.
///
/// # Safety
/// `grp`, `buffer` (`buflen` bytes), and `errnop` must be valid when non-null.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn _nss_systemd_getgrgid_r(
    gid: u32,
    grp: *mut Group,
    buffer: *mut c_char,
    buflen: usize,
    errnop: *mut c_int,
) -> c_int {
    if is_blocked() {
        return NSS_STATUS_NOTFOUND;
    }
    if grp.is_null() || buffer.is_null() {
        // SAFETY: Forwarded with caller `errnop` contract.
        unsafe { set_errno(errnop, ERRNO_INVAL) };
        return NSS_STATUS_UNAVAIL;
    }
    with_rt(NSS_STATUS_UNAVAIL, |rt| match rt.group_by_gid(gid) {
        // SAFETY: Caller guarantees `grp`, `buffer`, `errnop` are valid.
        Some(rec) => unsafe { fill_group(rec, grp, buffer, buflen, errnop) },
        None => NSS_STATUS_NOTFOUND,
    })
}

/// Exports `_nss_systemd_initgroups_dyn` without reallocating foreign buffers.
///
/// # Safety
/// `user`, `start`, `size`, `groupsp`, and `errnop` must be valid pointers;
/// `*groupsp` must be writable for `*size` `u32` elements.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn _nss_systemd_initgroups_dyn(
    user: *const c_char,
    group: u32,
    start: *mut isize,
    size: *mut isize,
    groupsp: *mut *mut u32,
    limit: isize,
    errnop: *mut c_int,
) -> c_int {
    if is_blocked() {
        return NSS_STATUS_NOTFOUND;
    }
    if start.is_null() || size.is_null() || groupsp.is_null() {
        // SAFETY: Forwarded with caller `errnop` contract.
        unsafe { set_errno(errnop, ERRNO_INVAL) };
        return NSS_STATUS_UNAVAIL;
    }
    // SAFETY: Caller guarantees `user` is readable through NUL.
    let Ok(uname) = (unsafe { read_c_str_bounded(user, MAX_NSS_FIELD_BYTES) }) else {
        // SAFETY: Forwarded with caller `errnop` contract.
        unsafe { set_errno(errnop, ERRNO_INVAL) };
        return NSS_STATUS_NOTFOUND;
    };
    with_rt(NSS_STATUS_UNAVAIL, |rt| {
        let extra = rt.supplementary_gids(uname, group);
        if extra.is_empty() {
            return NSS_STATUS_NOTFOUND;
        }
        // SAFETY: Caller guarantees `start`, `size`, `groupsp`, and `*groupsp` are valid.
        unsafe {
            let cur_start = *start;
            let cur_size = *size;
            let buf = *groupsp;
            let Some(cap) =
                initgroups_write_cap(cur_start, cur_size, limit).filter(|_| !buf.is_null())
            else {
                set_errno(errnop, ERRNO_INVAL);
                return NSS_STATUS_UNAVAIL;
            };
            let mut idx = cur_start;
            for gid in extra {
                if idx >= cap {
                    if limit > 0 && idx >= limit {
                        break;
                    }
                    *start = idx;
                    set_errno(errnop, ERRNO_RANGE);
                    return NSS_STATUS_TRYAGAIN;
                }
                *buf.add(idx as usize) = gid;
                idx += 1;
            }
            *start = idx;
        }
        NSS_STATUS_SUCCESS
    })
}

/// Exports `_nss_systemd_setpwent(stayopen)`.
#[unsafe(no_mangle)]
pub extern "C" fn _nss_systemd_setpwent(_stayopen: c_int) -> c_int {
    catch_unwind(AssertUnwindSafe(|| {
        if let Ok(mut st) = enum_state().lock() {
            st.pw_cursor = 0;
            NSS_STATUS_SUCCESS
        } else {
            NSS_STATUS_UNAVAIL
        }
    }))
    .unwrap_or(NSS_STATUS_UNAVAIL)
}

/// Exports `_nss_systemd_endpwent()`.
#[unsafe(no_mangle)]
pub extern "C" fn _nss_systemd_endpwent() -> c_int {
    _nss_systemd_setpwent(0)
}

/// Exports `_nss_systemd_getpwent_r` (returns `NOTFOUND` when blocked or exhausted).
///
/// # Safety
/// `pwd`, `buffer` (`buflen` bytes), and `errnop` must be valid when non-null.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn _nss_systemd_getpwent_r(
    pwd: *mut Passwd,
    buffer: *mut c_char,
    buflen: usize,
    errnop: *mut c_int,
) -> c_int {
    if is_blocked() {
        return NSS_STATUS_NOTFOUND;
    }
    if pwd.is_null() || buffer.is_null() || buflen == 0 {
        // SAFETY: Forwarded with caller `errnop` contract.
        unsafe { set_errno(errnop, ERRNO_INVAL) };
        return NSS_STATUS_UNAVAIL;
    }
    NSS_STATUS_NOTFOUND
}

/// Exports `_nss_systemd_setgrent(stayopen)`.
#[unsafe(no_mangle)]
pub extern "C" fn _nss_systemd_setgrent(_stayopen: c_int) -> c_int {
    catch_unwind(AssertUnwindSafe(|| {
        if let Ok(mut st) = enum_state().lock() {
            st.gr_cursor = 0;
            NSS_STATUS_SUCCESS
        } else {
            NSS_STATUS_UNAVAIL
        }
    }))
    .unwrap_or(NSS_STATUS_UNAVAIL)
}

/// Exports `_nss_systemd_endgrent()`.
#[unsafe(no_mangle)]
pub extern "C" fn _nss_systemd_endgrent() -> c_int {
    _nss_systemd_setgrent(0)
}

/// Exports `_nss_systemd_getgrent_r` (returns `NOTFOUND` when blocked or exhausted).
///
/// # Safety
/// `grp`, `buffer` (`buflen` bytes), and `errnop` must be valid when non-null.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn _nss_systemd_getgrent_r(
    grp: *mut Group,
    buffer: *mut c_char,
    buflen: usize,
    errnop: *mut c_int,
) -> c_int {
    if is_blocked() {
        return NSS_STATUS_NOTFOUND;
    }
    if grp.is_null() || buffer.is_null() || buflen == 0 {
        // SAFETY: Forwarded with caller `errnop` contract.
        unsafe { set_errno(errnop, ERRNO_INVAL) };
        return NSS_STATUS_UNAVAIL;
    }
    NSS_STATUS_NOTFOUND
}
