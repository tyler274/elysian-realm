//! Isolated minimal `extern "C"` boundary exporting `libnss_systemd.so.2` and
//! `pam_systemd.so` symbols with strict `NULL`/bounds/UTF-8/`ERANGE` checks,
//! caller-buffer-only string packing, integer handle IDs, and `catch_unwind`.

use core::ffi::{c_char, c_int};
use core::ptr;
use std::panic::{AssertUnwindSafe, catch_unwind};

use crate::core::{
    ERRNO_INVAL, ERRNO_RANGE, GroupRecord, MAX_NSS_FIELD_BYTES, NSS_STATUS_NOTFOUND,
    NSS_STATUS_SUCCESS, NSS_STATUS_TRYAGAIN, NSS_STATUS_UNAVAIL, NssPamRuntime, PAM_IGNORE,
    PAM_SERVICE_ERR, PAM_SESSION_ERR, PAM_SUCCESS, PasswdRecord, global_runtime,
};

/// glibc-compatible `struct passwd` layout.
#[repr(C)]
pub struct Passwd {
    /// Login name (`pw_name`).
    pub pw_name: *mut c_char,
    /// Password placeholder (`pw_passwd`, always `"x"`).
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

/// glibc-compatible `struct group` layout.
#[repr(C)]
pub struct Group {
    /// Group name (`gr_name`).
    pub gr_name: *mut c_char,
    /// Password placeholder (`gr_passwd`, always `"x"`).
    pub gr_passwd: *mut c_char,
    /// Group ID (`gr_gid`).
    pub gr_gid: u32,
    /// `NULL`-terminated array of member name pointers (`gr_mem`).
    pub gr_mem: *mut *mut c_char,
}

/// Opaque PAM handle representing an integer slot ID.
#[repr(C)]
pub struct PamHandle {
    _private: [u8; 0],
}

fn with_rt<F: FnOnce(&mut NssPamRuntime) -> c_int>(fail: c_int, f: F) -> c_int {
    catch_unwind(AssertUnwindSafe(|| match global_runtime().lock() {
        Ok(mut guard) => f(&mut guard),
        Err(_) => fail,
    }))
    .unwrap_or(fail)
}

fn handle_id(pamh: *mut PamHandle) -> Option<usize> {
    let id = pamh.addr();
    if id == 0 { None } else { Some(id) }
}

/// Writes `code` into `*errnop` when non-null.
///
/// # Safety
/// `errnop` must be `NULL` or valid writable memory for one `c_int`.
unsafe fn set_errno(errnop: *mut c_int, code: c_int) {
    if !errnop.is_null() {
        // SAFETY: Caller guarantees `errnop` is writable for one `c_int`.
        unsafe { *errnop = code };
    }
}

/// Reads a bounded NUL-terminated UTF-8 string.
///
/// # Safety
/// If non-null, `ptr` must be readable up to a NUL byte within `max_len + 1` bytes.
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

/// Packs one NUL-terminated UTF-8 string into `buffer[cursor..buflen]`.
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
    // SAFETY: Caller guarantees `buffer` is writable for `buflen >= end` bytes.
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
/// `pwd` and `buffer` must be valid writable pointers for `Passwd` and `buflen` bytes.
unsafe fn fill_passwd(
    rec: &PasswdRecord,
    pwd: *mut Passwd,
    buffer: *mut c_char,
    buflen: usize,
    errnop: *mut c_int,
) -> c_int {
    let mut cursor = 0usize;
    // SAFETY: Caller guarantees `buffer` is writable for `buflen` bytes and `pwd` is writable.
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
/// `grp` and `buffer` must be valid writable pointers for `Group` and `buflen` bytes.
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
    let slots = match rec.members.len().checked_add(1) {
        Some(n) => n,
        None => {
            // SAFETY: Forwarded with caller `errnop` contract.
            unsafe { set_errno(errnop, ERRNO_RANGE) };
            return NSS_STATUS_TRYAGAIN;
        }
    };
    let arr_bytes = match slots.checked_mul(ptr_size) {
        Some(n) => n,
        None => {
            // SAFETY: Forwarded with caller `errnop` contract.
            unsafe { set_errno(errnop, ERRNO_RANGE) };
            return NSS_STATUS_TRYAGAIN;
        }
    };
    let mut cursor = match pad.checked_add(arr_bytes) {
        Some(n) if n <= buflen => n,
        _ => {
            // SAFETY: Forwarded with caller `errnop` contract.
            unsafe { set_errno(errnop, ERRNO_RANGE) };
            return NSS_STATUS_TRYAGAIN;
        }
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

/// Registers a `passwd` account in the NSS runtime table.
///
/// # Safety
/// String pointers must be valid NUL-terminated UTF-8 strings within [`MAX_NSS_FIELD_BYTES`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn elysian_nss_register_passwd(
    name: *const c_char,
    uid: u32,
    gid: u32,
    gecos: *const c_char,
    dir: *const c_char,
    shell: *const c_char,
) -> c_int {
    // SAFETY: Caller guarantees each non-null pointer is readable through NUL.
    let rec = match unsafe {
        (
            read_c_str_bounded(name, MAX_NSS_FIELD_BYTES),
            read_c_str_bounded(gecos, MAX_NSS_FIELD_BYTES),
            read_c_str_bounded(dir, MAX_NSS_FIELD_BYTES),
            read_c_str_bounded(shell, MAX_NSS_FIELD_BYTES),
        )
    } {
        (Ok(n), Ok(g), Ok(d), Ok(s)) => PasswdRecord {
            name: n.to_string(),
            uid,
            gid,
            gecos: g.to_string(),
            dir: d.to_string(),
            shell: s.to_string(),
        },
        _ => return ERRNO_INVAL,
    };
    with_rt(ERRNO_INVAL, |rt| match rt.register_passwd(rec) {
        Ok(()) => 0,
        Err(_) => ERRNO_INVAL,
    })
}

/// Registers a `group` record with zero initial members in the NSS runtime table.
///
/// # Safety
/// `name` must be a valid NUL-terminated UTF-8 string within [`MAX_NSS_FIELD_BYTES`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn elysian_nss_register_group(name: *const c_char, gid: u32) -> c_int {
    // SAFETY: Caller guarantees `name` is readable through NUL.
    let Ok(gname) = (unsafe { read_c_str_bounded(name, MAX_NSS_FIELD_BYTES) }) else {
        return ERRNO_INVAL;
    };
    let rec = GroupRecord {
        name: gname.to_string(),
        gid,
        members: Vec::new(),
    };
    with_rt(ERRNO_INVAL, |rt| match rt.register_group(rec) {
        Ok(()) => 0,
        Err(_) => ERRNO_INVAL,
    })
}

/// Exports `_nss_systemd_getpwnam_r`.
///
/// # Safety
/// `name` must be a valid NUL-terminated string; `pwd`, `buffer` (`buflen` bytes),
/// and `errnop` must be valid writable pointers when non-null.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn _nss_systemd_getpwnam_r(
    name: *const c_char,
    pwd: *mut Passwd,
    buffer: *mut c_char,
    buflen: usize,
    errnop: *mut c_int,
) -> c_int {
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
        // SAFETY: `pwd`, `buffer`, `buflen`, `errnop` satisfy caller preconditions.
        Some(rec) => unsafe { fill_passwd(rec, pwd, buffer, buflen, errnop) },
        None => NSS_STATUS_NOTFOUND,
    })
}

/// Exports `_nss_systemd_getpwuid_r`.
///
/// # Safety
/// `pwd`, `buffer` (`buflen` bytes), and `errnop` must be valid writable pointers when non-null.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn _nss_systemd_getpwuid_r(
    uid: u32,
    pwd: *mut Passwd,
    buffer: *mut c_char,
    buflen: usize,
    errnop: *mut c_int,
) -> c_int {
    if pwd.is_null() || buffer.is_null() {
        // SAFETY: Forwarded with caller `errnop` contract.
        unsafe { set_errno(errnop, ERRNO_INVAL) };
        return NSS_STATUS_UNAVAIL;
    }
    with_rt(NSS_STATUS_UNAVAIL, |rt| match rt.passwd_by_uid(uid) {
        // SAFETY: `pwd`, `buffer`, `buflen`, `errnop` satisfy caller preconditions.
        Some(rec) => unsafe { fill_passwd(rec, pwd, buffer, buflen, errnop) },
        None => NSS_STATUS_NOTFOUND,
    })
}

/// Exports `_nss_systemd_getgrnam_r`.
///
/// # Safety
/// `name` must be a valid NUL-terminated string; `grp`, `buffer` (`buflen` bytes),
/// and `errnop` must be valid writable pointers when non-null.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn _nss_systemd_getgrnam_r(
    name: *const c_char,
    grp: *mut Group,
    buffer: *mut c_char,
    buflen: usize,
    errnop: *mut c_int,
) -> c_int {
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
        // SAFETY: `grp`, `buffer`, `buflen`, `errnop` satisfy caller preconditions.
        Some(rec) => unsafe { fill_group(rec, grp, buffer, buflen, errnop) },
        None => NSS_STATUS_NOTFOUND,
    })
}

/// Exports `_nss_systemd_getgrgid_r`.
///
/// # Safety
/// `grp`, `buffer` (`buflen` bytes), and `errnop` must be valid writable pointers when non-null.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn _nss_systemd_getgrgid_r(
    gid: u32,
    grp: *mut Group,
    buffer: *mut c_char,
    buflen: usize,
    errnop: *mut c_int,
) -> c_int {
    if grp.is_null() || buffer.is_null() {
        // SAFETY: Forwarded with caller `errnop` contract.
        unsafe { set_errno(errnop, ERRNO_INVAL) };
        return NSS_STATUS_UNAVAIL;
    }
    with_rt(NSS_STATUS_UNAVAIL, |rt| match rt.group_by_gid(gid) {
        // SAFETY: `grp`, `buffer`, `buflen`, `errnop` satisfy caller preconditions.
        Some(rec) => unsafe { fill_group(rec, grp, buffer, buflen, errnop) },
        None => NSS_STATUS_NOTFOUND,
    })
}

/// Exports `_nss_systemd_initgroups_dyn` without reallocating foreign libc buffers.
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
            if cur_start < 0 || cur_size < cur_start || buf.is_null() {
                set_errno(errnop, ERRNO_INVAL);
                return NSS_STATUS_UNAVAIL;
            }
            let cap = if limit > 0 && limit < cur_size {
                limit
            } else {
                cur_size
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

/// Allocates an opaque PAM handle slot for `user`.
///
/// # Safety
/// `user` must be a valid NUL-terminated UTF-8 string within [`MAX_NSS_FIELD_BYTES`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn elysian_pam_create_handle(user: *const c_char) -> *mut PamHandle {
    // SAFETY: Caller guarantees `user` is readable through NUL.
    let Ok(uname) = (unsafe { read_c_str_bounded(user, MAX_NSS_FIELD_BYTES) }) else {
        return ptr::null_mut();
    };
    let mut out_id = 0usize;
    let rc = with_rt(PAM_SERVICE_ERR, |rt| match rt.create_pam_handle(uname) {
        Ok(id) => {
            out_id = id;
            PAM_SUCCESS
        }
        Err(e) => e,
    });
    if rc == PAM_SUCCESS && out_id != 0 {
        ptr::without_provenance_mut(out_id)
    } else {
        ptr::null_mut()
    }
}

/// Destroys an opaque PAM handle slot, closing any active session.
///
/// # Safety
/// `pamh` must be `NULL` or a handle returned by [`elysian_pam_create_handle`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn elysian_pam_destroy_handle(pamh: *mut PamHandle) -> c_int {
    let Some(id) = handle_id(pamh) else {
        return PAM_SERVICE_ERR;
    };
    with_rt(PAM_SERVICE_ERR, |rt| rt.destroy_pam_handle(id))
}

/// Copies an exported PAM environment variable into caller buffer `dst[0..cap]`.
///
/// # Safety
/// `key` must be a valid NUL-terminated UTF-8 string; `dst` must be writable for `cap` bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn elysian_pam_getenv(
    pamh: *mut PamHandle,
    key: *const c_char,
    dst: *mut c_char,
    cap: usize,
) -> c_int {
    let Some(id) = handle_id(pamh) else {
        return ERRNO_INVAL;
    };
    if dst.is_null() || cap == 0 {
        return ERRNO_INVAL;
    }
    // SAFETY: Caller guarantees `key` is readable through NUL.
    let Ok(k) = (unsafe { read_c_str_bounded(key, MAX_NSS_FIELD_BYTES) }) else {
        return ERRNO_INVAL;
    };
    with_rt(ERRNO_INVAL, |rt| {
        let Some(val) = rt.pam_getenv(id, k) else {
            return -1;
        };
        let bytes = val.as_bytes();
        if bytes.len().saturating_add(1) > cap {
            return ERRNO_RANGE;
        }
        // SAFETY: Caller guarantees `dst` is writable for `cap >= bytes.len() + 1` bytes.
        unsafe {
            ptr::copy_nonoverlapping(bytes.as_ptr(), dst.cast::<u8>(), bytes.len());
            *dst.add(bytes.len()) = 0;
        }
        0
    })
}

/// Exports `pam_sm_open_session`.
///
/// # Safety
/// `pamh` must be `NULL` or a handle returned by [`elysian_pam_create_handle`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn pam_sm_open_session(
    pamh: *mut PamHandle,
    _flags: c_int,
    _argc: c_int,
    _argv: *const *const c_char,
) -> c_int {
    let Some(id) = handle_id(pamh) else {
        return PAM_SESSION_ERR;
    };
    with_rt(PAM_SESSION_ERR, |rt| rt.open_pam_session(id))
}

/// Exports `pam_sm_close_session`.
///
/// # Safety
/// `pamh` must be `NULL` or a handle returned by [`elysian_pam_create_handle`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn pam_sm_close_session(
    pamh: *mut PamHandle,
    _flags: c_int,
    _argc: c_int,
    _argv: *const *const c_char,
) -> c_int {
    let Some(id) = handle_id(pamh) else {
        return PAM_SESSION_ERR;
    };
    with_rt(PAM_SESSION_ERR, |rt| rt.close_pam_session(id))
}

/// Exports `pam_sm_setcred` (no-op returning `PAM_IGNORE`).
#[unsafe(no_mangle)]
pub extern "C" fn pam_sm_setcred(
    _pamh: *mut PamHandle,
    _flags: c_int,
    _argc: c_int,
    _argv: *const *const c_char,
) -> c_int {
    PAM_IGNORE
}

/// Exports `pam_sm_acct_mgmt` (no-op returning `PAM_IGNORE`).
#[unsafe(no_mangle)]
pub extern "C" fn pam_sm_acct_mgmt(
    _pamh: *mut PamHandle,
    _flags: c_int,
    _argc: c_int,
    _argv: *const *const c_char,
) -> c_int {
    PAM_IGNORE
}
