//! Integration tests for split `elysian-libnss-systemd-abi`.

use core::ffi::c_char;
use core::ptr;

use elysian_libnss_systemd_abi::core::{
    GroupRecord, NSS_STATUS_NOTFOUND, NSS_STATUS_SUCCESS, NSS_STATUS_UNAVAIL, PasswdRecord,
    global_runtime,
};
use elysian_libnss_systemd_abi::ffi::{
    _nss_systemd_block, _nss_systemd_endgrent, _nss_systemd_endpwent, _nss_systemd_getgrent_r,
    _nss_systemd_getgrnam_r, _nss_systemd_getpwent_r, _nss_systemd_getpwnam_r,
    _nss_systemd_is_blocked, _nss_systemd_setgrent, _nss_systemd_setpwent, Group, Passwd,
};

#[test]
fn nss_split_exports_and_guard_roundtrip() {
    assert_eq!(_nss_systemd_is_blocked(), 0);
    _nss_systemd_block(1);
    assert_eq!(_nss_systemd_is_blocked(), 1);
    let mut err = 0;
    // SAFETY: Valid stack out-parameter pointers.
    unsafe {
        assert_eq!(
            _nss_systemd_getpwent_r(ptr::null_mut(), ptr::null_mut(), 0, &mut err),
            NSS_STATUS_NOTFOUND
        );
        assert_eq!(
            _nss_systemd_getgrent_r(ptr::null_mut(), ptr::null_mut(), 0, &mut err),
            NSS_STATUS_NOTFOUND
        );
    }
    _nss_systemd_block(0);
    assert_eq!(_nss_systemd_setpwent(0), NSS_STATUS_SUCCESS);
    assert_eq!(_nss_systemd_endpwent(), NSS_STATUS_SUCCESS);
    assert_eq!(_nss_systemd_setgrent(0), NSS_STATUS_SUCCESS);
    assert_eq!(_nss_systemd_endgrent(), NSS_STATUS_SUCCESS);
    // SAFETY: NULL validation with live errnop.
    unsafe {
        assert_eq!(
            _nss_systemd_getpwent_r(ptr::null_mut(), ptr::null_mut(), 0, &mut err),
            NSS_STATUS_UNAVAIL
        );
    }
    {
        let mut rt = global_runtime().lock().expect("lock");
        rt.register_passwd(PasswdRecord {
            name: "nss-split-user".to_owned(),
            uid: 61201,
            gid: 61201,
            gecos: "Split NSS".to_owned(),
            dir: "/run/empty".to_owned(),
            shell: "/bin/sh".to_owned(),
        })
        .expect("register passwd");
        rt.register_group(GroupRecord {
            name: "nss-split-grp".to_owned(),
            gid: 61201,
            members: vec!["nss-split-user".to_owned()],
        })
        .expect("register group");
    }
    let mut pwd = Passwd {
        pw_name: ptr::null_mut(),
        pw_passwd: ptr::null_mut(),
        pw_uid: 0,
        pw_gid: 0,
        pw_gecos: ptr::null_mut(),
        pw_dir: ptr::null_mut(),
        pw_shell: ptr::null_mut(),
    };
    let mut grp = Group {
        gr_name: ptr::null_mut(),
        gr_passwd: ptr::null_mut(),
        gr_gid: 0,
        gr_mem: ptr::null_mut(),
    };
    let mut buf = [0u8; 256];
    // SAFETY: Valid stack structs, caller buffer, and static C string literals.
    unsafe {
        assert_eq!(
            _nss_systemd_getpwnam_r(
                c"nss-split-user".as_ptr(),
                &mut pwd,
                buf.as_mut_ptr().cast::<c_char>(),
                buf.len(),
                &mut err,
            ),
            NSS_STATUS_SUCCESS
        );
        assert_eq!(pwd.pw_uid, 61201);
        assert_eq!(
            _nss_systemd_getgrnam_r(
                c"nss-split-grp".as_ptr(),
                &mut grp,
                buf.as_mut_ptr().cast::<c_char>(),
                buf.len(),
                &mut err,
            ),
            NSS_STATUS_SUCCESS
        );
        assert_eq!(grp.gr_gid, 61201);
    }
}

#[test]
fn nss_initgroups_bounds_and_version_map_parity() {
    use elysian_libnss_systemd_abi::iter::initgroups_write_cap;
    assert_eq!(initgroups_write_cap(-1, 8, 0), None);
    assert_eq!(initgroups_write_cap(9, 8, 0), None);
    assert_eq!(initgroups_write_cap(2, 8, 0), Some(8));
    assert_eq!(initgroups_write_cap(2, 8, 5), Some(5));
    assert_eq!(initgroups_write_cap(2, 8, 12), Some(8));

    let map = include_str!("../libnss_systemd.map");
    let ffi = include_str!("../src/ffi.rs");
    for sym in map.lines().filter_map(|l| {
        let t = l.trim();
        t.starts_with("_nss_systemd_")
            .then(|| t.trim_end_matches(';'))
    }) {
        let needle = format!("fn {sym}(");
        assert!(ffi.contains(&needle), "missing export {sym} in src/ffi.rs");
    }
}
