//! Integration tests for `elysian-systemd-nss-pam`.

use core::ffi::{CStr, c_char, c_int};
use core::ptr;
use std::ffi::CString;

use elysian_systemd_nss_pam::core::{
    ERRNO_RANGE, GroupRecord, NSS_STATUS_NOTFOUND, NSS_STATUS_SUCCESS, NSS_STATUS_TRYAGAIN,
    NSS_STATUS_UNAVAIL, NssPamRuntime, PAM_IGNORE, PAM_SESSION_ERR, PAM_SUCCESS, PasswdRecord,
    format_runtime_dir,
};
use elysian_systemd_nss_pam::ffi::{
    _nss_systemd_getgrgid_r, _nss_systemd_getgrnam_r, _nss_systemd_getpwnam_r,
    _nss_systemd_getpwuid_r, _nss_systemd_initgroups_dyn, Group, Passwd,
    elysian_nss_register_group, elysian_nss_register_passwd, elysian_pam_create_handle,
    elysian_pam_destroy_handle, elysian_pam_getenv, pam_sm_acct_mgmt, pam_sm_close_session,
    pam_sm_open_session, pam_sm_setcred,
};

#[test]
fn pure_runtime_validates_fields_and_sessions() {
    let mut rt = NssPamRuntime::new();
    assert!(
        rt.register_passwd(PasswdRecord {
            name: "bad:name".to_string(),
            uid: 100,
            gid: 100,
            gecos: "x".to_string(),
            dir: "/run".to_string(),
            shell: "/bin/sh".to_string(),
        })
        .is_err()
    );
    rt.register_passwd(PasswdRecord {
        name: "svc-app".to_string(),
        uid: 61200,
        gid: 61200,
        gecos: "Dynamic service".to_string(),
        dir: "/nonexistent".to_string(),
        shell: "/usr/sbin/nologin".to_string(),
    })
    .unwrap();
    rt.register_group(GroupRecord {
        name: "wheel".to_string(),
        gid: 10,
        members: vec!["svc-app".to_string()],
    })
    .unwrap();
    assert_eq!(rt.supplementary_gids("svc-app", 61200), vec![10]);
    assert_eq!(format_runtime_dir(61200), "/run/user/61200");

    let hid = rt.create_pam_handle("svc-app").unwrap();
    assert_eq!(rt.open_pam_session(hid), PAM_SUCCESS);
    assert_eq!(rt.open_pam_session(hid), PAM_SESSION_ERR);
    assert_eq!(
        rt.pam_getenv(hid, "XDG_RUNTIME_DIR"),
        Some("/run/user/61200")
    );
    assert!(rt.pam_getenv(hid, "XDG_SESSION_ID").is_some());
    assert_eq!(rt.close_pam_session(hid), PAM_SUCCESS);
    assert_eq!(rt.close_pam_session(hid), PAM_SESSION_ERR);
    assert_eq!(rt.destroy_pam_handle(hid), PAM_SUCCESS);

    // Rejected colliding re-UID / re-GID updates must preserve reverse indexes.
    rt.register_passwd(PasswdRecord {
        name: "svc-other".to_string(),
        uid: 61201,
        gid: 61201,
        gecos: "Other".to_string(),
        dir: "/nonexistent".to_string(),
        shell: "/usr/sbin/nologin".to_string(),
    })
    .unwrap();
    assert!(
        rt.register_passwd(PasswdRecord {
            name: "svc-app".to_string(),
            uid: 61201,
            gid: 61200,
            gecos: "Collision".to_string(),
            dir: "/nonexistent".to_string(),
            shell: "/usr/sbin/nologin".to_string(),
        })
        .is_err()
    );
    assert_eq!(
        rt.passwd_by_uid(61200).map(|r| r.name.as_str()),
        Some("svc-app")
    );
    assert_eq!(
        rt.passwd_by_uid(61201).map(|r| r.name.as_str()),
        Some("svc-other")
    );

    rt.register_group(GroupRecord {
        name: "other-grp".to_string(),
        gid: 11,
        members: Vec::new(),
    })
    .unwrap();
    assert!(
        rt.register_group(GroupRecord {
            name: "wheel".to_string(),
            gid: 11,
            members: Vec::new(),
        })
        .is_err()
    );
    assert_eq!(rt.group_by_gid(10).map(|g| g.name.as_str()), Some("wheel"));
    assert_eq!(
        rt.group_by_gid(11).map(|g| g.name.as_str()),
        Some("other-grp")
    );
}

#[test]
fn ffi_nss_and_pam_roundtrip_and_bounds_checks() {
    let name = CString::new("elysia-ffi").unwrap();
    let gecos = CString::new("FFI test user").unwrap();
    let dir = CString::new("/run/empty").unwrap();
    let shell = CString::new("/sbin/nologin").unwrap();
    let grp_name = CString::new("elysia-grp").unwrap();

    unsafe {
        assert_eq!(
            elysian_nss_register_passwd(
                name.as_ptr(),
                61333,
                61333,
                gecos.as_ptr(),
                dir.as_ptr(),
                shell.as_ptr(),
            ),
            0
        );
        assert_eq!(elysian_nss_register_group(grp_name.as_ptr(), 61333), 0);

        let mut pwd = Passwd {
            pw_name: ptr::null_mut(),
            pw_passwd: ptr::null_mut(),
            pw_uid: 0,
            pw_gid: 0,
            pw_gecos: ptr::null_mut(),
            pw_dir: ptr::null_mut(),
            pw_shell: ptr::null_mut(),
        };
        let mut tiny = [0 as c_char; 4];
        let mut err: c_int = 0;
        assert_eq!(
            _nss_systemd_getpwnam_r(
                name.as_ptr(),
                &mut pwd,
                tiny.as_mut_ptr(),
                tiny.len(),
                &mut err
            ),
            NSS_STATUS_TRYAGAIN
        );
        assert_eq!(err, ERRNO_RANGE);

        let mut buf = [0 as c_char; 256];
        assert_eq!(
            _nss_systemd_getpwnam_r(
                name.as_ptr(),
                &mut pwd,
                buf.as_mut_ptr(),
                buf.len(),
                &mut err
            ),
            NSS_STATUS_SUCCESS
        );
        assert_eq!(pwd.pw_uid, 61333);
        assert_eq!(CStr::from_ptr(pwd.pw_name).to_str().unwrap(), "elysia-ffi");

        assert_eq!(
            _nss_systemd_getpwuid_r(61333, &mut pwd, buf.as_mut_ptr(), buf.len(), &mut err),
            NSS_STATUS_SUCCESS
        );
        assert_eq!(
            _nss_systemd_getpwuid_r(99999, &mut pwd, buf.as_mut_ptr(), buf.len(), &mut err),
            NSS_STATUS_NOTFOUND
        );
        assert_eq!(
            _nss_systemd_getpwuid_r(
                61333,
                ptr::null_mut(),
                buf.as_mut_ptr(),
                buf.len(),
                &mut err
            ),
            NSS_STATUS_UNAVAIL
        );

        let mut grp = Group {
            gr_name: ptr::null_mut(),
            gr_passwd: ptr::null_mut(),
            gr_gid: 0,
            gr_mem: ptr::null_mut(),
        };
        assert_eq!(
            _nss_systemd_getgrnam_r(
                grp_name.as_ptr(),
                &mut grp,
                buf.as_mut_ptr(),
                buf.len(),
                &mut err
            ),
            NSS_STATUS_SUCCESS
        );
        assert_eq!(grp.gr_gid, 61333);
        assert!((*grp.gr_mem).is_null());
        assert_eq!(
            _nss_systemd_getgrgid_r(61333, &mut grp, buf.as_mut_ptr(), buf.len(), &mut err),
            NSS_STATUS_SUCCESS
        );

        let mut gids = [0u32; 4];
        let mut gptr = gids.as_mut_ptr();
        let mut start: isize = 0;
        let mut size: isize = 4;
        assert_eq!(
            _nss_systemd_initgroups_dyn(
                name.as_ptr(),
                61333,
                &mut start,
                &mut size,
                &mut gptr,
                4,
                &mut err
            ),
            NSS_STATUS_NOTFOUND
        );

        let pamh = elysian_pam_create_handle(name.as_ptr());
        assert!(!pamh.is_null());
        assert_eq!(pam_sm_setcred(pamh, 0, 0, ptr::null()), PAM_IGNORE);
        assert_eq!(pam_sm_acct_mgmt(pamh, 0, 0, ptr::null()), PAM_IGNORE);
        assert_eq!(pam_sm_open_session(pamh, 0, 0, ptr::null()), PAM_SUCCESS);
        let key = CString::new("XDG_RUNTIME_DIR").unwrap();
        let mut out = [0 as c_char; 64];
        assert_eq!(
            elysian_pam_getenv(pamh, key.as_ptr(), out.as_mut_ptr(), out.len()),
            0
        );
        assert_eq!(
            CStr::from_ptr(out.as_ptr()).to_str().unwrap(),
            "/run/user/61333"
        );
        assert_eq!(pam_sm_close_session(pamh, 0, 0, ptr::null()), PAM_SUCCESS);
        assert_eq!(
            pam_sm_close_session(pamh, 0, 0, ptr::null()),
            PAM_SESSION_ERR
        );
        assert_eq!(elysian_pam_destroy_handle(pamh), PAM_SUCCESS);
        assert_eq!(
            pam_sm_open_session(ptr::null_mut(), 0, 0, ptr::null()),
            PAM_SESSION_ERR
        );
    }
}

#[test]
fn fault_latch_blocks_mutations_handle_creation_and_nss_lookups() {
    let mut rt = NssPamRuntime::new();
    rt.register_passwd(PasswdRecord {
        name: "svc-latch".to_string(),
        uid: 61444,
        gid: 61444,
        gecos: "Latch test".to_string(),
        dir: "/nonexistent".to_string(),
        shell: "/usr/sbin/nologin".to_string(),
    })
    .unwrap();
    rt.register_group(GroupRecord {
        name: "grp-latch".to_string(),
        gid: 61445,
        members: vec!["svc-latch".to_string()],
    })
    .unwrap();
    let hid = rt.create_pam_handle("svc-latch").unwrap();
    assert_eq!(rt.open_pam_session(hid), PAM_SUCCESS);

    rt.latch().latch_fault();
    assert!(rt.is_faulted());
    assert!(rt.passwd_by_name("svc-latch").is_none());
    assert!(rt.passwd_by_uid(61444).is_none());
    assert!(rt.group_by_name("grp-latch").is_none());
    assert!(rt.group_by_gid(61445).is_none());
    assert!(rt.supplementary_gids("svc-latch", 61444).is_empty());
    assert!(
        rt.register_passwd(PasswdRecord {
            name: "svc-after".to_string(),
            uid: 61446,
            gid: 61446,
            gecos: "Blocked".to_string(),
            dir: "/nonexistent".to_string(),
            shell: "/usr/sbin/nologin".to_string(),
        })
        .is_err()
    );
    assert!(
        rt.register_group(GroupRecord {
            name: "grp-after".to_string(),
            gid: 61447,
            members: Vec::new(),
        })
        .is_err()
    );
    assert!(rt.create_pam_handle("svc-latch").is_err());
    // Active sessions remain drainable even after the fault latch trips.
    assert_eq!(rt.close_pam_session(hid), PAM_SUCCESS);
    assert_eq!(rt.destroy_pam_handle(hid), PAM_SUCCESS);
    assert_eq!(rt.latch().snapshot(), (true, 0));
}
