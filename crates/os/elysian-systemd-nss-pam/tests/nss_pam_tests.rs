//! Integration tests for `elysian-systemd-nss-pam`.

use core::ffi::{CStr, c_char, c_int};
use core::ptr;
use std::ffi::CString;

use elysian_systemd_nss_pam::core::{
    ERRNO_INVAL, ERRNO_RANGE, GroupRecord, MAX_NSS_FIELD_BYTES, NSS_STATUS_NOTFOUND,
    NSS_STATUS_SUCCESS, NSS_STATUS_TRYAGAIN, NSS_STATUS_UNAVAIL, NssPamRuntime, PAM_IGNORE,
    PAM_SESSION_ERR, PAM_SUCCESS, PasswdRecord, format_runtime_dir,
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

#[test]
fn m55_4_malformed_lookup_names_return_unavail_with_einval() {
    let unterminated = [b'a' as c_char; MAX_NSS_FIELD_BYTES + 2];
    let bad_utf8 = [0xffu8 as c_char, 0];
    let bad_inputs: [*const c_char; 3] = [ptr::null(), unterminated.as_ptr(), bad_utf8.as_ptr()];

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
    let mut buf = [0 as c_char; 128];
    let mut gids = [0u32; 4];

    // SAFETY: Each pointer is NULL, a bounded non-NUL buffer exceeding
    // MAX_NSS_FIELD_BYTES + 1, or a valid NUL-terminated non-UTF-8 byte pair.
    unsafe {
        for ptr_in in bad_inputs {
            let mut err: c_int = 0;
            assert_eq!(
                _nss_systemd_getpwnam_r(ptr_in, &mut pwd, buf.as_mut_ptr(), buf.len(), &mut err),
                NSS_STATUS_UNAVAIL
            );
            assert_eq!(err, ERRNO_INVAL);

            err = 0;
            assert_eq!(
                _nss_systemd_getgrnam_r(ptr_in, &mut grp, buf.as_mut_ptr(), buf.len(), &mut err),
                NSS_STATUS_UNAVAIL
            );
            assert_eq!(err, ERRNO_INVAL);

            err = 0;
            let mut gptr = gids.as_mut_ptr();
            let mut start: isize = 0;
            let mut size: isize = gids.len() as isize;
            assert_eq!(
                _nss_systemd_initgroups_dyn(
                    ptr_in, 61333, &mut start, &mut size, &mut gptr, 4, &mut err
                ),
                NSS_STATUS_UNAVAIL
            );
            assert_eq!(err, ERRNO_INVAL);
        }
    }
}

#[cfg(all(unix, not(miri)))]
#[test]
fn live_logind_socket_open_and_close_roundtrip() {
    use std::io::{BufRead, BufReader, Write};
    use std::os::unix::fs::symlink;
    use std::os::unix::net::UnixListener;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};

    struct TempDirGuard(PathBuf);
    impl Drop for TempDirGuard {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    static SEQ: AtomicU64 = AtomicU64::new(0);
    let n = SEQ.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!("enp-{}-{n}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("create temp dir");
    let _guard = TempDirGuard(dir.clone());

    let sock_path = dir.join("s.sock");
    let link_path = dir.join("l.sock");
    let listener = UnixListener::bind(&sock_path).expect("bind logind mock socket");
    symlink(&sock_path, &link_path).expect("create symlink");

    let server = std::thread::spawn(move || {
        let mut seen = Vec::new();
        for reply in [
            "{\"ok\":true,\"session_id\":42,\"uid\":61555,\"seat\":\"seat0\",\"runtime_dir\":\"/run/user/61555\"}\n",
            "{\"ok\":true,\"session_id\":42,\"state\":\"closing\",\"runtime_cleaned\":true}\n",
        ] {
            let (mut stream, _) = listener.accept().expect("accept client");
            let mut reader = BufReader::new(stream.try_clone().expect("clone stream"));
            let mut line = String::new();
            reader.read_line(&mut line).expect("read command");
            stream.write_all(reply.as_bytes()).expect("write reply");
            stream.flush().expect("flush reply");
            seen.push(line);
        }
        seen
    });

    let mut rt = NssPamRuntime::new();
    rt.register_passwd(PasswdRecord {
        name: "svc-ipc".to_string(),
        uid: 61555,
        gid: 61555,
        gecos: "IPC test".to_string(),
        dir: "/nonexistent".to_string(),
        shell: "/usr/sbin/nologin".to_string(),
    })
    .expect("register passwd");
    let hid = rt.create_pam_handle("svc-ipc").expect("create handle");

    let link_str = link_path.to_str().expect("utf8 link path").to_string();
    rt.set_logind_socket(Some(link_str))
        .expect("valid path syntax");
    assert_eq!(rt.open_pam_session(hid), PAM_SESSION_ERR);

    let sock_str = sock_path.to_str().expect("utf8 sock path").to_string();
    rt.set_logind_socket(Some(sock_str))
        .expect("valid path syntax");
    assert_eq!(rt.open_pam_session(hid), PAM_SUCCESS);
    assert_eq!(rt.pam_getenv(hid, "XDG_SESSION_ID"), Some("42"));
    assert_eq!(
        rt.pam_getenv(hid, "XDG_RUNTIME_DIR"),
        Some("/run/user/61555")
    );
    assert_eq!(rt.close_pam_session(hid), PAM_SUCCESS);
    assert_eq!(rt.destroy_pam_handle(hid), PAM_SUCCESS);

    let seen = server.join().expect("server thread");
    assert_eq!(
        seen,
        vec![
            "create-session uid=61555 seat=seat0 kind=tty\n".to_string(),
            "terminate-session id=42 caller_uid=61555\n".to_string(),
        ]
    );
}

#[test]
fn logind_reply_parsers_accept_json_and_legacy_and_reject_malformed() {
    use elysian_systemd_nss_pam::core::{
        format_close_session_command, format_open_session_command, parse_close_session_reply,
        parse_open_session_reply,
    };

    assert_eq!(
        format_open_session_command(61555, "seat0"),
        "create-session uid=61555 seat=seat0 kind=tty\n"
    );
    assert_eq!(
        format_close_session_command(42, 61555),
        "terminate-session id=42 caller_uid=61555\n"
    );

    assert_eq!(
        parse_open_session_reply(
            "{\"ok\":true,\"session_id\":42,\"uid\":61555,\"seat\":\"seat0\",\"runtime_dir\":\"/run/user/61555\"}"
        ),
        Ok(42)
    );
    assert_eq!(parse_open_session_reply("OK 77"), Ok(77));
    assert_eq!(
        parse_close_session_reply(
            "{\"ok\":true,\"session_id\":42,\"state\":\"closing\",\"runtime_cleaned\":true}"
        ),
        Ok(())
    );
    assert_eq!(parse_close_session_reply("OK"), Ok(()));

    for bad in [
        "{\"ok\":false,\"error\":\"denied\"}",
        "{\"ok\":false,\"error\":\"\\\"ok\\\":true,\\\"session_id\\\":99\"}",
        "{\"ok\":true,\"session_id\":0}",
        "{\"ok\":true,\"session_id\":\"42\"}",
        "{\"ok\":true,\"session_id\":}",
        "{\"ok\":true,\"session_id\":42}garbage",
        "{\"ok\":true}",
        "OK 0",
        "ERR failed",
    ] {
        assert!(
            parse_open_session_reply(bad).is_err(),
            "expected open reply rejection for: {bad}"
        );
    }
    for bad in [
        "{\"ok\":false,\"error\":\"unknown session\"}",
        "{\"ok\":\"true\"}",
        "{\"ok\":true}x",
        "ERR nope",
    ] {
        assert!(
            parse_close_session_reply(bad).is_err(),
            "expected close reply rejection for: {bad}"
        );
    }
}

#[cfg(all(unix, not(miri)))]
#[test]
fn live_logind_socket_legacy_and_error_and_oversized_replies() {
    use std::io::{BufRead, BufReader, Write};
    use std::os::unix::net::UnixListener;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};

    use elysian_systemd_nss_pam::core::{
        MAX_LOGIND_REPLY_BYTES, logind_ipc_close_session, logind_ipc_open_session,
    };

    struct TempDirGuard(PathBuf);
    impl Drop for TempDirGuard {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    static SEQ: AtomicU64 = AtomicU64::new(0);
    let n = SEQ.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!("enp2-{}-{n}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("create temp dir");
    let _guard = TempDirGuard(dir.clone());

    let sock_path = dir.join("l.sock");
    let listener = UnixListener::bind(&sock_path).expect("bind mock socket");
    let oversized = format!(
        "{{\"ok\":true,\"session_id\":9,\"pad\":\"{}\"}}\n",
        "x".repeat(MAX_LOGIND_REPLY_BYTES + 16)
    );
    let replies = vec![
        "OK 88\n".to_string(),
        "OK\n".to_string(),
        "{\"ok\":false,\"error\":\"denied\"}\n".to_string(),
        oversized,
    ];
    let server = std::thread::spawn(move || {
        for reply in replies {
            let (mut stream, _) = listener.accept().expect("accept client");
            let mut reader = BufReader::new(stream.try_clone().expect("clone stream"));
            let mut line = String::new();
            reader.read_line(&mut line).expect("read command");
            let _ = stream.write_all(reply.as_bytes());
            let _ = stream.flush();
        }
    });

    let sock_str = sock_path.to_str().expect("utf8 sock path");
    assert_eq!(logind_ipc_open_session(sock_str, 1000, "seat0"), Ok(88));
    assert_eq!(logind_ipc_close_session(sock_str, 88, 1000), Ok(()));
    assert!(logind_ipc_open_session(sock_str, 1000, "seat0").is_err());
    assert!(logind_ipc_open_session(sock_str, 1000, "seat0").is_err());
    server.join().expect("server thread");
}
