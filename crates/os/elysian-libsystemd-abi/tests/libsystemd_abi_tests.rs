//! Integration and Miri-clean FFI tests for `elysian-libsystemd-abi`.

use core::ffi::c_char;
use core::ptr;

use elysian_libsystemd_abi::core::{SD_ERR_BADF, SD_ERR_INVAL, SD_ERR_NOENT, global_runtime};
use elysian_libsystemd_abi::ffi::{
    SdBusHandle, SdEventHandle, SdJournalHandle, sd_bus_close, sd_bus_is_open, sd_bus_open,
    sd_bus_ref, sd_bus_send_method_call, sd_bus_unref, sd_event_exit, sd_event_get_exit_code,
    sd_event_new, sd_event_now, sd_event_ref, sd_event_unref, sd_journal_close,
    sd_journal_get_data, sd_journal_next, sd_journal_open, sd_journal_print_str, sd_notify,
    sd_notify_barrier, sd_pid_get_session, sd_pid_get_unit, sd_pid_notify, sd_seat_can_graphical,
    sd_session_is_active,
};
use elysian_systemd_client::{JournalPriority, SD_CLOCK_MONOTONIC, SeatInfo, SessionInfo};

#[test]
fn ffi_notify_and_null_safety() {
    // SAFETY: Valid NUL-terminated string literal and explicit NULL check.
    unsafe {
        assert_eq!(sd_notify(0, ptr::null()), SD_ERR_INVAL);
        assert_eq!(sd_pid_notify(-1, 0, c"READY=1".as_ptr()), SD_ERR_INVAL);
        assert_eq!(sd_notify(0, c"READY=1\nSTATUS=ok".as_ptr()), 1);
    }
    assert_eq!(sd_notify_barrier(0, 500), 1);
}

#[test]
fn ffi_journal_bus_login_event_roundtrip_and_double_unref() {
    // SAFETY: All pointers reference live stack variables or static C strings.
    unsafe {
        let mut j: *mut SdJournalHandle = ptr::null_mut();
        assert_eq!(sd_journal_open(ptr::null_mut(), 0), SD_ERR_INVAL);
        assert_eq!(sd_journal_open(&mut j, 0), 0);
        assert_eq!(sd_journal_print_str(6, c"hello-journal".as_ptr()), 0);
        assert_eq!(sd_journal_next(j), 1);
        let mut data_ptr: *const u8 = ptr::null();
        let mut data_len: usize = 0;
        assert_eq!(
            sd_journal_get_data(j, c"MESSAGE".as_ptr(), &mut data_ptr, &mut data_len),
            0
        );
        // Fetch a second field on the same entry and on a second journal handle;
        // the first immutable Box<[u8]> pointer must stay valid and unchanged.
        let mut prio_ptr: *const u8 = ptr::null();
        let mut prio_len: usize = 0;
        assert_eq!(
            sd_journal_get_data(j, c"PRIORITY".as_ptr(), &mut prio_ptr, &mut prio_len),
            0
        );
        let mut j2: *mut SdJournalHandle = ptr::null_mut();
        assert_eq!(sd_journal_open(&mut j2, 0), 0);
        // `sd_journal_print_str` writes to the first open journal handle, so
        // seed `j2` directly to verify per-handle cache isolation.
        {
            let mut rt = global_runtime().lock().unwrap_or_else(|p| p.into_inner());
            let j2_client = rt.journals.get_mut(&j2.addr()).expect("j2 open");
            j2_client
                .print(JournalPriority::Info, "second-journal")
                .expect("j2 print");
        }
        assert_eq!(sd_journal_next(j2), 1);
        let mut j2_ptr: *const u8 = ptr::null();
        let mut j2_len: usize = 0;
        assert_eq!(
            sd_journal_get_data(j2, c"MESSAGE".as_ptr(), &mut j2_ptr, &mut j2_len),
            0
        );
        let slice = core::slice::from_raw_parts(data_ptr, data_len);
        assert_eq!(slice, b"MESSAGE=hello-journal");
        assert_eq!(
            core::slice::from_raw_parts(prio_ptr, prio_len),
            b"PRIORITY=6"
        );
        assert_eq!(
            core::slice::from_raw_parts(j2_ptr, j2_len),
            b"MESSAGE=second-journal"
        );
        // Advancing `j` clears only `j`'s cache; `j2`'s pointer remains valid.
        assert_eq!(sd_journal_next(j), 0);
        assert_eq!(
            core::slice::from_raw_parts(j2_ptr, j2_len),
            b"MESSAGE=second-journal"
        );
        sd_journal_close(j2);
        sd_journal_close(j);
        // Double-close on stale integer handle ID is safely rejected.
        assert_eq!(sd_journal_next(j), SD_ERR_BADF);

        let mut bus: *mut SdBusHandle = ptr::null_mut();
        assert_eq!(sd_bus_open(&mut bus), 0);
        assert_eq!(sd_bus_is_open(bus), 1);
        assert_eq!(sd_bus_ref(bus), bus);
        assert_eq!(
            sd_bus_send_method_call(
                bus,
                c"org.freedesktop.systemd1".as_ptr(),
                c"/org/freedesktop/systemd1".as_ptr(),
                c"org.freedesktop.systemd1.Manager".as_ptr(),
                c"StartUnit".as_ptr(),
            ),
            0
        );
        sd_bus_close(bus);
        assert_eq!(sd_bus_is_open(bus), 0);
        assert!(sd_bus_unref(bus).is_null());
        assert!(sd_bus_unref(bus).is_null());
        assert!(sd_bus_unref(bus).is_null());

        {
            let mut rt = global_runtime().lock().expect("lock");
            rt.login
                .register_session(SessionInfo {
                    id: "c1".to_owned(),
                    uid: 1000,
                    pid: 777,
                    unit: "session-c1.scope".to_owned(),
                    slice: "user-1000.slice".to_owned(),
                    active: true,
                })
                .expect("session");
            rt.login
                .register_seat(SeatInfo {
                    id: "seat0".to_owned(),
                    can_graphical: true,
                })
                .expect("seat");
        }
        let mut buf = [0 as c_char; 64];
        assert!(sd_pid_get_session(777, buf.as_mut_ptr(), buf.len()) > 0);
        assert!(sd_pid_get_unit(777, buf.as_mut_ptr(), buf.len()) > 0);
        assert_eq!(
            sd_pid_get_session(99999, buf.as_mut_ptr(), buf.len()),
            SD_ERR_NOENT
        );
        assert_eq!(sd_session_is_active(c"c1".as_ptr()), 1);
        assert_eq!(sd_seat_can_graphical(c"seat0".as_ptr()), 1);

        let mut ev: *mut SdEventHandle = ptr::null_mut();
        assert_eq!(sd_event_new(&mut ev), 0);
        assert_eq!(sd_event_ref(ev), ev);
        assert_eq!(sd_event_exit(ev, 42), 0);
        let mut code = 0;
        assert_eq!(sd_event_get_exit_code(ev, &mut code), 0);
        assert_eq!(code, 42);
        let mut now_us = 0u64;
        assert_eq!(sd_event_now(ev, SD_CLOCK_MONOTONIC, &mut now_us), 0);
        assert!(sd_event_unref(ev).is_null());
        assert!(sd_event_unref(ev).is_null());
        assert_eq!(sd_event_exit(ev, 1), SD_ERR_BADF);
    }
}

#[test]
fn ffi_consumer_id128_bus_event_journal_and_login() {
    use elysian_libsystemd_abi::core::{SD_ERR_NOENT, SD_EVENT_EXITING, SD_EVENT_ONESHOT};
    use elysian_libsystemd_abi::ffi::{
        SdBusError, SdEventSourceHandle, sd_bus_close_unref, sd_bus_default, sd_bus_default_system,
        sd_bus_default_user, sd_bus_error_free, sd_bus_error_get_errno, sd_bus_error_has_name,
        sd_bus_error_is_set, sd_bus_error_set_errno, sd_bus_flush, sd_bus_flush_close_unref,
        sd_bus_get_fd, sd_bus_get_unique_name, sd_bus_release_name, sd_bus_request_name,
        sd_event_default, sd_event_get_fd, sd_event_get_state, sd_event_loop, sd_event_prepare,
        sd_event_run, sd_event_source_get_enabled, sd_event_source_get_priority,
        sd_event_source_ref, sd_event_source_set_enabled, sd_event_source_set_priority,
        sd_event_source_unref, sd_id128_from_string, sd_id128_randomize, sd_id128_string_equal,
        sd_id128_to_string, sd_id128_to_uuid_string, sd_journal_add_match,
        sd_journal_enumerate_available_data, sd_journal_enumerate_data, sd_journal_flush_matches,
        sd_journal_get_data_threshold, sd_journal_get_fd, sd_journal_get_realtime_usec,
        sd_journal_next_skip, sd_journal_previous, sd_journal_restart_data, sd_journal_seek_head,
        sd_journal_seek_tail, sd_journal_set_data_threshold, sd_journal_test_cursor,
        sd_pid_get_cgroup, sd_pid_get_owner_uid, sd_pid_get_slice, sd_seat_can_multi_session,
        sd_seat_can_tty, sd_session_get_class, sd_session_get_leader, sd_session_get_seat,
        sd_session_get_state, sd_session_get_type, sd_session_get_uid, sd_session_is_remote,
        sd_uid_get_state, sd_uid_is_on_seat,
    };
    use elysian_libsystemd_abi::id128::{SdId128, derive_app_specific_id128};

    // SAFETY: All pointers reference valid stack variables or static C string literals.
    unsafe {
        // sd_id128 roundtrip + equality + HMAC-SHA256 derivation
        let mut id = SdId128::default();
        assert_eq!(sd_id128_randomize(&mut id), 0);
        assert_eq!(id.bytes[6] & 0xf0, 0x40);
        assert_eq!(id.bytes[8] & 0xc0, 0x80);
        let mut hex = [0 as c_char; 33];
        let mut uuid = [0 as c_char; 37];
        assert!(!sd_id128_to_string(id, hex.as_mut_ptr()).is_null());
        assert!(!sd_id128_to_uuid_string(id, uuid.as_mut_ptr()).is_null());
        assert_eq!(sd_id128_string_equal(hex.as_ptr(), uuid.as_ptr()), 1);
        let mut parsed = SdId128::default();
        assert_eq!(sd_id128_from_string(uuid.as_ptr(), &mut parsed), 0);
        assert_eq!(parsed, id);
        let app = derive_app_specific_id128(id, parsed);
        assert_ne!(app, id);
        assert_eq!(app.bytes[6] & 0xf0, 0x40);

        // sd_bus default / unique name / owned name / error helpers
        let mut b: *mut SdBusHandle = ptr::null_mut();
        let mut bs: *mut SdBusHandle = ptr::null_mut();
        let mut bu: *mut SdBusHandle = ptr::null_mut();
        assert_eq!(sd_bus_default(&mut b), 0);
        assert_eq!(sd_bus_default_system(&mut bs), 0);
        assert_eq!(sd_bus_default_user(&mut bu), 0);
        #[cfg(unix)]
        {
            let bus_fd = sd_bus_get_fd(b);
            assert!(bus_fd >= 0);
            assert_eq!(sd_bus_get_fd(b), bus_fd);
            assert_eq!(sd_bus_get_fd(ptr::null_mut()), SD_ERR_INVAL);
        }
        #[cfg(not(unix))]
        assert_eq!(
            sd_bus_get_fd(b),
            elysian_libsystemd_abi::core::SD_ERR_OPNOTSUPP
        );
        let mut uname: *const c_char = ptr::null();
        assert_eq!(sd_bus_get_unique_name(b, &mut uname), 0);
        assert!(!uname.is_null());
        assert_eq!(sd_bus_request_name(b, c"org.elysian.Test".as_ptr(), 0), 0);
        assert_eq!(sd_bus_release_name(b, c"org.elysian.Test".as_ptr()), 0);
        assert_eq!(
            sd_bus_release_name(b, c"org.elysian.Test".as_ptr()),
            SD_ERR_NOENT
        );
        assert_eq!(sd_bus_flush(b), 0);
        let mut err = SdBusError {
            name: ptr::null(),
            message: ptr::null(),
            need_free: 0,
        };
        assert_eq!(sd_bus_error_is_set(&err), 0);
        assert_eq!(sd_bus_error_set_errno(&mut err, 22), -22);
        assert_eq!(sd_bus_error_is_set(&err), 1);
        assert_eq!(sd_bus_error_get_errno(&err), 22);
        assert_eq!(
            sd_bus_error_has_name(&err, c"org.freedesktop.DBus.Error.InvalidArgs".as_ptr()),
            1
        );
        sd_bus_error_free(&mut err);
        assert_eq!(sd_bus_error_is_set(&err), 0);
        sd_bus_close_unref(bu);
        sd_bus_flush_close_unref(bs);
        sd_bus_flush_close_unref(b);
        assert_eq!(sd_bus_get_fd(b), SD_ERR_BADF);

        // sd_event default + state machine + source handles
        let mut ev: *mut SdEventHandle = ptr::null_mut();
        assert_eq!(sd_event_default(&mut ev), 0);
        #[cfg(unix)]
        {
            let ev_fd = sd_event_get_fd(ev);
            assert!(ev_fd >= 0);
            assert_eq!(sd_event_get_fd(ev), ev_fd);
            assert_eq!(sd_event_get_fd(ptr::null_mut()), SD_ERR_INVAL);
        }
        #[cfg(not(unix))]
        assert_eq!(
            sd_event_get_fd(ev),
            elysian_libsystemd_abi::core::SD_ERR_OPNOTSUPP
        );
        assert_eq!(sd_event_prepare(ev), 0);
        assert_eq!(sd_event_run(ev, 0), 1);
        assert_eq!(sd_event_exit(ev, 7), 0);
        assert_eq!(sd_event_get_state(ev), SD_EVENT_EXITING);
        assert_eq!(sd_event_loop(ev), 7);
        let src_id = {
            let mut rt = global_runtime().lock().expect("lock");
            rt.create_event_source().expect("create source")
        };
        let src: *mut SdEventSourceHandle = ptr::without_provenance_mut(src_id);
        assert_eq!(sd_event_source_ref(src), src);
        assert_eq!(sd_event_source_set_enabled(src, SD_EVENT_ONESHOT), 0);
        let mut en = 0;
        assert_eq!(sd_event_source_get_enabled(src, &mut en), 0);
        assert_eq!(en, SD_EVENT_ONESHOT);
        assert_eq!(sd_event_source_set_priority(src, -5), 0);
        let mut prio = 0i64;
        assert_eq!(sd_event_source_get_priority(src, &mut prio), 0);
        assert_eq!(prio, -5);
        sd_event_source_unref(src);
        sd_event_source_unref(src);
        sd_event_unref(ev);
        assert_eq!(sd_event_get_fd(ev), SD_ERR_BADF);

        // sd_journal extended navigation, matches, enumeration, threshold
        let mut j: *mut SdJournalHandle = ptr::null_mut();
        assert_eq!(sd_journal_open(&mut j, 0), 0);
        #[cfg(unix)]
        {
            let j_fd = sd_journal_get_fd(j);
            assert!(j_fd >= 0);
            assert_eq!(sd_journal_get_fd(j), j_fd);
            assert_eq!(sd_journal_get_fd(ptr::null_mut()), SD_ERR_INVAL);
        }
        #[cfg(not(unix))]
        assert_eq!(
            sd_journal_get_fd(j),
            elysian_libsystemd_abi::core::SD_ERR_OPNOTSUPP
        );
        assert_eq!(sd_journal_set_data_threshold(j, 4), 0);
        let mut th = 0usize;
        assert_eq!(sd_journal_get_data_threshold(j, &mut th), 0);
        assert_eq!(th, 4);
        assert_eq!(sd_journal_add_match(j, c"PRIORITY=6".as_ptr(), 0), 0);
        assert_eq!(
            sd_journal_add_match(j, c"bad_key=1".as_ptr(), 0),
            SD_ERR_INVAL
        );
        sd_journal_flush_matches(j);
        {
            let mut rt = global_runtime().lock().expect("lock");
            let jc = rt.journals.get_mut(&j.addr()).expect("journal");
            jc.print(JournalPriority::Info, "alpha-msg").expect("p1");
            jc.print(JournalPriority::Info, "beta-msg").expect("p2");
        }
        assert_eq!(sd_journal_next_skip(j, 2), 2);
        assert_eq!(sd_journal_previous(j), 1);
        assert_eq!(sd_journal_seek_tail(j), 0);
        let mut seq = 0u64;
        assert_eq!(sd_journal_get_realtime_usec(j, &mut seq), 0);
        let seq_c = std::ffi::CString::new(seq.to_string()).expect("cstr");
        assert_eq!(sd_journal_test_cursor(j, seq_c.as_ptr()), 1);
        sd_journal_restart_data(j);
        let mut dp: *const u8 = ptr::null();
        let mut dl: usize = 0;
        assert_eq!(sd_journal_enumerate_data(j, &mut dp, &mut dl), 1);
        assert!(dl <= "MESSAGE=".len() + 4);
        sd_journal_restart_data(j);
        assert_eq!(sd_journal_enumerate_available_data(j, &mut dp, &mut dl), 1);
        assert_eq!(sd_journal_seek_head(j), 0);
        sd_journal_close(j);

        // sd_login expanded queries
        {
            let mut rt = global_runtime().lock().expect("lock");
            rt.login
                .register_session(SessionInfo {
                    id: "c9".to_owned(),
                    uid: 1009,
                    pid: 9001,
                    unit: "session-c9.scope".to_owned(),
                    slice: "user-1009.slice".to_owned(),
                    active: true,
                })
                .expect("session");
            rt.login
                .register_seat(SeatInfo {
                    id: "seat9".to_owned(),
                    can_graphical: true,
                })
                .expect("seat");
        }
        let mut uid = 0u32;
        let mut leader = 0;
        let mut buf = [0 as c_char; 64];
        assert_eq!(sd_pid_get_owner_uid(9001, &mut uid), 0);
        assert_eq!(uid, 1009);
        assert_eq!(sd_session_get_uid(c"c9".as_ptr(), &mut uid), 0);
        assert_eq!(uid, 1009);
        assert_eq!(sd_session_get_leader(c"c9".as_ptr(), &mut leader), 0);
        assert_eq!(leader, 9001);
        assert_eq!(sd_session_is_remote(c"c9".as_ptr()), 0);
        assert!(sd_pid_get_slice(9001, buf.as_mut_ptr(), buf.len()) > 0);
        assert!(sd_pid_get_cgroup(9001, buf.as_mut_ptr(), buf.len()) > 0);
        assert!(sd_session_get_seat(c"c9".as_ptr(), buf.as_mut_ptr(), buf.len()) > 0);
        assert!(sd_session_get_type(c"c9".as_ptr(), buf.as_mut_ptr(), buf.len()) > 0);
        assert!(sd_session_get_class(c"c9".as_ptr(), buf.as_mut_ptr(), buf.len()) > 0);
        assert!(sd_session_get_state(c"c9".as_ptr(), buf.as_mut_ptr(), buf.len()) > 0);
        assert!(sd_uid_get_state(1009, buf.as_mut_ptr(), buf.len()) > 0);
        assert_eq!(sd_seat_can_multi_session(c"seat9".as_ptr()), 1);
        assert_eq!(sd_seat_can_tty(c"seat9".as_ptr()), 1);
        assert_eq!(sd_uid_is_on_seat(1009, 1, c"seat9".as_ptr()), 1);
    }
}

#[test]
fn abi_null_error_closed_bus_and_version_map_parity() {
    use elysian_libsystemd_abi::core::{SD_ERR_BADF, SD_ERR_INVAL};
    use elysian_libsystemd_abi::ffi::{
        SdBusError, sd_bus_close, sd_bus_error_is_set, sd_bus_error_set_const,
        sd_bus_error_set_errno, sd_bus_open, sd_bus_release_name, sd_bus_request_name,
        sd_bus_unref, sd_id128_get_boot, sd_id128_get_boot_app_specific, sd_id128_get_invocation,
        sd_id128_get_machine, sd_id128_get_machine_app_specific, sd_id128_randomize,
    };
    use elysian_libsystemd_abi::id128::SdId128;

    // SAFETY: Testing NULL out-parameter rejection and valid stack structs/literals.
    unsafe {
        let zero = SdId128::default();
        assert_eq!(sd_id128_randomize(ptr::null_mut()), SD_ERR_INVAL);
        assert_eq!(sd_id128_get_machine(ptr::null_mut()), SD_ERR_INVAL);
        assert_eq!(sd_id128_get_boot(ptr::null_mut()), SD_ERR_INVAL);
        assert_eq!(sd_id128_get_invocation(ptr::null_mut()), SD_ERR_INVAL);
        assert_eq!(
            sd_id128_get_machine_app_specific(zero, ptr::null_mut()),
            SD_ERR_INVAL
        );
        assert_eq!(
            sd_id128_get_boot_app_specific(zero, ptr::null_mut()),
            SD_ERR_INVAL
        );

        let mut err = SdBusError {
            name: ptr::null(),
            message: ptr::null(),
            need_free: 0,
        };
        assert_eq!(sd_bus_error_set_errno(&mut err, 0), 0);
        assert_eq!(sd_bus_error_is_set(&err), 0);
        assert_eq!(
            sd_bus_error_set_const(
                ptr::null_mut(),
                c"org.freedesktop.DBus.Error.InvalidArgs".as_ptr(),
                ptr::null(),
            ),
            -22
        );
        assert_eq!(
            sd_bus_error_set_const(&mut err, ptr::null(), ptr::null()),
            0
        );

        let mut b: *mut SdBusHandle = ptr::null_mut();
        assert_eq!(sd_bus_open(&mut b), 0);
        assert_eq!(
            sd_bus_request_name(b, c"org.elysian.CloseTest".as_ptr(), 0),
            0
        );
        sd_bus_close(b);
        assert_eq!(
            sd_bus_release_name(b, c"org.elysian.CloseTest".as_ptr()),
            SD_ERR_BADF
        );
        sd_bus_unref(b);
    }

    let map = include_str!("../libsystemd.map");
    let ffi = include_str!("../src/ffi.rs");
    let exported: std::collections::BTreeSet<&str> = ffi
        .lines()
        .filter_map(|l| {
            let t = l.trim();
            let rest = t.split_once("extern \"C\" fn ")?.1;
            rest.split_once('(').map(|(name, _)| name.trim())
        })
        .collect();
    let mut seen_map_syms = std::collections::BTreeSet::new();
    for sym in map.lines().filter_map(|l| {
        let t = l.trim();
        t.starts_with("sd_").then(|| t.trim_end_matches(';'))
    }) {
        assert!(
            seen_map_syms.insert(sym),
            "duplicate symbol {sym} in libsystemd.map"
        );
        assert!(exported.contains(sym), "missing export {sym} in src/ffi.rs");
    }
}

#[test]
fn ffi_journal_send_str_and_datagram_validation() {
    use elysian_libsystemd_abi::core::{
        DatagramSendStatus, SD_ERR_INVAL, format_journal_datagram, parse_journal_fields_text,
        send_journal_datagram, validate_datagram_socket_path,
    };
    use elysian_libsystemd_abi::ffi::sd_journal_send_str;

    assert!(validate_datagram_socket_path("").is_err());
    assert!(validate_datagram_socket_path("relative.sock").is_err());
    assert!(validate_datagram_socket_path("@").is_err());
    assert!(validate_datagram_socket_path("/run/systemd/notify\0bad").is_err());
    assert!(validate_datagram_socket_path("/run/systemd/notify").is_ok());
    assert!(validate_datagram_socket_path("@elysian-notify").is_ok());

    let pairs = parse_journal_fields_text("MESSAGE=hi\nSYSLOG_IDENTIFIER=svc\n").expect("pairs");
    assert_eq!(pairs, vec![("MESSAGE", "hi"), ("SYSLOG_IDENTIFIER", "svc")]);
    assert_eq!(parse_journal_fields_text("bad_key=1"), Err(SD_ERR_INVAL));
    assert_eq!(parse_journal_fields_text("NOEQUALS"), Err(SD_ERR_INVAL));

    let wire = format_journal_datagram(
        JournalPriority::Warning,
        &[("MESSAGE", "line1\nline2"), ("UNIT", "demo.service")],
    )
    .expect("format");
    let mut expected = Vec::new();
    expected.extend_from_slice(b"PRIORITY=4\n");
    expected.extend_from_slice(b"MESSAGE\n");
    expected.extend_from_slice(&(11u64).to_le_bytes());
    expected.extend_from_slice(b"line1\nline2\n");
    expected.extend_from_slice(b"UNIT=demo.service\n");
    assert_eq!(wire, expected);

    // SAFETY: Static NUL-terminated C strings and explicit NULL validation.
    unsafe {
        assert_eq!(sd_journal_send_str(6, ptr::null()), SD_ERR_INVAL);
        assert_eq!(sd_journal_send_str(99, c"MESSAGE=x".as_ptr()), SD_ERR_INVAL);
        assert_eq!(sd_journal_send_str(6, c"bad_key=x".as_ptr()), SD_ERR_INVAL);
        assert_eq!(
            sd_journal_send_str(6, c"MESSAGE=ok\nSYSLOG_IDENTIFIER=unit-test\n".as_ptr()),
            0
        );
    }

    assert_eq!(
        send_journal_datagram(
            "/nonexistent/elysian-missing.sock",
            JournalPriority::Info,
            &[("MESSAGE", "skip")],
        ),
        Ok(DatagramSendStatus::Skipped)
    );
}

#[cfg(all(unix, not(miri)))]
#[test]
fn unix_datagram_notify_and_journal_roundtrip() {
    use std::os::unix::fs::symlink;
    use std::os::unix::net::UnixDatagram;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::time::Duration;

    use elysian_libsystemd_abi::core::{
        DatagramSendStatus, SD_ERR_INVAL, send_journal_datagram, send_notify_datagram,
    };

    struct TempDirGuard(PathBuf);
    impl Drop for TempDirGuard {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    static SEQ: AtomicU64 = AtomicU64::new(0);
    let n = SEQ.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!("els-{}-{n}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("create temp dir");
    let _guard = TempDirGuard(dir.clone());

    let notify_path = dir.join("n.sock");
    let journal_path = dir.join("j.sock");
    let link_path = dir.join("l.sock");

    let notify_rx = UnixDatagram::bind(&notify_path).expect("bind notify socket");
    notify_rx
        .set_read_timeout(Some(Duration::from_secs(2)))
        .expect("timeout");
    let journal_rx = UnixDatagram::bind(&journal_path).expect("bind journal socket");
    journal_rx
        .set_read_timeout(Some(Duration::from_secs(2)))
        .expect("timeout");
    symlink(&notify_path, &link_path).expect("create symlink");

    let link_str = link_path.to_str().expect("utf8 link path");
    assert_eq!(
        send_notify_datagram(link_str, "READY=1\n"),
        Err(SD_ERR_INVAL)
    );

    let notify_str = notify_path.to_str().expect("utf8 notify path");
    assert_eq!(
        send_notify_datagram(notify_str, "READY=1\nSTATUS=live\n"),
        Ok(DatagramSendStatus::Sent)
    );
    let mut buf = [0u8; 512];
    let nlen = notify_rx.recv(&mut buf).expect("recv notify");
    assert_eq!(&buf[..nlen], b"READY=1\nSTATUS=live\n");

    let journal_str = journal_path.to_str().expect("utf8 journal path");
    assert_eq!(
        send_journal_datagram(
            journal_str,
            JournalPriority::Info,
            &[("MESSAGE", "hello-dgram"), ("CODE_LINE", "42")],
        ),
        Ok(DatagramSendStatus::Sent)
    );
    let jlen = journal_rx.recv(&mut buf).expect("recv journal");
    assert_eq!(
        &buf[..jlen],
        b"PRIORITY=6\nMESSAGE=hello-dgram\nCODE_LINE=42\n"
    );

    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        use std::os::linux::net::SocketAddrExt;
        use std::os::unix::net::SocketAddr;

        let abs_name = format!("elysian-notify-{}-{n}", std::process::id());
        let addr = SocketAddr::from_abstract_name(abs_name.as_bytes()).expect("abstract addr");
        let abs_rx = UnixDatagram::bind_addr(&addr).expect("bind abstract notify");
        abs_rx
            .set_read_timeout(Some(Duration::from_secs(2)))
            .expect("timeout");
        let abs_str = format!("@{abs_name}");
        assert_eq!(
            send_notify_datagram(&abs_str, "WATCHDOG=1\n"),
            Ok(DatagramSendStatus::Sent)
        );
        let alen = abs_rx.recv(&mut buf).expect("recv abstract notify");
        assert_eq!(&buf[..alen], b"WATCHDOG=1\n");
    }
}
