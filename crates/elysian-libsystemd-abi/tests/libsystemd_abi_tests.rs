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
