//! Integration tests for `elysian-systemd-client`.

use std::collections::BTreeMap;

use elysian_systemd_client::{
    EventSourceKind, JournalClient, JournalPriority, ListenFdKind, LoginSnapshot,
    MAX_JOURNAL_ENTRIES, NotifyClient, SD_CLOCK_MONOTONIC, SD_CLOCK_REALTIME, SD_LISTEN_FDS_START,
    SdBus, SdEvent, SeatInfo, SessionInfo, is_fd_kind, is_valid_bus_name, is_valid_interface,
    is_valid_journal_key, is_valid_member, is_valid_object_path, parse_listen_env,
    parse_notify_state,
};

#[test]
fn notify_validation_and_unset_env() {
    let mut c = NotifyClient {
        socket_env: Some("/run/systemd/notify".to_owned()),
        ..Default::default()
    };
    assert!(
        c.sd_notify(true, "READY=1\nSTATUS=online\nMAINPID=42")
            .unwrap()
    );
    assert!(c.socket_env.is_none());
    assert_eq!(c.sent_count, 1);
    let msg = c.last_message.as_ref().unwrap();
    assert!(msg.ready);
    assert_eq!(msg.status.as_deref(), Some("online"));
    assert_eq!(msg.main_pid, Some(42));
    assert!(c.sd_notify_barrier(false, 1000));
    assert_eq!(c.barrier_seq, 1);

    assert!(parse_notify_state("").is_err());
    assert!(parse_notify_state("MAINPID=0").is_err());
    assert!(parse_notify_state("STATUS=bad\0val").is_err());
    assert!(parse_notify_state("badkey=1").is_err());
}

#[test]
fn listen_fds_parsing_and_pid_check() {
    let entries = parse_listen_env(100, Some("100"), Some("2"), Some("http:ssh")).unwrap();
    assert_eq!(entries.len(), 2);
    assert_eq!(entries[0].fd, SD_LISTEN_FDS_START);
    assert_eq!(entries[0].name, "http");
    assert_eq!(entries[1].fd, SD_LISTEN_FDS_START + 1);
    assert_eq!(entries[1].name, "ssh");
    assert!(is_fd_kind(&entries, 3, ListenFdKind::SocketStream));
    assert!(!is_fd_kind(&entries, 2, ListenFdKind::SocketStream));

    // Mismatched PID yields zero fds.
    assert!(
        parse_listen_env(100, Some("200"), Some("2"), None)
            .unwrap()
            .is_empty()
    );
    // Excessive fd count rejected.
    assert!(parse_listen_env(100, Some("100"), Some("999"), None).is_err());
}

#[test]
fn journal_ring_eviction_and_validation() {
    let mut j = JournalClient::new();
    assert!(is_valid_journal_key("SYSTEMD_UNIT"));
    assert!(!is_valid_journal_key("bad-key"));
    assert!(!is_valid_journal_key(""));

    for i in 0..(MAX_JOURNAL_ENTRIES + 5) {
        j.print(JournalPriority::Info, &format!("msg-{i}")).unwrap();
    }
    assert_eq!(j.len(), MAX_JOURNAL_ENTRIES);
    assert!(j.next_entry());
    assert_eq!(j.get_data("MESSAGE"), Some("msg-5"));

    let mut bad = BTreeMap::new();
    bad.insert("lower".to_owned(), "v".to_owned());
    assert!(j.send_fields(JournalPriority::Err, bad).is_err());
}

#[test]
fn bus_validators_refcount_and_send() {
    assert!(is_valid_bus_name("org.freedesktop.systemd1"));
    assert!(is_valid_bus_name(":1.42"));
    assert!(!is_valid_bus_name("single"));
    assert!(is_valid_object_path("/org/freedesktop/systemd1"));
    assert!(!is_valid_object_path("/bad//path"));
    assert!(is_valid_interface("org.freedesktop.systemd1.Manager"));
    assert!(is_valid_member("StartUnit"));

    let mut bus = SdBus::new_open();
    assert_eq!(bus.add_ref().unwrap(), 2);
    assert!(!bus.unref());
    bus.send_method_call(
        "org.freedesktop.systemd1",
        "/org/freedesktop/systemd1",
        "org.freedesktop.systemd1.Manager",
        "StartUnit",
        b"sshd.service",
    )
    .unwrap();
    let msg = bus.pop_outbound().unwrap();
    assert_eq!(msg.member, "StartUnit");
    assert!(bus.unref());
    assert!(!bus.is_open());
}

#[test]
fn login_and_event_models() {
    let mut login = LoginSnapshot::new();
    login
        .register_session(SessionInfo {
            id: "c1".to_owned(),
            uid: 1000,
            pid: 555,
            unit: "session-c1.scope".to_owned(),
            slice: "user-1000.slice".to_owned(),
            active: true,
        })
        .unwrap();
    login
        .register_seat(SeatInfo {
            id: "seat0".to_owned(),
            can_graphical: true,
        })
        .unwrap();
    assert_eq!(login.pid_get_session(555), Some("c1"));
    assert_eq!(login.pid_get_unit(555), Some("session-c1.scope"));
    assert_eq!(login.pid_get_slice(555), Some("user-1000.slice"));
    assert_eq!(login.session_is_active("c1"), Some(true));
    assert_eq!(login.seat_can_graphical("seat0"), Some(true));

    let mut ev = SdEvent::new();
    ev.add_source(EventSourceKind::Defer).unwrap();
    assert_eq!(ev.source_count(), 1);
    ev.advance_clocks(1_250);
    assert_eq!(ev.now(SD_CLOCK_MONOTONIC).unwrap(), 1_250);
    assert_eq!(ev.now(SD_CLOCK_REALTIME).unwrap(), 1_250);
    assert!(ev.now(99).is_err());
    ev.exit(7);
    assert_eq!(ev.exit_code(), Some(7));
    assert_eq!(ev.add_ref().unwrap(), 2);
    assert!(!ev.unref());
    assert!(ev.unref());
}
