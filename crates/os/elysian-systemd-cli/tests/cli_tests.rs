//! Integration tests for `elysian-systemd-cli`.

use elysian_journald::Priority;
use elysian_logind::SessionKind;
use elysian_systemd_cli::{
    CliTool, DBUS_ERR_ACCESS_DENIED, DBUS_ERR_INVALID_ARGS, DBUS_ERR_UNKNOWN_OBJECT, DbusCall,
    DbusDispatcher, DbusReply, HOSTNAMED_IFACE, HOSTNAMED_PATH, LOGIN1_IFACE, LOGIN1_PATH,
    RESOLVE1_IFACE, RESOLVE1_PATH, SYSTEMD1_IFACE, SYSTEMD1_PATH, SystemState, TIMEDATE1_IFACE,
    TIMEDATE1_PATH, VARLINK_ERR_INTERFACE_NOT_FOUND, VARLINK_ERR_INVALID_PARAMETER,
    VARLINK_HOSTNAME_IFACE, VARLINK_LOGIN_IFACE, VARLINK_RESOLVE_IFACE, VARLINK_USERDB_IFACE,
    VarlinkCall, VarlinkDispatcher, dispatch,
};

#[test]
fn all_eleven_cli_tools_work_and_escape_json() {
    let mut state = SystemState::new("elysia-node");
    state
        .register_unit("sshd.service", "OpenSSH daemon")
        .unwrap();
    state
        .journal
        .append(
            10,
            Priority::Info,
            "sshd.service",
            "hi \"quote\"\nline",
            &[],
        )
        .unwrap();
    state
        .journal
        .append(20, Priority::Debug, "sshd.service", "debug msg", &[])
        .unwrap();
    let sid = state
        .logind
        .open_session(1000, "seat0", SessionKind::Tty)
        .unwrap();
    state
        .dns_cache
        .insert("api.local", "10.0.0.5", 0, 5_000)
        .unwrap();
    state.tmpfiles_config = "d /run/elysia 0755 root root -\n".to_string();
    state.sysusers_names = vec!["elysia-svc".to_string()];

    // systemctl
    assert_eq!(
        dispatch(
            CliTool::Systemctl,
            &["is-active", "sshd.service"],
            &mut state
        )
        .exit_code,
        3
    );
    assert_eq!(
        dispatch(CliTool::Systemctl, &["start", "sshd.service"], &mut state).exit_code,
        0
    );
    assert_eq!(
        dispatch(
            CliTool::Systemctl,
            &["is-active", "sshd.service"],
            &mut state
        )
        .stdout,
        "active\n"
    );
    assert_eq!(
        dispatch(CliTool::Systemctl, &["enable", "sshd.service"], &mut state).exit_code,
        0
    );
    assert_eq!(
        dispatch(CliTool::Systemctl, &["reload", "sshd.service"], &mut state).exit_code,
        0
    );
    assert_eq!(
        dispatch(CliTool::Systemctl, &["daemon-reload"], &mut state).exit_code,
        0
    );
    assert_eq!(
        dispatch(
            CliTool::Systemctl,
            &["is-active", "missing.service"],
            &mut state
        )
        .exit_code,
        4
    );

    // journalctl -u -p -o json
    let j = dispatch(
        CliTool::Journalctl,
        &["-u", "sshd.service", "-p", "6", "-o", "json"],
        &mut state,
    );
    assert_eq!(j.exit_code, 0);
    // elysian-journald strips control bytes (\n), and journalctl escapes quotes.
    assert!(j.stdout.contains("\\\"quote\\\"line"));
    assert!(!j.stdout.contains('\n') || j.stdout.lines().count() == 1);
    assert!(!j.stdout.contains("debug msg"));

    // systemd-run
    let r = dispatch(
        CliTool::SystemdRun,
        &["--scope", "--unit=job1.scope", "true"],
        &mut state,
    );
    assert_eq!(r.exit_code, 0);
    assert!(r.stdout.contains("job1.scope"));

    // udevadm
    assert_eq!(
        dispatch(CliTool::Udevadm, &["trigger"], &mut state).exit_code,
        0
    );
    assert_eq!(
        dispatch(CliTool::Udevadm, &["settle"], &mut state).exit_code,
        0
    );
    assert_eq!(
        dispatch(CliTool::Udevadm, &["info", "/sys/../etc"], &mut state).exit_code,
        2
    );
    assert_eq!(
        dispatch(CliTool::Udevadm, &["info", "/sysfoo"], &mut state).exit_code,
        2
    );
    assert_eq!(
        dispatch(CliTool::Udevadm, &["info", "/dev/null"], &mut state).exit_code,
        0
    );

    // loginctl
    assert_eq!(
        dispatch(CliTool::Loginctl, &["list-seats"], &mut state).exit_code,
        0
    );
    assert_eq!(
        dispatch(
            CliTool::Loginctl,
            &["lock-session", &sid.to_string()],
            &mut state
        )
        .exit_code,
        0
    );
    assert_eq!(
        dispatch(
            CliTool::Loginctl,
            &["terminate-session", &sid.to_string()],
            &mut state
        )
        .exit_code,
        0
    );

    // hostnamectl / timedatectl / resolvectl
    assert_eq!(
        dispatch(
            CliTool::Hostnamectl,
            &["set-hostname", "node-2"],
            &mut state
        )
        .exit_code,
        0
    );
    assert_eq!(
        dispatch(CliTool::Hostnamectl, &["set-hostname", "-bad"], &mut state).exit_code,
        2
    );
    assert_eq!(
        dispatch(
            CliTool::Timedatectl,
            &["set-timezone", "America/Denver"],
            &mut state
        )
        .exit_code,
        0
    );
    assert_eq!(
        dispatch(
            CliTool::Timedatectl,
            &["set-timezone", "../UTC"],
            &mut state
        )
        .exit_code,
        2
    );
    assert_eq!(
        dispatch(CliTool::Resolvectl, &["query", "api.local"], &mut state).stdout,
        "api.local: 10.0.0.5\n"
    );
    assert_eq!(
        dispatch(CliTool::Resolvectl, &["flush-caches"], &mut state).exit_code,
        0
    );

    // tmpfiles / sysusers / analyze
    assert_eq!(
        dispatch(CliTool::Tmpfiles, &["--create"], &mut state).stdout,
        "rules=1\n"
    );
    assert_eq!(
        dispatch(CliTool::Sysusers, &[], &mut state).stdout,
        "accounts=1\n"
    );
    assert_eq!(
        dispatch(CliTool::Analyze, &["time"], &mut state).exit_code,
        0
    );
    assert_eq!(
        dispatch(CliTool::Analyze, &["verify", "sshd.service"], &mut state).exit_code,
        0
    );
    assert_eq!(
        dispatch(CliTool::Analyze, &["verify", "bad"], &mut state).exit_code,
        1
    );

    // NUL byte rejection
    assert_eq!(
        dispatch(CliTool::Hostnamectl, &["set-hostname", "a\0b"], &mut state).exit_code,
        2
    );
}

#[test]
fn dbus_and_varlink_dispatch_cover_all_interfaces() {
    let mut state = SystemState::new("elysia");
    state.register_unit("net.service", "net").unwrap();
    state.sysusers.ensure_user("app").unwrap();
    state
        .dns_cache
        .insert("db.local", "10.0.0.9", 0, 1_000)
        .unwrap();

    let dbus = DbusDispatcher::new();
    let s1 = dbus.call(
        &DbusCall {
            destination: "org.freedesktop.systemd1",
            path: SYSTEMD1_PATH,
            interface: SYSTEMD1_IFACE,
            member: "StartUnit",
            args: &["net.service"],
        },
        &mut state,
    );
    assert!(matches!(s1, DbusReply::Ok(_)));
    let l1 = dbus.call(
        &DbusCall {
            destination: "org.freedesktop.login1",
            path: LOGIN1_PATH,
            interface: LOGIN1_IFACE,
            member: "ListSeats",
            args: &[],
        },
        &mut state,
    );
    assert_eq!(l1, DbusReply::Ok("seat0".to_string()));
    let h1 = dbus.call(
        &DbusCall {
            destination: "org.freedesktop.hostname1",
            path: HOSTNAMED_PATH,
            interface: HOSTNAMED_IFACE,
            member: "GetHostname",
            args: &[],
        },
        &mut state,
    );
    assert_eq!(h1, DbusReply::Ok("elysia".to_string()));
    let t1 = dbus.call(
        &DbusCall {
            destination: "org.freedesktop.timedate1",
            path: TIMEDATE1_PATH,
            interface: TIMEDATE1_IFACE,
            member: "SetTimezone",
            args: &["../bad"],
        },
        &mut state,
    );
    assert!(matches!(
        t1,
        DbusReply::Err {
            name: DBUS_ERR_INVALID_ARGS,
            ..
        }
    ));
    let r1 = dbus.call(
        &DbusCall {
            destination: "org.freedesktop.resolve1",
            path: RESOLVE1_PATH,
            interface: RESOLVE1_IFACE,
            member: "ResolveHostname",
            args: &["db.local"],
        },
        &mut state,
    );
    assert_eq!(r1, DbusReply::Ok("10.0.0.9".to_string()));
    let unk = dbus.call(
        &DbusCall {
            destination: "org.freedesktop.systemd1",
            path: "/org/freedesktop/unknown",
            interface: SYSTEMD1_IFACE,
            member: "ListUnits",
            args: &[],
        },
        &mut state,
    );
    assert!(matches!(
        unk,
        DbusReply::Err {
            name: DBUS_ERR_UNKNOWN_OBJECT,
            ..
        }
    ));

    let vl = VarlinkDispatcher::new();
    assert!(
        vl.call(
            &VarlinkCall {
                interface: VARLINK_HOSTNAME_IFACE,
                method: "Describe",
                param: None,
                oneway: false,
                more: false,
            },
            &state,
        )
        .unwrap()
        .error
        .is_none()
    );
    assert!(
        vl.call(
            &VarlinkCall {
                interface: VARLINK_LOGIN_IFACE,
                method: "ListSeats",
                param: None,
                oneway: false,
                more: false,
            },
            &state,
        )
        .unwrap()
        .error
        .is_none()
    );
    assert!(
        vl.call(
            &VarlinkCall {
                interface: VARLINK_RESOLVE_IFACE,
                method: "ResolveHostname",
                param: Some("db.local"),
                oneway: false,
                more: false,
            },
            &state,
        )
        .unwrap()
        .json
        .contains("10.0.0.9")
    );
    assert!(
        vl.call(
            &VarlinkCall {
                interface: VARLINK_USERDB_IFACE,
                method: "GetUserRecord",
                param: Some("app"),
                oneway: false,
                more: false,
            },
            &state,
        )
        .unwrap()
        .json
        .contains("userName")
    );
    assert_eq!(
        vl.call(
            &VarlinkCall {
                interface: VARLINK_USERDB_IFACE,
                method: "GetUserRecord",
                param: Some("bad\nuser"),
                oneway: false,
                more: false,
            },
            &state,
        )
        .unwrap()
        .error,
        Some(VARLINK_ERR_INVALID_PARAMETER)
    );
    assert_eq!(
        vl.call(
            &VarlinkCall {
                interface: "io.unknown",
                method: "Ping",
                param: None,
                oneway: false,
                more: false,
            },
            &state,
        )
        .unwrap()
        .error,
        Some(VARLINK_ERR_INTERFACE_NOT_FOUND)
    );
    assert!(
        vl.call(
            &VarlinkCall {
                interface: VARLINK_HOSTNAME_IFACE,
                method: "Describe",
                param: None,
                oneway: true,
                more: false,
            },
            &state,
        )
        .is_none()
    );

    // Unprivileged D-Bus mutations must return AccessDenied.
    state.caller_privileged = false;
    for (dest, path, iface, member, args) in [
        (
            "org.freedesktop.systemd1",
            SYSTEMD1_PATH,
            SYSTEMD1_IFACE,
            "StartUnit",
            &["net.service"][..],
        ),
        (
            "org.freedesktop.systemd1",
            SYSTEMD1_PATH,
            SYSTEMD1_IFACE,
            "StopUnit",
            &["net.service"][..],
        ),
        (
            "org.freedesktop.systemd1",
            SYSTEMD1_PATH,
            SYSTEMD1_IFACE,
            "Reload",
            &[][..],
        ),
        (
            "org.freedesktop.hostname1",
            HOSTNAMED_PATH,
            HOSTNAMED_IFACE,
            "SetStaticHostname",
            &["evil"][..],
        ),
        (
            "org.freedesktop.timedate1",
            TIMEDATE1_PATH,
            TIMEDATE1_IFACE,
            "SetTimezone",
            &["UTC"][..],
        ),
        (
            "org.freedesktop.resolve1",
            RESOLVE1_PATH,
            RESOLVE1_IFACE,
            "FlushCaches",
            &[][..],
        ),
    ] {
        let denied = dbus.call(
            &DbusCall {
                destination: dest,
                path,
                interface: iface,
                member,
                args,
            },
            &mut state,
        );
        assert!(
            matches!(
                denied,
                DbusReply::Err {
                    name: DBUS_ERR_ACCESS_DENIED,
                    ..
                }
            ),
            "expected AccessDenied for {iface}.{member}, got {denied:?}"
        );
    }
    assert_eq!(state.hostname.static_name, "elysia");
    assert_eq!(
        state.dns_cache.get("db.local", state.now_ms),
        Some("10.0.0.9")
    );
}

#[test]
fn unprivileged_caller_denied_on_mutating_cli_commands() {
    let mut state = elysian_systemd_cli::SystemState::new("elysia-test");
    state.caller_privileged = false;
    for (tool, args) in [
        (
            elysian_systemd_cli::CliTool::Systemctl,
            &["daemon-reload"][..],
        ),
        (elysian_systemd_cli::CliTool::SystemdRun, &["/bin/true"][..]),
        (elysian_systemd_cli::CliTool::Udevadm, &["trigger"][..]),
        (
            elysian_systemd_cli::CliTool::Hostnamectl,
            &["set-hostname", "evil"][..],
        ),
        (
            elysian_systemd_cli::CliTool::Timedatectl,
            &["set-timezone", "UTC"][..],
        ),
        (
            elysian_systemd_cli::CliTool::Resolvectl,
            &["flush-caches"][..],
        ),
    ] {
        let out = elysian_systemd_cli::dispatch(tool, args, &mut state);
        assert_eq!(
            out.exit_code,
            elysian_systemd_cli::cli::EXIT_FAILURE,
            "tool={tool:?} args={args:?}"
        );
        assert!(out.stderr.contains("access denied"));
    }
}
