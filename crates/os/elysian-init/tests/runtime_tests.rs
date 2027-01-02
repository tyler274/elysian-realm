//! Integration tests for `elysian-init::runtime` (`DAB-3661`, `DAB-3463`).

#![forbid(unsafe_code)]

use elysian_init::runtime::{
    ControlCommand, ServiceType, json_escape, parse_control_command, parse_exec_line,
    parse_service_spec, parse_socket_spec, validate_unix_socket_path,
};
use elysian_systemd_core::parser::UnitFile;

#[test]
fn parse_exec_and_specs_without_shell() {
    let cmd = parse_exec_line("/bin/sh -c 'echo hello world'").unwrap();
    assert_eq!(cmd.program, "/bin/sh");
    assert_eq!(cmd.args, vec!["-c", "echo hello world"]);
    assert!(!cmd.ignore_failure);

    let ign = parse_exec_line("-/usr/bin/env true").unwrap();
    assert!(ign.ignore_failure);
    assert_eq!(ign.program, "/usr/bin/env");
    assert_eq!(ign.args, vec!["true"]);

    assert!(parse_exec_line("").is_err());
    assert!(parse_exec_line("/bin/sh 'unterminated").is_err());
    assert!(parse_exec_line("/bin/sh\nbad").is_err());

    let unit = UnitFile::parse(
        "demo.service",
        "[Unit]\nStartLimitBurst=3\nStartLimitIntervalSec=15\n[Service]\nType=notify\nExecStart=/bin/sleep 10\nRestart=always\nRestartSec=250ms\nWatchdogSec=2\nTimeoutStartSec=3\nEnvironment=FOO=bar\nRemainAfterExit=yes\n",
    )
    .unwrap();
    let spec = parse_service_spec(&unit).unwrap();
    assert_eq!(spec.service_type, ServiceType::Notify);
    assert_eq!(spec.restart.start_limit_burst, 3);
    assert_eq!(spec.restart.start_limit_interval_ms, 15_000);
    assert_eq!(spec.restart.base_delay_ms, 250);
    assert_eq!(spec.watchdog_usec, Some(2_000_000));
    assert_eq!(spec.notify_timeout_ms, 3_000);
    assert!(spec.remain_after_exit);
    assert_eq!(
        spec.environment,
        vec![("FOO".to_string(), "bar".to_string())]
    );

    let sock_unit = UnitFile::parse(
        "demo.socket",
        "[Socket]\nListenStream=/run/elysian-systemd/demo.sock\nSocketMode=0660\n",
    )
    .unwrap();
    let sock_spec = parse_socket_spec(&sock_unit).unwrap();
    assert_eq!(sock_spec.service, "demo.service");
    assert_eq!(sock_spec.socket_mode, 0o660);
    assert_eq!(
        sock_spec.listen_stream.as_deref(),
        Some("/run/elysian-systemd/demo.sock")
    );
}

#[test]
fn parse_control_commands_json_and_varlink() {
    assert_eq!(
        parse_control_command("{\"cmd\":\"list-units\"}"),
        Ok(ControlCommand::ListUnits)
    );
    assert_eq!(
        parse_control_command("{\"cmd\":\"start\",\"unit\":\"demo.service\"}"),
        Ok(ControlCommand::Start("demo.service".to_string()))
    );
    assert_eq!(
        parse_control_command(
            "{\"method\":\"io.elysian.systemd.StopUnit\",\"parameters\":{\"unit\":\"demo.service\"}}"
        ),
        Ok(ControlCommand::Stop("demo.service".to_string()))
    );
    assert_eq!(
        parse_control_command("{\"cmd\":\"is-system-running\"}"),
        Ok(ControlCommand::IsSystemRunning)
    );
    assert_eq!(
        parse_control_command("{\"cmd\":\"poweroff\"}"),
        Ok(ControlCommand::Poweroff)
    );
    assert_eq!(
        parse_control_command("{\"cmd\":\"reboot\"}"),
        Ok(ControlCommand::Reboot)
    );
    assert!(parse_control_command("").is_err());
    assert!(parse_control_command("not-json").is_err());
    assert!(parse_control_command("{\"cmd\":\"start\",\"unit\":\"../bad.service\"}").is_err());
    assert!(parse_control_command("{\"cmd\":\"bogus\"}").is_err());
    assert_eq!(json_escape("a\"b\\c\n\x07"), "a\\\"b\\\\c\\n");
    assert!(validate_unix_socket_path("/tmp/../evil.sock").is_err());
    assert!(validate_unix_socket_path(&format!("/{}", "a".repeat(120))).is_err());
}

#[cfg(unix)]
mod unix_tests {
    use std::fs;
    use std::io::{BufRead, BufReader, Write};
    use std::os::unix::fs::PermissionsExt;
    use std::os::unix::net::{UnixDatagram, UnixStream};
    use std::path::{Path, PathBuf};
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::time::{Duration, Instant};

    use elysian_init::runtime::{
        RuntimeSupervisor, SupervisorConfig, bind_hardened_unix_listener, load_unit_directory,
    };
    use elysian_systemd_core::state::ActiveState;

    struct TempDirGuard {
        path: PathBuf,
    }

    impl TempDirGuard {
        fn new(label: &str) -> Self {
            static COUNTER: AtomicU64 = AtomicU64::new(1);
            let id = COUNTER.fetch_add(1, Ordering::Relaxed);
            let pid = std::process::id();
            let base = if std::env::temp_dir().to_string_lossy().len() <= 40 {
                std::env::temp_dir()
            } else {
                PathBuf::from("/tmp")
            };
            let path = base.join(format!("ei-{label}-{pid}-{id}"));
            let _ = fs::remove_dir_all(&path);
            fs::create_dir_all(&path).unwrap();
            fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).unwrap();
            Self { path }
        }

        fn path(&self) -> &Path {
            &self.path
        }
    }

    impl Drop for TempDirGuard {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.path);
        }
    }

    fn send_control(sock_path: &Path, request: &str) -> String {
        let mut stream = UnixStream::connect(sock_path).unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        stream
            .set_write_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        stream.write_all(request.as_bytes()).unwrap();
        stream.write_all(b"\n").unwrap();
        stream.flush().unwrap();
        let mut reader = BufReader::new(stream);
        let mut resp = String::new();
        reader.read_line(&mut resp).unwrap();
        resp
    }

    fn wait_for_file(path: &Path, timeout: Duration) -> String {
        let deadline = Instant::now() + timeout;
        loop {
            if let Ok(text) = fs::read_to_string(path)
                && !text.trim().is_empty()
            {
                return text;
            }
            if Instant::now() >= deadline {
                panic!("timed out waiting for marker file {}", path.display());
            }
            std::thread::sleep(Duration::from_millis(15));
        }
    }

    #[test]
    fn hardened_socket_rejects_world_mode_symlink_and_regular_file() {
        let world = TempDirGuard::new("world");
        fs::set_permissions(world.path(), fs::Permissions::from_mode(0o755)).unwrap();
        assert!(bind_hardened_unix_listener(&world.path().join("c.sock"), 0o660).is_err());

        let priv_dir = TempDirGuard::new("priv");
        let regular = priv_dir.path().join("r.sock");
        fs::write(&regular, b"not-a-socket").unwrap();
        assert!(bind_hardened_unix_listener(&regular, 0o660).is_err());

        let link = priv_dir.path().join("l.sock");
        std::os::unix::fs::symlink(&regular, &link).unwrap();
        assert!(bind_hardened_unix_listener(&link, 0o660).is_err());

        let ok = priv_dir.path().join("ok.sock");
        let listener = bind_hardened_unix_listener(&ok, 0o660).unwrap();
        drop(listener);
        let _ = fs::remove_file(&ok);
    }

    #[test]
    fn load_unit_directory_handles_all_five_kinds_and_dropins() {
        let tmp = TempDirGuard::new("load");
        let units_dir = tmp.path().join("units");
        fs::create_dir(&units_dir).unwrap();
        fs::write(
            units_dir.join("app.service"),
            "[Unit]\nDescription=Base\n[Service]\nType=simple\nExecStart=/bin/sleep 5\n",
        )
        .unwrap();
        let dropin_dir = units_dir.join("app.service.d");
        fs::create_dir(&dropin_dir).unwrap();
        fs::write(
            dropin_dir.join("10-override.conf"),
            "[Service]\nExecStart=/bin/sleep 10\n",
        )
        .unwrap();
        fs::write(
            units_dir.join("app.socket"),
            "[Socket]\nListenStream=/run/elysian-systemd/app.sock\n",
        )
        .unwrap();
        fs::write(
            units_dir.join("multi.target"),
            "[Unit]\nWants=app.service\n",
        )
        .unwrap();
        fs::write(units_dir.join("daily.timer"), "[Unit]\nDescription=Timer\n").unwrap();
        fs::write(units_dir.join("work.slice"), "[Unit]\nDescription=Slice\n").unwrap();

        let loaded = load_unit_directory(&units_dir).unwrap();
        assert_eq!(loaded.len(), 5);
        let app = loaded.iter().find(|u| u.name == "app.service").unwrap();
        assert_eq!(app.get_last("Service", "ExecStart"), Some("/bin/sleep 10"));

        let link = units_dir.join("evil.service");
        std::os::unix::fs::symlink(units_dir.join("app.service"), &link).unwrap();
        assert!(load_unit_directory(&units_dir).is_err());
    }

    #[test]
    fn live_supervisor_notify_socket_activation_and_control_ipc() {
        let tmp = TempDirGuard::new("live");
        let units_dir = tmp.path().join("u");
        fs::create_dir(&units_dir).unwrap();
        let sock_dir = tmp.path().join("r");
        fs::create_dir(&sock_dir).unwrap();
        fs::set_permissions(&sock_dir, fs::Permissions::from_mode(0o700)).unwrap();

        let ctrl_sock = sock_dir.join("ctrl.sock");
        let act_sock = sock_dir.join("act.sock");
        let pre_marker = tmp.path().join("pre");
        let stop_marker = tmp.path().join("stop");
        let notify_marker = tmp.path().join("ns");
        let oneshot_marker = tmp.path().join("one");

        fs::write(
            units_dir.join("api.socket"),
            format!(
                "[Socket]\nListenStream={}\nSocketMode=0660\n",
                act_sock.display()
            ),
        )
        .unwrap();
        fs::write(
            units_dir.join("prep.service"),
            format!(
                "[Service]\nType=oneshot\nRemainAfterExit=yes\nExecStart=/bin/sh -c 'echo ok > {}'\n",
                oneshot_marker.display()
            ),
        )
        .unwrap();
        fs::write(
            units_dir.join("worker.service"),
            format!(
                "[Unit]\nRequires=api.socket prep.service\nAfter=api.socket prep.service\n[Service]\nType=notify\nExecStartPre=/bin/sh -c 'echo pre > {}'\nExecStart=/bin/sh -c 'printf \"%s|%s\" \"$NOTIFY_SOCKET\" \"$INVOCATION_ID\" > {}; exec /bin/sleep 30'\nExecStop=/bin/sh -c 'echo stop > {}'\nRestart=no\n",
                pre_marker.display(),
                notify_marker.display(),
                stop_marker.display()
            ),
        )
        .unwrap();

        let cfg = SupervisorConfig {
            unit_dir: Some(units_dir.clone()),
            control_socket: Some(ctrl_sock.clone()),
            notify_socket: None,
            default_target: None,
            socket_timeout: Duration::from_secs(5),
            shutdown_grace: Duration::from_millis(200),
            max_events: None,
            max_ticks: None,
        };
        let mut sup = RuntimeSupervisor::new(cfg);
        assert_eq!(sup.load_units_from_dir(&units_dir).unwrap(), 3);
        sup.bind_sockets().unwrap();

        let order = sup.start_unit("worker.service").unwrap();
        assert_eq!(order.len(), 3);
        assert_eq!(order[2], "worker.service");
        assert!(act_sock.exists());
        assert!(pre_marker.exists());
        assert!(oneshot_marker.exists());
        assert_eq!(
            sup.effective_state("worker.service").map(|(a, _)| a),
            Some(ActiveState::Activating)
        );
        assert_eq!(
            sup.effective_state("prep.service").map(|(a, _)| a),
            Some(ActiveState::Active)
        );

        let marker_text = wait_for_file(&notify_marker, Duration::from_secs(3));
        let (unit_notify_path, inv_id) = marker_text.split_once('|').unwrap();
        assert_eq!(inv_id.len(), 32);

        let client = UnixDatagram::unbound().unwrap();
        client
            .send_to(b"READY=1\nSTATUS=serving\n", unit_notify_path)
            .unwrap();
        sup.tick();
        assert_eq!(
            sup.effective_state("worker.service").map(|(a, _)| a),
            Some(ActiveState::Active)
        );

        let ctrl_thread_sock = ctrl_sock.clone();
        let handle = std::thread::spawn(move || {
            let list_resp = send_control(&ctrl_thread_sock, "{\"cmd\":\"list-units\"}");
            let status_resp = send_control(
                &ctrl_thread_sock,
                "{\"cmd\":\"status\",\"unit\":\"worker.service\"}",
            );
            let run_resp = send_control(&ctrl_thread_sock, "{\"cmd\":\"is-system-running\"}");
            let reload_resp = send_control(&ctrl_thread_sock, "{\"cmd\":\"daemon-reload\"}");
            let restart_resp = send_control(
                &ctrl_thread_sock,
                "{\"cmd\":\"restart\",\"unit\":\"worker.service\"}",
            );
            let stop_resp = send_control(
                &ctrl_thread_sock,
                "{\"cmd\":\"stop\",\"unit\":\"worker.service\"}",
            );
            let off_resp = send_control(&ctrl_thread_sock, "{\"cmd\":\"poweroff\"}");
            (
                list_resp,
                status_resp,
                run_resp,
                reload_resp,
                restart_resp,
                stop_resp,
                off_resp,
            )
        });

        let deadline = Instant::now() + Duration::from_secs(10);
        while sup.shutdown_reason().is_none() && Instant::now() < deadline {
            sup.tick();
            std::thread::sleep(Duration::from_millis(10));
        }

        let (list_resp, status_resp, run_resp, reload_resp, restart_resp, stop_resp, off_resp) =
            handle.join().unwrap();
        assert!(list_resp.contains("\"ok\":true"));
        assert!(list_resp.contains("worker.service"));
        assert!(status_resp.contains("\"status\":\"serving\""));
        assert!(run_resp.contains("\"state\":\"running\""));
        assert!(reload_resp.contains("\"units_loaded\":3"));
        assert!(restart_resp.contains("\"ok\":true"));
        assert!(stop_resp.contains("\"ok\":true"));
        assert!(off_resp.contains("\"action\":\"poweroff\""));
        assert!(stop_marker.exists());

        sup.shutdown_all();
        assert!(!ctrl_sock.exists());
    }
}
