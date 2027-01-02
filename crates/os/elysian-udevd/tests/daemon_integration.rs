//! End-to-end integration tests for the `elysian-udevd` binary and loaders.

#[cfg(unix)]
mod unix_tests {
    use std::fs;
    use std::io::{BufRead, BufReader, Read, Write};
    use std::os::unix::fs::{PermissionsExt, symlink};
    use std::os::unix::net::UnixStream;
    use std::path::{Path, PathBuf};
    use std::process::Command;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::thread;
    use std::time::{Duration, Instant};

    use elysian_udevd::{
        DevnodePlan, LIBUDEV_MONITOR_HEADER_SIZE, MAX_UEVENT_BYTES, UdevError, Uevent,
        UeventAction, apply_symlinks_under, load_rules_dir, parse_hwdb_text,
        relative_dev_symlink_target,
    };

    static COUNTER: AtomicU64 = AtomicU64::new(0);

    struct TempDir(PathBuf);

    impl TempDir {
        fn new(label: &str) -> Self {
            let id = COUNTER.fetch_add(1, Ordering::Relaxed);
            let dir = std::env::temp_dir().join(format!(
                "elysian-udevd-test-{label}-{}-{id}",
                std::process::id()
            ));
            let _ = fs::remove_dir_all(&dir);
            fs::create_dir_all(&dir).expect("create temp dir");
            fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).expect("chmod temp dir");
            Self(dir)
        }

        fn path(&self) -> &Path {
            &self.0
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn bin_path() -> &'static str {
        env!("CARGO_BIN_EXE_elysian-udevd")
    }

    fn create_sample_fixture(root: &Path) -> (PathBuf, PathBuf, PathBuf, PathBuf) {
        let sys_root = root.join("sys");
        let dev_root = root.join("dev");
        let rules_dir = root.join("rules.d");
        let hwdb_path = root.join("hwdb.txt");
        let dev_dir = sys_root.join("devices/pci0000:00/nvme0n1p1");
        fs::create_dir_all(&dev_dir).unwrap();
        fs::create_dir_all(&dev_root).unwrap();
        fs::create_dir_all(&rules_dir).unwrap();
        fs::write(
            dev_dir.join("uevent"),
            "SUBSYSTEM=block\nDEVTYPE=partition\nDEVNAME=nvme0n1p1\nMODALIAS=pci:v0000144Dd0000A80A\n",
        )
        .unwrap();
        fs::write(
            rules_dir.join("10-block.rules"),
            "ACTION==\"add\", SUBSYSTEM==\"block\", KERNEL==\"nvme*\", MODE:=\"0660\", TAG+=\"systemd\", SYMLINK+=\"disk/by-id/nvme-test\", ENV{ID_FS_LABEL}=\"elysia/root\"\n",
        )
        .unwrap();
        fs::write(
            &hwdb_path,
            "# sample modalias hwdb\npci:v0000144D*\n ID_VENDOR_FROM_DATABASE=ExampleStorage\n",
        )
        .unwrap();
        (sys_root, dev_root, rules_dir, hwdb_path)
    }

    #[test]
    fn coldplug_once_applies_rules_hwdb_and_relative_symlinks() {
        let tmp = TempDir::new("coldplug");
        let (sys_root, dev_root, rules_dir, hwdb_path) = create_sample_fixture(tmp.path());

        let out = Command::new(bin_path())
            .args([
                "--coldplug-once",
                "--sys-root",
                sys_root.to_str().unwrap(),
                "--dev-root",
                dev_root.to_str().unwrap(),
                "--rules-dir",
                rules_dir.to_str().unwrap(),
                "--hwdb",
                hwdb_path.to_str().unwrap(),
            ])
            .output()
            .expect("run elysian-udevd --coldplug-once");
        assert!(
            out.status.success(),
            "stderr: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert!(stdout.contains("devices=1"));

        let by_id = dev_root.join("disk/by-id/nvme-test");
        assert_eq!(fs::read_link(&by_id).unwrap(), Path::new("../../nvme0n1p1"));
        let by_label = dev_root.join("disk/by-label/elysia%2froot");
        assert_eq!(
            fs::read_link(&by_label).unwrap(),
            Path::new("../../nvme0n1p1")
        );
    }

    #[test]
    fn check_rules_rejects_disallowed_directives_and_bad_mode() {
        let tmp = TempDir::new("check-rules");
        let rules_dir = tmp.path().join("rules.d");
        fs::create_dir_all(&rules_dir).unwrap();

        fs::write(
            rules_dir.join("00-ok.rules"),
            "SUBSYSTEM==\"block\", MODE=\"0660\", TAG+=\"systemd\"\n",
        )
        .unwrap();
        let ok = Command::new(bin_path())
            .args(["--check-rules", "--rules-dir", rules_dir.to_str().unwrap()])
            .output()
            .unwrap();
        assert!(ok.status.success());

        for bad_rule in [
            "SUBSYSTEM==\"block\", RUN+=\"/bin/sh -c id\"\n",
            "PROGRAM=\"/usr/bin/env\"\n",
            "IMPORT{program}=\"/bin/true\"\n",
            "SUBSYSTEM==\"block\", MODE=\"4755\"\n",
        ] {
            fs::write(rules_dir.join("99-bad.rules"), bad_rule).unwrap();
            let bad = Command::new(bin_path())
                .args(["--check-rules", "--rules-dir", rules_dir.to_str().unwrap()])
                .output()
                .unwrap();
            assert!(!bad.status.success(), "expected failure for: {bad_rule}");
        }
    }

    #[test]
    fn coldplug_rejects_symlink_ancestor_under_dev_root() {
        let tmp = TempDir::new("symlink-escape");
        let (sys_root, dev_root, rules_dir, hwdb_path) = create_sample_fixture(tmp.path());
        let outside = tmp.path().join("outside");
        fs::create_dir_all(&outside).unwrap();
        symlink(&outside, dev_root.join("disk")).unwrap();

        let out = Command::new(bin_path())
            .args([
                "--coldplug-once",
                "--sys-root",
                sys_root.to_str().unwrap(),
                "--dev-root",
                dev_root.to_str().unwrap(),
                "--rules-dir",
                rules_dir.to_str().unwrap(),
                "--hwdb",
                hwdb_path.to_str().unwrap(),
            ])
            .output()
            .unwrap();
        assert!(!out.status.success());
        assert!(fs::read_dir(&outside).unwrap().next().is_none());
    }

    #[test]
    fn control_socket_rejects_symlink_and_regular_file() {
        let tmp = TempDir::new("bad-sock");
        let (sys_root, dev_root, rules_dir, _hwdb_path) = create_sample_fixture(tmp.path());
        let sock_dir = tmp.path().join("run");
        fs::create_dir_all(&sock_dir).unwrap();
        fs::set_permissions(&sock_dir, fs::Permissions::from_mode(0o700)).unwrap();

        let reg_sock = sock_dir.join("reg.sock");
        fs::write(&reg_sock, "not a socket").unwrap();
        let mon_sock = sock_dir.join("mon.sock");
        let out_reg = Command::new(bin_path())
            .args([
                "--sys-root",
                sys_root.to_str().unwrap(),
                "--dev-root",
                dev_root.to_str().unwrap(),
                "--rules-dir",
                rules_dir.to_str().unwrap(),
                "--control-socket",
                reg_sock.to_str().unwrap(),
                "--monitor-socket",
                mon_sock.to_str().unwrap(),
            ])
            .output()
            .unwrap();
        assert!(!out_reg.status.success());
        assert_eq!(fs::read_to_string(&reg_sock).unwrap(), "not a socket");

        let link_sock = sock_dir.join("link.sock");
        symlink(&reg_sock, &link_sock).unwrap();
        let out_link = Command::new(bin_path())
            .args([
                "--sys-root",
                sys_root.to_str().unwrap(),
                "--dev-root",
                dev_root.to_str().unwrap(),
                "--rules-dir",
                rules_dir.to_str().unwrap(),
                "--control-socket",
                link_sock.to_str().unwrap(),
                "--monitor-socket",
                mon_sock.to_str().unwrap(),
            ])
            .output()
            .unwrap();
        assert!(!out_link.status.success());
    }

    fn send_ctrl(ctrl_sock: &Path, cmd: &str) -> String {
        let mut stream = UnixStream::connect(ctrl_sock).expect("connect control socket");
        stream
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        writeln!(stream, "{cmd}").unwrap();
        stream.flush().unwrap();
        let mut line = String::new();
        BufReader::new(stream).read_line(&mut line).unwrap();
        line
    }

    #[test]
    fn daemon_control_and_monitor_sockets_round_trip() {
        let tmp = TempDir::new("daemon");
        let (sys_root, dev_root, rules_dir, hwdb_path) = create_sample_fixture(tmp.path());
        let sock_dir = tmp.path().join("run");
        fs::create_dir_all(&sock_dir).unwrap();
        fs::set_permissions(&sock_dir, fs::Permissions::from_mode(0o700)).unwrap();
        let ctrl_sock = sock_dir.join("ctrl.sock");
        let mon_sock = sock_dir.join("mon.sock");

        let mut child = Command::new(bin_path())
            .args([
                "--sys-root",
                sys_root.to_str().unwrap(),
                "--dev-root",
                dev_root.to_str().unwrap(),
                "--rules-dir",
                rules_dir.to_str().unwrap(),
                "--hwdb",
                hwdb_path.to_str().unwrap(),
                "--control-socket",
                ctrl_sock.to_str().unwrap(),
                "--monitor-socket",
                mon_sock.to_str().unwrap(),
            ])
            .spawn()
            .expect("spawn elysian-udevd");

        let deadline = Instant::now() + Duration::from_secs(5);
        while (!ctrl_sock.exists() || !mon_sock.exists()) && Instant::now() < deadline {
            thread::sleep(Duration::from_millis(20));
        }
        assert!(ctrl_sock.exists() && mon_sock.exists(), "sockets ready");

        let mut mon = UnixStream::connect(&mon_sock).expect("connect monitor socket");
        mon.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        writeln!(mon, "FILTER block:partition").unwrap();
        mon.flush().unwrap();
        thread::sleep(Duration::from_millis(150));

        assert!(send_ctrl(&ctrl_sock, "PING").starts_with("OK PONG"));
        let info = send_ctrl(&ctrl_sock, "INFO");
        assert!(
            info.contains("devices=1") && info.contains("subscribers=1"),
            "info={info}"
        );
        let dev_info = send_ctrl(&ctrl_sock, "INFO /devices/pci0000:00/nvme0n1p1");
        assert!(dev_info.starts_with("OK DEV "), "dev_info={dev_info}");
        assert!(send_ctrl(&ctrl_sock, "INFO /../etc/passwd").starts_with("ERR "));
        let trigger = send_ctrl(&ctrl_sock, "TRIGGER block");
        assert!(trigger.contains("delivered=1"), "trigger={trigger}");
        let settle = send_ctrl(&ctrl_sock, "SETTLE");
        assert!(settle.starts_with("OK SETTLED"), "settle={settle}");

        let mut hdr_buf = [0u8; LIBUDEV_MONITOR_HEADER_SIZE];
        mon.read_exact(&mut hdr_buf).expect("read monitor header");
        let props_len =
            u32::from_le_bytes([hdr_buf[20], hdr_buf[21], hdr_buf[22], hdr_buf[23]]) as usize;
        assert!(props_len <= MAX_UEVENT_BYTES, "props_len={props_len}");
        let mut frame = Vec::with_capacity(LIBUDEV_MONITOR_HEADER_SIZE + props_len);
        frame.extend_from_slice(&hdr_buf);
        let mut props_buf = vec![0u8; props_len];
        mon.read_exact(&mut props_buf)
            .expect("read monitor payload");
        frame.extend_from_slice(&props_buf);

        let (_hdr, ev) = Uevent::decode_monitor(&frame).expect("decode monitor frame");
        assert_eq!(ev.action, UeventAction::Add);
        assert_eq!(ev.subsystem, "block");
        assert_eq!(
            ev.properties
                .get("ID_VENDOR_FROM_DATABASE")
                .map(String::as_str),
            Some("ExampleStorage")
        );
        assert_eq!(
            ev.properties.get("ID_FS_LABEL").map(String::as_str),
            Some("elysia/root")
        );
        assert!(ev.tags.iter().any(|t| t == "systemd"));

        let shut = send_ctrl(&ctrl_sock, "SHUTDOWN");
        assert!(shut.starts_with("OK SHUTTING_DOWN"), "shut={shut}");
        let status = child.wait().expect("wait child");
        assert!(status.success());
        assert!(!ctrl_sock.exists());
        assert!(!mon_sock.exists());
    }

    #[test]
    fn loaders_and_symlink_apply_edge_cases() {
        assert_eq!(
            relative_dev_symlink_target("disk/by-label/root", "nvme0n1p1").unwrap(),
            "../../nvme0n1p1"
        );
        assert_eq!(
            relative_dev_symlink_target("rootdisk", "nvme0n1p1").unwrap(),
            "nvme0n1p1"
        );

        let hwdb = parse_hwdb_text("pci:v000010DE*\n ID_MODEL=GPU\n").unwrap();
        assert_eq!(hwdb.len(), 1);
        assert!(parse_hwdb_text(" ID_ORPHAN=1\n").is_err());

        let tmp = TempDir::new("loaders");
        let rules_dir = tmp.path().join("rules");
        fs::create_dir_all(&rules_dir).unwrap();
        fs::write(
            rules_dir.join("01.rules"),
            "SUBSYSTEM==\"block\", MODE=\"0640\"\n",
        )
        .unwrap();
        fs::write(
            rules_dir.join("02.rules"),
            "SUBSYSTEM==\"net\", MODE=\"0600\"\n",
        )
        .unwrap();
        let rs = load_rules_dir(&rules_dir).unwrap();
        assert_eq!(rs.len(), 2);
        symlink(rules_dir.join("01.rules"), rules_dir.join("03.rules")).unwrap();
        assert!(matches!(
            load_rules_dir(&rules_dir),
            Err(UdevError::InvalidPath(_))
        ));

        let dev_root = tmp.path().join("dev");
        fs::create_dir_all(&dev_root).unwrap();
        let mut plan = DevnodePlan::new();
        plan.add_symlink("disk/by-uuid/abc", "nvme0n1p1").unwrap();
        assert_eq!(apply_symlinks_under(&plan, &dev_root).unwrap(), 1);
        assert_eq!(apply_symlinks_under(&plan, &dev_root).unwrap(), 0);
        fs::write(dev_root.join("blocker"), "file").unwrap();
        let mut bad_plan = DevnodePlan::new();
        bad_plan.add_symlink("blocker", "nvme0n1p1").unwrap();
        assert!(matches!(
            apply_symlinks_under(&bad_plan, &dev_root),
            Err(UdevError::Conflict(_))
        ));
    }
}
