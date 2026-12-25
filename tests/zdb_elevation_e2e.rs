#![forbid(unsafe_code)]

//! End-to-end integration tests for live `zdb` pool verification and the
//! `ElevationBroker` / Polkit least-privilege planner (CLI + library).

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

use elysian_realm::privilege::{
    Action, CommandRequest, ElevationBroker, EnvProbe, POLKIT_BOOT_INSTALL, POLKIT_LIVEUSB_FLASH,
    POLKIT_NET_APPLY, POLKIT_ZFS_PROVISION, PrivilegeError, TargetPath,
};
use elysian_realm::provision::{ZdbReport, ZdbStatus, create_sparse_images, verify_pool_with_zdb};
use elysian_realm::tui::state::{EnvSummary, WizardState};
use elysian_realm::tui::{build_install_plan_from_state, build_provision_elevation_plan};

static TEMP_SEQ: AtomicU64 = AtomicU64::new(0);

fn temp_dir(tag: &str) -> PathBuf {
    let id = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!("elysian-w17d-{tag}-{}-{id}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("create temp dir");
    dir
}

fn bin_path() -> &'static str {
    env!("CARGO_BIN_EXE_elysian-realm")
}

#[cfg(unix)]
fn write_exec_script(dir: &Path, name: &str, body: &str) -> PathBuf {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    let path = dir.join(name);
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o755)
        .open(&path)
        .expect("create script");
    file.write_all(format!("#!/bin/sh\n{body}\n").as_bytes())
        .expect("write script");
    file.flush().expect("flush script");
    drop(file);
    path
}

#[cfg(unix)]
fn verify_mock_zdb(target: &str, zdb_bin: &Path, full_check: bool) -> ZdbReport {
    let bin = zdb_bin.to_str().expect("utf-8 script path");
    for attempt in 0..10 {
        let report = verify_pool_with_zdb(target, bin, full_check);
        let is_etxtbsy = report.status == ZdbStatus::Fail
            && report.exit_code.is_none()
            && (report.detail.contains("Text file busy") || report.detail.contains("os error 26"));
        if !is_etxtbsy || attempt == 9 {
            return report;
        }
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
    unreachable!("loop always returns on final attempt")
}

fn command_on_path(bin: &str) -> bool {
    Command::new(bin).arg("--version").output().is_ok()
        || std::env::var_os("PATH")
            .is_some_and(|paths| std::env::split_paths(&paths).any(|p| p.join(bin).is_file()))
}

#[test]
fn verify_pool_with_zdb_missing_and_invalid_targets() {
    let dir = temp_dir("zdb-skip");
    let img = dir.join("disk.img");
    fs::write(&img, b"placeholder").expect("write dummy img");

    let skipped = verify_pool_with_zdb(img.to_str().unwrap(), "definitely-missing-zdb-w17d", false);
    assert_eq!(skipped.status, ZdbStatus::Skipped);
    assert_eq!(skipped.exit_code, None);

    let out = Command::new(bin_path())
        .args([
            "provision",
            "verify-image",
            "--image",
            img.to_str().unwrap(),
            "--zdb-bin",
            "definitely-missing-zdb-w17d",
            "--json",
        ])
        .output()
        .expect("run verify-image skipped");
    assert!(out.status.success(), "skipped zdb must exit 0");
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("\"status\": \"skipped\""), "{stdout}");

    assert_eq!(
        verify_pool_with_zdb("bad\nname", "zdb", false).status,
        ZdbStatus::Fail
    );
    assert_eq!(
        verify_pool_with_zdb("", "zdb", true).status,
        ZdbStatus::Fail
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn verify_pool_with_live_zdb_on_path_rejects_unformatted_image() {
    if !command_on_path("zdb") {
        return;
    }
    let dir = temp_dir("zdb-live");
    let img0 = dir.join("blank0.img");
    let img1 = dir.join("blank1.img");
    create_sparse_images(&[&img0, &img1], 64).expect("create sparse images");

    let report = verify_pool_with_zdb(img0.to_str().unwrap(), "zdb", false);
    assert_eq!(
        report.status,
        ZdbStatus::Fail,
        "real zdb must fail on a blank unformatted image: {report:?}"
    );
    assert_ne!(report.exit_code, Some(0));

    let out = Command::new(bin_path())
        .args([
            "provision",
            "verify-image",
            "--image",
            img0.to_str().unwrap(),
            "--zdb-bin",
            "zdb",
            "--json",
        ])
        .output()
        .expect("run CLI verify-image with live zdb");
    assert!(
        !out.status.success(),
        "CLI verify-image must fail closed on unformatted image"
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("\"status\": \"fail\""), "{stdout}");

    let _ = fs::remove_dir_all(&dir);
}

#[cfg(unix)]
#[test]
fn verify_pool_with_zdb_flags_and_output_classification() {
    let dir = temp_dir("zdb-mock");
    let ok_zdb = write_exec_script(
        &dir,
        "zdb-ok",
        "echo \"ARGS:$*\"; echo \"0 corrupt metadata entries\"; exit 0",
    );
    let bad_output_zdb =
        write_exec_script(&dir, "zdb-corrupt", "echo \"bad checksum on vdev\"; exit 0");
    let fail_exit_zdb = write_exec_script(&dir, "zdb-fail", "echo \"boom\" >&2; exit 2");

    let r_label = verify_mock_zdb("rpool", &ok_zdb, false);
    assert_eq!(r_label.status, ZdbStatus::Pass, "{r_label:?}");
    assert!(
        r_label.detail.contains("ARGS:-e -C -l rpool"),
        "{r_label:?}"
    );

    let r_full = verify_mock_zdb("rpool", &ok_zdb, true);
    assert_eq!(r_full.status, ZdbStatus::Pass, "{r_full:?}");
    assert!(r_full.detail.contains("ARGS:-e -bbcc rpool"), "{r_full:?}");

    let r_corrupt = verify_mock_zdb("rpool", &bad_output_zdb, false);
    assert_eq!(r_corrupt.status, ZdbStatus::Fail, "{r_corrupt:?}");

    let r_exit = verify_mock_zdb("rpool", &fail_exit_zdb, false);
    assert_eq!(r_exit.status, ZdbStatus::Fail, "{r_exit:?}");
    assert_eq!(r_exit.exit_code, Some(2), "{r_exit:?}");

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn elevation_broker_polkit_matrix_and_fail_closed_guards() {
    let polkit_probe = EnvProbe {
        is_root: false,
        graphical: true,
        interactive: true,
        has_pkexec: true,
        has_run0: true,
        has_sudo: true,
    };
    let broker = ElevationBroker::new(polkit_probe, true);
    assert_eq!(broker.mode_label(), "dry-run");

    // Unprivileged actions must never elevate.
    for action in [
        Action::Plan,
        Action::Info,
        Action::Oracle,
        Action::VerifyImage,
        Action::TuiNavigate,
        Action::DryRun,
    ] {
        let req = CommandRequest {
            action,
            executable: "/nix/store/00000000000000000000000000000000-elysian/bin/helper".into(),
            args: vec![],
            targets: vec![],
            extra_env: BTreeMap::new(),
        };
        assert_eq!(
            broker.plan(&req),
            Err(PrivilegeError::UnprivilegedAction(action))
        );
    }

    // All 4 privileged actions route through pkexec with exact action IDs & env_clear.
    for (action, expected_id) in [
        (Action::LiveUsbFlash, POLKIT_LIVEUSB_FLASH),
        (Action::ZfsProvision, POLKIT_ZFS_PROVISION),
        (Action::BootInstall, POLKIT_BOOT_INSTALL),
        (Action::NetApply, POLKIT_NET_APPLY),
    ] {
        let req = CommandRequest {
            action,
            executable: "/nix/store/00000000000000000000000000000000-elysian/bin/helper".into(),
            args: vec!["--dry-run".into()],
            targets: vec![TargetPath::block_device("/dev/nvme0n1", false)],
            extra_env: BTreeMap::new(),
        };
        let cmd = broker.plan(&req).expect("plan privileged action");
        assert!(cmd.env_clear);
        assert_eq!(cmd.polkit_action_id, Some(expected_id));
        assert_eq!(cmd.argv[0], "pkexec");
        assert_eq!(
            cmd.argv[1],
            "/nix/store/00000000000000000000000000000000-elysian/bin/helper"
        );
    }

    // Reject shell executable, secret flag, traversal, and non-/dev target without opt-in.
    let bad_shell = CommandRequest {
        action: Action::ZfsProvision,
        executable: "/bin/bash".into(),
        args: vec![],
        targets: vec![TargetPath::block_device("/dev/nvme0n1", false)],
        extra_env: BTreeMap::new(),
    };
    assert!(matches!(
        broker.plan(&bad_shell),
        Err(PrivilegeError::ForbiddenShellExecutable(_))
    ));

    let bad_secret = CommandRequest {
        action: Action::ZfsProvision,
        executable: "/nix/store/00000000000000000000000000000000-elysian/bin/helper".into(),
        args: vec!["--passphrase=hunter2".into()],
        targets: vec![TargetPath::block_device("/dev/nvme0n1", false)],
        extra_env: BTreeMap::new(),
    };
    assert!(matches!(
        broker.plan(&bad_secret),
        Err(PrivilegeError::ForbiddenSecretFlag(_))
    ));

    let bad_target = CommandRequest {
        action: Action::ZfsProvision,
        executable: "/nix/store/00000000000000000000000000000000-elysian/bin/helper".into(),
        args: vec![],
        targets: vec![TargetPath::block_device("/tmp/disk.img", false)],
        extra_env: BTreeMap::new(),
    };
    assert!(matches!(
        broker.plan(&bad_target),
        Err(PrivilegeError::NonDevTargetRefused(_))
    ));

    // Non-interactive without dry-run refuses cleanly.
    let headless_broker = ElevationBroker::new(
        EnvProbe {
            is_root: false,
            graphical: false,
            interactive: false,
            has_pkexec: true,
            has_run0: false,
            has_sudo: false,
        },
        false,
    );
    let valid_req = CommandRequest {
        action: Action::ZfsProvision,
        executable: "/nix/store/00000000000000000000000000000000-elysian/bin/helper".into(),
        args: vec![],
        targets: vec![TargetPath::block_device("/dev/nvme0n1", false)],
        extra_env: BTreeMap::new(),
    };
    assert!(matches!(
        headless_broker.plan(&valid_req),
        Err(PrivilegeError::BackendRefused(_))
    ));

    // Wizard helper routes cleanly through ElevationBroker.
    let mut state = WizardState::new(EnvSummary::default());
    state.allow_image_files = true;
    let plan = build_install_plan_from_state(&state).expect("build install plan from state");
    let tui_cmd = build_provision_elevation_plan(
        &state,
        "/nix/store/00000000000000000000000000000000-elysian/bin/cyrene-zfs-provision",
        &broker,
        &plan,
    )
    .expect("tui elevation plan");
    assert_eq!(tui_cmd.polkit_action_id, Some(POLKIT_ZFS_PROVISION));
    assert!(tui_cmd.env_clear);
}

#[test]
fn cli_privilege_plan_and_install_plan_first_flow() {
    let helper = "/nix/store/00000000000000000000000000000000-elysian/bin/cyrene-zfs-provision";

    let probe_out = Command::new(bin_path())
        .args(["privilege", "probe", "--json"])
        .output()
        .expect("privilege probe");
    assert!(probe_out.status.success());
    let probe_json = String::from_utf8_lossy(&probe_out.stdout);
    assert!(probe_json.contains("\"backend\""), "{probe_json}");

    // Happy-path dry-run plan when any elevation backend exists (or root).
    let plan_out = Command::new(bin_path())
        .args([
            "privilege",
            "plan",
            "--action",
            "zfs-provision",
            "--exe",
            helper,
            "--target",
            "/dev/nvme0n1",
            "--json",
        ])
        .output()
        .expect("privilege plan");
    if plan_out.status.success() {
        let out = String::from_utf8_lossy(&plan_out.stdout);
        assert!(out.contains("\"action\": \"zfs-provision\""), "{out}");
        assert!(out.contains("\"env_clear\": true"), "{out}");
        assert!(out.contains(POLKIT_ZFS_PROVISION), "{out}");
    }

    // Reject unprivileged action, shell exe, secret flag, and non-/dev target without opt-in.
    for args in [
        vec!["privilege", "plan", "--action", "plan", "--exe", helper],
        vec![
            "privilege",
            "plan",
            "--action",
            "zfs-provision",
            "--exe",
            "/bin/sh",
            "--target",
            "/dev/sda",
        ],
        vec![
            "privilege",
            "plan",
            "--action",
            "zfs-provision",
            "--exe",
            helper,
            "--target",
            "/tmp/raw.img",
        ],
        vec![
            "privilege",
            "plan",
            "--action",
            "zfs-provision",
            "--exe",
            helper,
            "--target",
            "/dev/sda",
            "--",
            "--raw-key=/etc/secret",
        ],
    ] {
        let out = Command::new(bin_path())
            .args(&args)
            .output()
            .expect("privilege plan rejection");
        assert!(
            !out.status.success(),
            "expected failure for args {args:?}, stdout={}",
            String::from_utf8_lossy(&out.stdout)
        );
    }

    // Plan-first install flow emits dry-run JSON without mutating disks.
    let install_plan = Command::new(bin_path())
        .args([
            "install",
            "plan",
            "--profile",
            "cyrene",
            "--allow-image-files",
            "--json",
        ])
        .output()
        .expect("install plan");
    assert!(
        install_plan.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&install_plan.stderr)
    );
    let ip_json = String::from_utf8_lossy(&install_plan.stdout);
    assert!(ip_json.contains("\"profile\": \"cyrene\""), "{ip_json}");
    assert!(ip_json.contains("\"enable_sprout\": false"), "{ip_json}");
    assert!(ip_json.contains("\"steps\":"), "{ip_json}");

    // Non-TTY `install tui` fails closed cleanly without mutating state.
    let tui_out = Command::new(bin_path())
        .args([
            "install",
            "tui",
            "--profile",
            "cyrene",
            "--allow-image-files",
            "--json",
        ])
        .output()
        .expect("install tui non-tty");
    assert!(
        !tui_out.status.success(),
        "non-TTY install tui should fail closed"
    );
}
