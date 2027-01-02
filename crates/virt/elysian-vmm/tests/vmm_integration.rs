//! Integration tests for `elysian-vmm` (`M46.5`, `DAB-1947`).

#![forbid(unsafe_code)]

use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};
use std::thread;

use elysian_vmm::backend::{
    VmmBackend, VmmConfig, VmmConfigError, is_allowed_pci_id, render_manifest,
};
use elysian_vmm::lifecycle::{MAX_AUTH_FAILURES, VmmPhase};
use elysian_vmm::machine::ElysianVmm;
use elysian_vmm::rpc::{MAX_RPC_LINE_BYTES, RpcAuthPolicy, RpcCommand, RpcError, RpcServer};
use elysian_vmm_faultblk::SECTOR_SIZE;
use elysian_vmm_nvme::BlockBackend;
use elysian_vmm_nvme::regs::MMIO_POISON_32;

const TEST_KEY: &str =
    "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA test@elysian";
const TOKEN_HEX: &str = "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20";
const WRONG_TOKEN_HEX: &str = "ff02030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20";

static COUNTER: AtomicU64 = AtomicU64::new(0);

fn scratch_dir(label: &str) -> PathBuf {
    let id = COUNTER.fetch_add(1, Ordering::Relaxed);
    let base = std::env::var_os("TMPDIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("/agents/elysian/host/tmp"));
    let dir = base.join(format!(
        "elysian-vmm-test-{label}-{}-{id}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("create scratch dir");
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).expect("chmod 0700 scratch dir");
    dir
}

fn send_rpc_line(sock: &std::path::Path, line: &str) -> String {
    let mut stream = UnixStream::connect(sock).expect("connect rpc socket");
    stream.write_all(line.as_bytes()).expect("write rpc line");
    stream.flush().expect("flush rpc line");
    let mut reader = BufReader::new(stream);
    let mut resp = String::new();
    reader.read_line(&mut resp).expect("read rpc response");
    resp
}

#[test]
fn config_denies_m28_6_pci_and_paths() {
    assert!(!is_allowed_pci_id("144d:a80a"));
    assert!(!is_allowed_pci_id("144D:A80C"));
    assert!(is_allowed_pci_id("10de:2684"));

    let mut cfg = VmmConfig::default();
    cfg.pci_ids.push("144d:a80a".to_string());
    assert_eq!(cfg.validate(), Err(VmmConfigError::DeniedPciId));

    cfg.pci_ids.clear();
    cfg.rpc_socket_path = "/tmp/escape.sock".to_string();
    assert_eq!(cfg.validate(), Err(VmmConfigError::InvalidRpcSocketPath));

    cfg.rpc_socket_path = "/run/elysian-subhost/vmm-rpc.sock".to_string();
    cfg.auth_token_file = Some("/etc/nixos/secret.token".to_string());
    assert_eq!(cfg.validate(), Err(VmmConfigError::InvalidPath));

    cfg.auth_token_file = Some("/run/elysian-subhost/rpc.token".to_string());
    cfg.ssh_port = Some(22);
    assert_eq!(cfg.validate(), Err(VmmConfigError::InvalidSshPort));

    cfg.ssh_port = Some(2222);
    cfg.memory_mib = 1024;
    assert_eq!(cfg.validate(), Err(VmmConfigError::MemoryTooSmall));

    cfg.memory_mib = 4096;
    cfg.disk_sectors = 0;
    assert_eq!(cfg.validate(), Err(VmmConfigError::ZeroDiskSectors));

    cfg.disk_sectors = 256;
    let manifest = render_manifest(&cfg).expect("render valid manifest");
    assert!(manifest.contains("\"backend\":\"elysian-vmm\""));
    assert!(manifest.contains("\"devices\":[\"nvme\",\"faultblk\",\"pflash\",\"serial\",\"swtpm\",\"seedfat\",\"usernet\",\"vhost-vsock\",\"isa-debug-exit\"]"));
    assert!(manifest.contains("\"auth_token_configured\":true"));
    assert_eq!(VmmBackend::parse("qemu"), Ok(VmmBackend::Qemu));
}

#[test]
fn rpc_server_roundtrip_poison_detach_power_cut_and_shutdown() {
    let dir = scratch_dir("rpc");
    let token_path = dir.join("rpc.token");
    fs::write(&token_path, format!("{TOKEN_HEX}\n")).expect("write token");
    fs::set_permissions(&token_path, fs::Permissions::from_mode(0o600)).expect("chmod 0600");

    let sock_path = dir.join("vmm.sock");
    let auth = RpcAuthPolicy::load_from_file(&token_path).expect("load token");
    let server = RpcServer::bind(&sock_path, auth, true).expect("bind rpc socket");
    let sock_mode = fs::symlink_metadata(&sock_path)
        .expect("sock meta")
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(sock_mode, 0o600);

    let cfg = VmmConfig::default();
    let mut vmm = ElysianVmm::new(cfg, 42, 4, Some(TEST_KEY)).expect("init vmm");
    assert!(vmm.seed().is_some());
    assert!(vmm.has_ssh_hostfwd(2222));

    let sock_client = sock_path.clone();
    let handle = thread::spawn(move || {
        let mut stream = UnixStream::connect(&sock_client).expect("connect");
        let mut reader = BufReader::new(stream.try_clone().expect("clone"));
        let mut ask = |cmd: &str| {
            stream
                .write_all(format!("{TOKEN_HEX} {cmd}\n").as_bytes())
                .expect("write");
            stream.flush().expect("flush");
            let mut out = String::new();
            reader.read_line(&mut out).expect("read");
            out
        };
        let r_ping = ask("PING");
        let r_status = ask("STATUS");
        let r_poison = ask("NVME_POISON");
        let r_clear = ask("NVME_CLEAR_POISON");
        let r_cut = ask("FAULT_POWER_CUT");
        let r_pull = ask("NVME_SURPRISE_PULL");
        let r_clear_after = ask("NVME_CLEAR_POISON");
        let r_unplug = ask("NVME_HOT_UNPLUG");
        let r_shutdown = ask("SHUTDOWN");
        (
            r_ping,
            r_status,
            r_poison,
            r_clear,
            r_cut,
            r_pull,
            r_clear_after,
            r_unplug,
            r_shutdown,
        )
    });

    server.serve_one(&mut vmm).expect("serve one");
    let (r_ping, r_status, r_poison, r_clear, r_cut, r_pull, r_clear_after, r_unplug, r_shutdown) =
        handle.join().expect("join client");

    assert!(r_ping.starts_with("OK PONG "));
    assert!(r_status.contains("phase=running") && r_status.contains("seed=1"));
    assert!(r_poison.starts_with("OK POISONED "));
    assert!(r_clear.starts_with("OK POISON_CLEARED "));
    assert_eq!(r_cut, "OK POWER_CUT_ROLLED_BACK\n");
    assert!(r_pull.starts_with("OK SURPRISE_PULLED "));
    assert_eq!(r_clear_after, "ERR DEVICE_DETACHED\n");
    assert!(r_unplug.starts_with("OK HOT_UNPLUGGED "));
    assert!(r_shutdown.starts_with("OK ALREADY_DETACHED "));

    assert_eq!(vmm.state().snapshot().phase, VmmPhase::Detached);
    assert!(vmm.state().snapshot().nvme_hot_unplugged);
    assert!(vmm.shutdown_requested());
    assert_eq!(vmm.nvme_read_mmio32(0x0), MMIO_POISON_32);

    drop(server);
    assert!(!sock_path.exists());
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn rpc_rejects_bad_perms_symlinks_oversized_lines_and_locks_out() {
    let dir = scratch_dir("sec");
    let token_path = dir.join("rpc.token");
    fs::write(&token_path, format!("{TOKEN_HEX}\n")).expect("write token");
    fs::set_permissions(&token_path, fs::Permissions::from_mode(0o644)).expect("chmod 0644");
    assert_eq!(
        RpcAuthPolicy::load_from_file(&token_path).unwrap_err(),
        RpcError::InsecureTokenPermissions
    );

    fs::set_permissions(&token_path, fs::Permissions::from_mode(0o600)).expect("chmod 0600");
    let link_path = dir.join("rpc.link");
    std::os::unix::fs::symlink(&token_path, &link_path).expect("symlink token");
    assert_eq!(
        RpcAuthPolicy::load_from_file(&link_path).unwrap_err(),
        RpcError::TokenFileInvalid
    );

    let sock_link = dir.join("sock.link");
    std::os::unix::fs::symlink(&token_path, &sock_link).expect("symlink sock");
    let auth = RpcAuthPolicy::load_from_file(&token_path).expect("load token");
    assert!(RpcServer::bind(&sock_link, auth.clone(), true).is_err());

    let world_dir = dir.join("world-readable");
    fs::create_dir(&world_dir).expect("mkdir world");
    fs::set_permissions(&world_dir, fs::Permissions::from_mode(0o755)).expect("chmod 0755");
    assert_eq!(
        RpcServer::bind(&world_dir.join("race.sock"), auth.clone(), true)
            .err()
            .expect("reject 0755 parent"),
        RpcError::InvalidSocketPath
    );

    let sock_path = dir.join("sec.sock");
    let server = RpcServer::bind(&sock_path, auth, true).expect("bind");
    let mut vmm = ElysianVmm::new(VmmConfig::default(), 7, 2, None).expect("init vmm");

    let huge = format!("{}\n", "A".repeat(MAX_RPC_LINE_BYTES + 32));
    let sock_huge = sock_path.clone();
    let h_huge = thread::spawn(move || send_rpc_line(&sock_huge, &huge));
    server.serve_one(&mut vmm).expect("serve huge");
    assert_eq!(h_huge.join().expect("join huge"), "ERR LINE_TOO_LONG\n");

    let sock_lock = sock_path.clone();
    let h_lock = thread::spawn(move || {
        let mut stream = UnixStream::connect(&sock_lock).expect("connect");
        let mut reader = BufReader::new(stream.try_clone().expect("clone"));
        let mut last = String::new();
        for _ in 0..=MAX_AUTH_FAILURES {
            stream
                .write_all(format!("{WRONG_TOKEN_HEX} PING\n").as_bytes())
                .expect("write bad");
            stream.flush().expect("flush");
            last.clear();
            reader.read_line(&mut last).expect("read");
        }
        stream
            .write_all(format!("{TOKEN_HEX} PING\n").as_bytes())
            .expect("write good after lock");
        stream.flush().expect("flush");
        let mut after = String::new();
        reader.read_line(&mut after).expect("read after lock");
        (last, after)
    });
    server.serve_one(&mut vmm).expect("serve lock");
    let (last, after) = h_lock.join().expect("join lock");
    assert_eq!(last, "ERR AUTH_LOCKED\n");
    assert_eq!(after, "ERR AUTH_LOCKED\n");
    assert!(vmm.state().snapshot().is_auth_locked());

    drop(server);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn cli_validate_and_print_manifest() {
    let bin = env!("CARGO_BIN_EXE_elysian-vmm");
    let out = Command::new(bin)
        .args([
            "--backend",
            "elysian-vmm",
            "--memory-mib",
            "4096",
            "--vcpus",
            "4",
            "--vsock-cid",
            "3",
            "--ssh-port",
            "2222",
            "--print-manifest",
        ])
        .output()
        .expect("run elysian-vmm");
    assert!(
        out.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("\"schema\":\"elysian-vmm/v1\""));

    let bad = Command::new(bin)
        .args(["--pci-id", "144d:a80c", "--validate-config"])
        .output()
        .expect("run elysian-vmm denied pci");
    assert!(!bad.status.success());

    let bad_seed = Command::new(bin)
        .args([
            "--run-rpc",
            "--auth-token-file",
            "/run/elysian-subhost/missing.token",
            "--seed-authorized-keys",
            "/etc/nixos/authorized_keys",
        ])
        .output()
        .expect("run elysian-vmm denied seed path");
    assert!(!bad_seed.status.success());
    assert!(!elysian_vmm::is_safe_abs_path("/ETC/NIXOS/secret.token"));
    assert!(!elysian_vmm::is_safe_abs_path("/VAR/LIB/SBCTL/key"));
}

struct CleanupDir(PathBuf);

impl Drop for CleanupDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[test]
fn device_wiring_manifest_and_flush_end_to_end() {
    let id = COUNTER.fetch_add(1, Ordering::Relaxed);
    let dir_path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join(format!("elysian-vmm-int-dev-{}-{id}", std::process::id()));
    let _ = fs::remove_dir_all(&dir_path);
    fs::create_dir_all(&dir_path).expect("mkdir device test dir");
    let _cleanup = CleanupDir(dir_path.clone());

    let disk_path = dir_path.join("disk.raw");
    let code_path = dir_path.join("code.fd");
    let vars_path = dir_path.join("vars.fd");
    let log_path = dir_path.join("serial.log");
    fs::write(&disk_path, vec![0x5Au8; SECTOR_SIZE * 4]).expect("write disk");
    fs::write(&code_path, vec![0xC3u8; 4096]).expect("write code");
    fs::write(&vars_path, vec![0u8; 4096]).expect("write vars");

    let mut cfg = VmmConfig::default();
    cfg.ssh_port = None;
    cfg.disk_path = Some(disk_path.to_str().expect("disk utf8").to_string());
    cfg.pflash_code_path = Some(code_path.to_str().expect("code utf8").to_string());
    cfg.pflash_vars_path = Some(vars_path.to_str().expect("vars utf8").to_string());
    cfg.serial_log_path = Some(log_path.to_str().expect("log utf8").to_string());
    cfg.vhost_vsock_enabled = true;
    cfg.debug_exit_port = 0x501;

    let manifest = render_manifest(&cfg).expect("render manifest");
    assert!(manifest.contains("\"disk_path\":\""));
    assert!(manifest.contains("\"pflash_code_path\":\""));
    assert!(manifest.contains("\"pflash_vars_path\":\""));
    assert!(manifest.contains("\"serial_log_path\":\""));
    assert!(manifest.contains("\"swtpm_socket_path\":null"));
    assert!(manifest.contains("\"vhost_vsock_enabled\":true"));
    assert!(manifest.contains("\"debug_exit_port\":1281"));

    let mut vmm = ElysianVmm::new(cfg, 13, 2, None).expect("init vmm with devices");
    assert_eq!(vmm.bind_usernet_bridge().expect("no ssh port"), None);
    assert!(vmm.usernet_bridge().is_none());
    assert!(vmm.swtpm().is_none());
    assert!(vmm.pflash_code().is_some());
    assert!(vmm.pflash_code_mut().expect("code mut").is_read_only());

    vmm.pflash_vars_mut()
        .expect("vars mut")
        .write_at(0, b"NV")
        .expect("write vars");
    let disk = vmm.file_disk_mut().expect("file disk mut");
    BlockBackend::discard(disk, 2, 1).expect("discard sector 2");
    assert_eq!(disk.discard_count(), 1);
    let mut sector = [0xFFu8; SECTOR_SIZE];
    BlockBackend::read_at(disk, 2, &mut sector).expect("read discarded sector");
    assert!(sector.iter().all(|&b| b == 0));

    vmm.serial_mut().write_tx(b"ready\n").expect("write tx");
    vmm.flush_devices().expect("flush devices");
    assert_eq!(fs::read(&log_path).expect("read serial log"), b"ready\n");

    let mut nv = [0u8; 2];
    vmm.pflash_vars()
        .expect("vars ref")
        .read_at(0, &mut nv)
        .expect("read vars");
    assert_eq!(&nv, b"NV");

    assert_eq!(vmm.debug_exit_mut().write_port(0x501, 0x10), Some(0x21));
    assert_eq!(vmm.debug_exit().latched_exit_code(), Some(0x21));

    let status = vmm.dispatch_rpc_command(RpcCommand::Status);
    assert!(status.ok);
    assert!(status.message.contains("file_disk=1"));
    assert!(status.message.contains("pflash=1"));
    assert!(status.message.contains("swtpm=0"));
    assert!(status.message.contains("usernet_bound=0"));
    assert!(status.message.contains("serial_dropped=0"));
    assert!(status.message.contains("vsock=1"));
    assert!(status.message.contains("debug_exit=0x501"));
    assert!(status.message.contains("debug_exit_code=33"));

    let bin = env!("CARGO_BIN_EXE_elysian-vmm");
    let ok_cli = Command::new(bin)
        .args([
            "--disk-image",
            disk_path.to_str().expect("disk utf8"),
            "--pflash-code",
            code_path.to_str().expect("code utf8"),
            "--pflash-vars",
            vars_path.to_str().expect("vars utf8"),
            "--serial-log",
            log_path.to_str().expect("log utf8"),
            "--vhost-vsock",
            "--debug-exit-port",
            "0x501",
            "--print-manifest",
        ])
        .output()
        .expect("run elysian-vmm device manifest");
    assert!(ok_cli.status.success());
    let out_str = String::from_utf8_lossy(&ok_cli.stdout);
    assert!(out_str.contains("\"vhost_vsock_enabled\":true"));
    assert!(out_str.contains("\"debug_exit_port\":1281"));

    for bad_args in [
        vec!["--disk-image", "/etc/nixos/disk.raw", "--validate-config"],
        vec!["--swtpm-socket", "/tmp/swtpm.sock", "--validate-config"],
        vec!["--debug-exit-port", "0", "--validate-config"],
        vec!["--fault-budget", "invalid", "--validate-config"],
    ] {
        let bad = Command::new(bin)
            .args(bad_args)
            .output()
            .expect("run elysian-vmm invalid device cli");
        assert!(!bad.status.success());
    }
    let ok_budget = Command::new(bin)
        .args(["--fault-budget", "0", "--validate-config"])
        .output()
        .expect("run elysian-vmm fault budget zero");
    assert!(ok_budget.status.success());
}
