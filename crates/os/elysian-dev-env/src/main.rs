//! CLI entrypoint for `elysian-dev-env` (`DAB-1846`, `M45.2`).

#![forbid(unsafe_code)]
#![warn(missing_docs)]

use std::env;
use std::fs;
use std::io::Write;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::Path;
use std::process::{Command, ExitCode, Stdio};

use elysian_dev_env::boot_update::{
    BootUpdateManifest, MAX_BOOT_IMAGE_BYTES, build_update_boot_cmd, sha256_hex,
    validate_boot_image_size, validate_boot_source_path,
};
use elysian_dev_env::commands::{
    ArgvSpec, build_agent_start_cmd, build_enroll_key_cmd, build_keygen_cmd,
    build_l1_update_cmd_with_reboot, build_l2_chaos_cmd, build_prune_known_hosts_cmd,
    build_remote_l1_update_cmd, build_reset_cmd, build_restart_cmd, build_ssh_add_cmd,
    build_ssh_cmd_with_mux, build_ssh_health_probe_cmd, default_kdf_rounds, parse_restart_args,
    validate_status_paths,
};
use elysian_dev_env::log_collector::{
    CollectorConfig, ColorMode, DEFAULT_LOG_DIR, DEFAULT_LOG_SOCKET, LogsQuery,
    M45_LOG_DEFAULT_MAX_BOOT_BYTES, M45_LOG_DEFAULT_MAX_BOOTS, M45_LOG_DEFAULT_MAX_TOTAL_BYTES,
    M45_LOG_DEFAULT_REPEAT_BURST, M45_LOG_DEFAULT_REPEAT_SUMMARY_SECS, run_collector,
    run_logs_query,
};
use elysian_dev_env::policy::{
    ChaosScenario, DEFAULT_DEV_KEY_NAME, DEFAULT_DEV_KNOWN_HOSTS_NAME, DEFAULT_RUNTIME_DIR,
    DEFAULT_SSH_CONTROL_PATTERN_NAME, DEFAULT_SSH_PORT, DEFAULT_SSH_USER, DEFAULT_STATE_DIR,
    M45_PRIVKEY_MODE, M45_PUBKEY_MODE, POLKIT_ACTION_ENROLL_KEY, POLKIT_ACTION_RESTART,
    POLKIT_ACTION_SUBHOST_MANAGE, POLKIT_ACTION_UPDATE_BOOT, PolicyError,
    SYSTEM_ENROLL_HELPER_LINK, SYSTEM_RESET_HELPER_LINK, SYSTEM_RESTART_HELPER_LINK,
    SYSTEM_UPDATE_BOOT_HELPER_LINK, default_agent_socket_path, is_valid_existing_keypair,
    select_askpass_mode, select_polkit_helper_path, validate_agent_socket_path,
    validate_control_dir_perms, validate_dev_key_path, validate_ed25519_public_key,
    validate_runtime_dir, validate_state_dir,
};

fn resolve_polkit_helper(
    action_id: &str,
    explicit: Option<&str>,
    env_name: &str,
    compile_default: Option<&str>,
    system_link: &str,
) -> Result<Option<String>, String> {
    let runtime_env = env::var(env_name)
        .ok()
        .or_else(|| compile_default.map(String::from));
    let canonical = fs::canonicalize(system_link)
        .ok()
        .and_then(|p| p.to_str().map(String::from));
    select_polkit_helper_path(
        action_id,
        explicit,
        runtime_env.as_deref(),
        canonical.as_deref(),
    )
    .map_err(policy_err)
}

fn current_uid() -> Option<u32> {
    let status = fs::read_to_string("/proc/self/status").ok()?;
    for line in status.lines() {
        if let Some(rest) = line.strip_prefix("Uid:") {
            return rest.split_whitespace().next()?.parse().ok();
        }
    }
    None
}

fn resolve_agent_sock(explicit: Option<String>) -> Result<Option<String>, String> {
    if let Some(sock) = explicit {
        validate_agent_socket_path(&sock).map_err(policy_err)?;
        return Ok(Some(sock));
    }
    let xdg = env::var("XDG_RUNTIME_DIR").ok();
    Ok(default_agent_socket_path(xdg.as_deref(), current_uid()))
}

fn ensure_agent_running(agent_sock: &str, dry_run: bool) -> Result<(), String> {
    if Path::new(agent_sock).exists() {
        return Ok(());
    }
    let spec = build_agent_start_cmd(agent_sock).map_err(policy_err)?;
    exec_spec(&spec, dry_run)
}

fn read_validated_pubkey(key_path: &str) -> Result<String, String> {
    let pub_path = format!("{key_path}.pub");
    let content = fs::read_to_string(&pub_path).map_err(|e| format!("read '{pub_path}': {e}"))?;
    let line = content.trim();
    if !validate_ed25519_public_key(line) {
        return Err(String::from(
            "public key failed strict ssh-ed25519 validation",
        ));
    }
    Ok(line.to_string())
}

fn enroll_public_key_polkit(
    key_path: &str,
    helper_path: &str,
    dry_run: bool,
) -> Result<(), String> {
    validate_dev_key_path(key_path).map_err(policy_err)?;
    let spec = build_enroll_key_cmd(helper_path).map_err(policy_err)?;
    if dry_run {
        println!(
            "dry-run: {} {} < {key_path}.pub",
            spec.program,
            spec.args.join(" ")
        );
        return Ok(());
    }
    let line = read_validated_pubkey(key_path)?;
    let mut cmd = Command::new(&spec.program);
    cmd.args(&spec.args);
    for (k, v) in &spec.env {
        cmd.env(k, v);
    }
    let mut child = cmd
        .stdin(Stdio::piped())
        .spawn()
        .map_err(|e| format!("failed to spawn '{}': {e}", spec.program))?;
    if let Some(mut stdin) = child.stdin.take() {
        writeln!(stdin, "{line}").map_err(|e| format!("write pubkey stdin: {e}"))?;
    }
    let status = child
        .wait()
        .map_err(|e| format!("wait '{}': {e}", spec.program))?;
    if status.success() {
        Ok(())
    } else {
        Err(format!("'{}' exited with status {status}", spec.program))
    }
}

fn resolve_mux_paths() -> (Option<String>, Option<String>) {
    let (Some(raw_dir), Some(uid)) = (env::var("XDG_RUNTIME_DIR").ok(), current_uid()) else {
        return (None, None);
    };
    let dir = raw_dir.trim_end_matches('/');
    if validate_runtime_dir(dir).is_err() {
        return (None, None);
    }
    let Ok(meta) = fs::symlink_metadata(dir) else {
        return (None, None);
    };
    let ft = meta.file_type();
    if !ft.is_dir()
        || !validate_control_dir_perms(meta.permissions().mode(), ft.is_symlink())
        || meta.uid() != uid
    {
        return (None, None);
    }
    let cp = format!("{dir}/{DEFAULT_SSH_CONTROL_PATTERN_NAME}");
    let kh = format!("{dir}/{DEFAULT_DEV_KNOWN_HOSTS_NAME}");
    let cp_opt = if validate_agent_socket_path(&cp).is_ok() {
        Some(cp)
    } else {
        None
    };
    let kh_opt = if elysian_dev_env::policy::is_safe_known_hosts_path(&kh) {
        Some(kh)
    } else {
        None
    };
    (cp_opt, kh_opt)
}

fn is_inside_l1() -> bool {
    fs::read_to_string("/etc/hostname")
        .map(|s| s.trim() == "elysian-subhost-l1")
        .unwrap_or(false)
}

fn default_key_path() -> String {
    let home = env::var("HOME").unwrap_or_else(|_| String::from("/nonexistent"));
    format!("{home}/.ssh/{DEFAULT_DEV_KEY_NAME}")
}

fn usage() {
    eprintln!(
        "usage: elysian-dev-env <subcommand> [options]\n\
         subcommands:\n\
           init [--key-path PATH] [--agent-sock SOCK] [--enroll-helper PATH] [--seed-dir DIR] [--dry-run]\n\
           keygen [--key-path PATH] [--comment TEXT] [--rounds N] [--dry-run]\n\
           ssh [--port PORT] [--user USER] [--key-path PATH] [--agent-sock SOCK] [--dry-run] [--] [COMMAND...]\n\
           reset [--helper PATH] [--refresh-base] [--dry-run]\n\
           restart [--helper PATH] [--dry-run]\n\
           status [--state-dir DIR] [--runtime-dir DIR] [--port PORT] [--user USER] [--key-path PATH]\n\
           logs [--log-dir DIR] [--tail N] [--all] [--follow|-f] [--boot SPEC] [--grep SUBSTR] [--color auto|always|never] [--raw-ansi] [--json] [--path]\n\
           log-collector [--socket PATH] [--log-dir DIR] [--max-boot-bytes N] [--max-total-bytes N] [--max-boots N] [--repeat-burst N] [--repeat-summary-secs N]\n\
           l1-update [--flake REF] [--dry-run] [--reboot] [--local] [--port PORT] [--user USER] [--key-path PATH]\n\
           update-l1 --kernel PATH --initrd PATH [--cmdline STR] [--efi PATH] [--helper PATH] [--no-restart] [--dry-run]\n\
           l2-chaos [--scenario NAME] [--target DIR] [--dry-run]"
    );
}

fn exec_spec(spec: &ArgvSpec, dry_run: bool) -> Result<(), String> {
    if dry_run {
        println!("dry-run: {} {}", spec.program, spec.args.join(" "));
        return Ok(());
    }
    let mut cmd = Command::new(&spec.program);
    cmd.args(&spec.args);
    for (k, v) in &spec.env {
        cmd.env(k, v);
    }
    let status = cmd
        .status()
        .map_err(|e| format!("failed to exec '{}': {e}", spec.program))?;
    if status.success() {
        Ok(())
    } else {
        Err(format!("'{}' exited with status {status}", spec.program))
    }
}

fn policy_err(err: PolicyError) -> String {
    format!("policy violation: {err:?}")
}

fn stage_public_key(key_path: &str, seed_dir: &str, dry_run: bool) -> Result<(), String> {
    validate_dev_key_path(key_path).map_err(policy_err)?;
    validate_state_dir(seed_dir).map_err(policy_err)?;
    let pub_path = format!("{key_path}.pub");
    if dry_run {
        println!("dry-run: stage {pub_path} -> {seed_dir}/authorized_keys");
        return Ok(());
    }
    let content = fs::read_to_string(&pub_path).map_err(|e| format!("read '{pub_path}': {e}"))?;
    let line = content.trim();
    if !validate_ed25519_public_key(line) {
        return Err(String::from(
            "public key failed strict ssh-ed25519 validation",
        ));
    }
    let priv_mode = fs::metadata(key_path)
        .map_err(|e| format!("stat '{key_path}': {e}"))?
        .permissions()
        .mode()
        & 0o777;
    let pub_mode = fs::metadata(&pub_path)
        .map_err(|e| format!("stat '{pub_path}': {e}"))?
        .permissions()
        .mode()
        & 0o777;
    if priv_mode != M45_PRIVKEY_MODE || pub_mode != M45_PUBKEY_MODE {
        return Err(format!(
            "unexpected key modes (priv={priv_mode:o}, pub={pub_mode:o}; expected 600/644)"
        ));
    }
    fs::create_dir_all(seed_dir).map_err(|e| format!("mkdir '{seed_dir}': {e}"))?;
    let auth_keys = Path::new(seed_dir).join("authorized_keys");
    fs::write(&auth_keys, format!("{line}\n"))
        .map_err(|e| format!("write '{}': {e}", auth_keys.display()))?;
    fs::set_permissions(&auth_keys, fs::Permissions::from_mode(0o640))
        .map_err(|e| format!("chmod '{}': {e}", auth_keys.display()))?;
    Ok(())
}

fn next_arg(args: &[String], i: &mut usize, flag: &str) -> Result<String, String> {
    *i += 1;
    args.get(*i)
        .cloned()
        .ok_or_else(|| format!("missing value for {flag}"))
}

fn run(args: &[String]) -> Result<(), String> {
    let sub = args.first().map(String::as_str).unwrap_or("--help");
    let rest = if args.is_empty() { &[] } else { &args[1..] };
    match sub {
        "keygen" | "init" => {
            let mut key_path = default_key_path();
            let mut comment = String::from("elysian-dev");
            let mut seed_dir = format!("{DEFAULT_RUNTIME_DIR}/seed");
            let mut agent_sock_arg: Option<String> = None;
            let mut enroll_helper_arg: Option<String> = None;
            let mut explicit_seed = false;
            let mut rounds = default_kdf_rounds();
            let mut dry_run = false;
            let mut i = 0;
            while i < rest.len() {
                match rest[i].as_str() {
                    "--key-path" => key_path = next_arg(rest, &mut i, "--key-path")?,
                    "--comment" => comment = next_arg(rest, &mut i, "--comment")?,
                    "--seed-dir" => {
                        seed_dir = next_arg(rest, &mut i, "--seed-dir")?;
                        explicit_seed = true;
                    }
                    "--agent-sock" => {
                        agent_sock_arg = Some(next_arg(rest, &mut i, "--agent-sock")?)
                    }
                    "--enroll-helper" => {
                        enroll_helper_arg = Some(next_arg(rest, &mut i, "--enroll-helper")?)
                    }
                    "--rounds" => {
                        let raw = next_arg(rest, &mut i, "--rounds")?;
                        rounds = raw.parse().map_err(|_| format!("invalid rounds: {raw}"))?;
                    }
                    "--dry-run" => dry_run = true,
                    other => return Err(format!("unknown flag: {other}")),
                }
                i += 1;
            }
            let pub_path = format!("{key_path}.pub");
            let priv_exists = Path::new(&key_path).exists();
            let pub_exists = Path::new(&pub_path).exists();
            let skip_keygen = if sub == "init" && priv_exists && pub_exists {
                let priv_mode = fs::metadata(&key_path)
                    .map_err(|e| format!("stat '{key_path}': {e}"))?
                    .permissions()
                    .mode()
                    & 0o777;
                let pub_mode = fs::metadata(&pub_path)
                    .map_err(|e| format!("stat '{pub_path}': {e}"))?
                    .permissions()
                    .mode()
                    & 0o777;
                if !is_valid_existing_keypair(priv_exists, pub_exists, priv_mode, pub_mode) {
                    return Err(format!(
                        "existing keypair has unsafe modes (priv={priv_mode:o}, pub={pub_mode:o}; expected 600/644)"
                    ));
                }
                println!("reusing existing keypair: {key_path}");
                true
            } else {
                false
            };
            if !skip_keygen {
                let spec = build_keygen_cmd(&key_path, &comment, rounds).map_err(policy_err)?;
                exec_spec(&spec, dry_run)?;
            }
            if sub == "init" {
                let agent_sock = resolve_agent_sock(agent_sock_arg)?;
                if let Some(ref sock) = agent_sock {
                    ensure_agent_running(sock, dry_run)?;
                }
                let has_display =
                    env::var_os("DISPLAY").is_some() || env::var_os("WAYLAND_DISPLAY").is_some();
                let askpass_env = env::var("SSH_ASKPASS").ok();
                let _mode = select_askpass_mode(has_display, askpass_env.is_some());
                let add_spec =
                    build_ssh_add_cmd(&key_path, askpass_env.as_deref(), agent_sock.as_deref())
                        .map_err(policy_err)?;
                exec_spec(&add_spec, dry_run)?;
                let enroll_helper = if explicit_seed {
                    None
                } else {
                    resolve_polkit_helper(
                        POLKIT_ACTION_ENROLL_KEY,
                        enroll_helper_arg.as_deref(),
                        "ELYSIAN_SUBHOST_ENROLL_HELPER",
                        option_env!("ELYSIAN_SUBHOST_ENROLL_HELPER"),
                        SYSTEM_ENROLL_HELPER_LINK,
                    )?
                };
                if let Some(ref helper) = enroll_helper {
                    enroll_public_key_polkit(&key_path, helper, dry_run)?;
                } else if explicit_seed || dry_run {
                    stage_public_key(&key_path, &seed_dir, dry_run)?;
                } else {
                    stage_public_key(&key_path, &seed_dir, dry_run).map_err(|e| {
                        format!(
                            "{e} (hint: set ELYSIAN_SUBHOST_ENROLL_HELPER or pass --enroll-helper /nix/store/.../elysian-subhost-enroll-key)"
                        )
                    })?;
                }
            }
            Ok(())
        }
        "ssh" => {
            let mut port = DEFAULT_SSH_PORT;
            let mut user = String::from(DEFAULT_SSH_USER);
            let mut key_path = default_key_path();
            let mut agent_sock_arg: Option<String> = None;
            let mut dry_run = false;
            let mut extra = Vec::new();
            let mut i = 0;
            while i < rest.len() {
                match rest[i].as_str() {
                    "--port" => {
                        let raw = next_arg(rest, &mut i, "--port")?;
                        port = raw.parse().map_err(|_| format!("invalid port: {raw}"))?;
                    }
                    "--user" => user = next_arg(rest, &mut i, "--user")?,
                    "--key-path" => key_path = next_arg(rest, &mut i, "--key-path")?,
                    "--agent-sock" => {
                        agent_sock_arg = Some(next_arg(rest, &mut i, "--agent-sock")?)
                    }
                    "--dry-run" => dry_run = true,
                    "--" => {
                        extra.extend(rest[i + 1..].iter().cloned());
                        break;
                    }
                    other if !other.starts_with('-') => {
                        extra.extend(rest[i..].iter().cloned());
                        break;
                    }
                    other => return Err(format!("unknown flag: {other}")),
                }
                i += 1;
            }
            let agent_sock = resolve_agent_sock(agent_sock_arg)?;
            let (control_path, known_hosts) = resolve_mux_paths();
            let spec = build_ssh_cmd_with_mux(
                port,
                &user,
                &key_path,
                agent_sock.as_deref(),
                control_path.as_deref(),
                known_hosts.as_deref(),
                &extra,
            )
            .map_err(policy_err)?;
            exec_spec(&spec, dry_run)
        }
        "reset" => {
            let mut helper_arg: Option<String> = None;
            let mut refresh_base = false;
            let mut dry_run = false;
            let mut i = 0;
            while i < rest.len() {
                match rest[i].as_str() {
                    "--helper" => helper_arg = Some(next_arg(rest, &mut i, "--helper")?),
                    "--refresh-base" => refresh_base = true,
                    "--dry-run" => dry_run = true,
                    other => return Err(format!("unknown flag: {other}")),
                }
                i += 1;
            }
            let helper_path = resolve_polkit_helper(
                POLKIT_ACTION_SUBHOST_MANAGE,
                helper_arg.as_deref(),
                "ELYSIAN_SUBHOST_RESET_HELPER",
                option_env!("ELYSIAN_SUBHOST_RESET_HELPER"),
                SYSTEM_RESET_HELPER_LINK,
            )?
            .ok_or_else(|| {
                String::from(
                    "reset could not locate pinned /nix/store/.../elysian-subhost-reset (set ELYSIAN_SUBHOST_RESET_HELPER or pass --helper)",
                )
            })?;
            let spec = build_reset_cmd(POLKIT_ACTION_SUBHOST_MANAGE, &helper_path, refresh_base)
                .map_err(policy_err)?;
            exec_spec(&spec, dry_run)?;
            if refresh_base {
                let (_cp, known_hosts) = resolve_mux_paths();
                if let Some(ref kh) = known_hosts
                    && let Ok(meta) = fs::symlink_metadata(kh)
                    && meta.file_type().is_file()
                    && !meta.file_type().is_symlink()
                {
                    let prune =
                        build_prune_known_hosts_cmd(DEFAULT_SSH_PORT, kh).map_err(policy_err)?;
                    let _ = exec_spec(&prune, dry_run);
                }
            }
            Ok(())
        }
        "restart" => {
            let opts = parse_restart_args(rest)?;
            let helper_path = resolve_polkit_helper(
                POLKIT_ACTION_RESTART,
                opts.helper.as_deref(),
                "ELYSIAN_SUBHOST_RESTART_HELPER",
                option_env!("ELYSIAN_SUBHOST_RESTART_HELPER"),
                SYSTEM_RESTART_HELPER_LINK,
            )?
            .ok_or_else(|| {
                String::from(
                    "restart could not locate pinned /nix/store/.../elysian-subhost-restart (set ELYSIAN_SUBHOST_RESTART_HELPER or pass --helper)",
                )
            })?;
            let spec =
                build_restart_cmd(POLKIT_ACTION_RESTART, &helper_path).map_err(policy_err)?;
            exec_spec(&spec, opts.dry_run)
        }
        "status" => {
            let mut state_dir = String::from(DEFAULT_STATE_DIR);
            let mut runtime_dir = String::from(DEFAULT_RUNTIME_DIR);
            let mut port = DEFAULT_SSH_PORT;
            let mut user = String::from(DEFAULT_SSH_USER);
            let mut key_path = default_key_path();
            let mut i = 0;
            while i < rest.len() {
                match rest[i].as_str() {
                    "--state-dir" => state_dir = next_arg(rest, &mut i, "--state-dir")?,
                    "--runtime-dir" => runtime_dir = next_arg(rest, &mut i, "--runtime-dir")?,
                    "--port" => {
                        let raw = next_arg(rest, &mut i, "--port")?;
                        port = raw.parse().map_err(|_| format!("invalid port: {raw}"))?;
                    }
                    "--user" => user = next_arg(rest, &mut i, "--user")?,
                    "--key-path" => key_path = next_arg(rest, &mut i, "--key-path")?,
                    other => return Err(format!("unknown flag: {other}")),
                }
                i += 1;
            }
            validate_status_paths(&state_dir, &runtime_dir).map_err(policy_err)?;
            let state_exists = Path::new(&state_dir).exists();
            let qmp_exists = Path::new(&runtime_dir).join("qmp.sock").exists();
            let seed_exists = Path::new(&runtime_dir)
                .join("seed/authorized_keys")
                .exists();
            let (cp, kh) = resolve_mux_paths();
            let agent_sock = resolve_agent_sock(None).ok().flatten();
            let ssh_ok = build_ssh_health_probe_cmd(
                port,
                &user,
                &key_path,
                agent_sock.as_deref(),
                cp.as_deref(),
                kh.as_deref(),
            )
            .ok()
            .is_some_and(|spec| {
                let mut cmd = Command::new(&spec.program);
                cmd.args(&spec.args)
                    .stdout(Stdio::null())
                    .stderr(Stdio::null());
                for (k, v) in &spec.env {
                    cmd.env(k, v);
                }
                cmd.status().is_ok_and(|s| s.success())
            });
            println!(
                "state_dir={state_dir} exists={state_exists}\n\
                 runtime_dir={runtime_dir} qmp_sock={qmp_exists} seed_keys={seed_exists}\n\
                 ssh_port={port} ssh_ok={ssh_ok}"
            );
            Ok(())
        }
        "log-collector" => {
            let mut cfg = CollectorConfig {
                socket_path: String::from(DEFAULT_LOG_SOCKET),
                log_dir: String::from(DEFAULT_LOG_DIR),
                max_boot_bytes: M45_LOG_DEFAULT_MAX_BOOT_BYTES,
                max_total_bytes: M45_LOG_DEFAULT_MAX_TOTAL_BYTES,
                max_boots: M45_LOG_DEFAULT_MAX_BOOTS,
                repeat_burst: M45_LOG_DEFAULT_REPEAT_BURST,
                repeat_summary_secs: M45_LOG_DEFAULT_REPEAT_SUMMARY_SECS,
            };
            let mut i = 0;
            while i < rest.len() {
                match rest[i].as_str() {
                    "--socket" => cfg.socket_path = next_arg(rest, &mut i, "--socket")?,
                    "--log-dir" => cfg.log_dir = next_arg(rest, &mut i, "--log-dir")?,
                    "--max-boot-bytes" => {
                        let raw = next_arg(rest, &mut i, "--max-boot-bytes")?;
                        cfg.max_boot_bytes = raw
                            .parse()
                            .map_err(|_| format!("invalid max-boot-bytes: {raw}"))?;
                    }
                    "--max-total-bytes" => {
                        let raw = next_arg(rest, &mut i, "--max-total-bytes")?;
                        cfg.max_total_bytes = raw
                            .parse()
                            .map_err(|_| format!("invalid max-total-bytes: {raw}"))?;
                    }
                    "--max-boots" => {
                        let raw = next_arg(rest, &mut i, "--max-boots")?;
                        cfg.max_boots = raw
                            .parse()
                            .map_err(|_| format!("invalid max-boots: {raw}"))?;
                    }
                    "--repeat-burst" => {
                        let raw = next_arg(rest, &mut i, "--repeat-burst")?;
                        cfg.repeat_burst = raw
                            .parse()
                            .map_err(|_| format!("invalid repeat-burst: {raw}"))?;
                    }
                    "--repeat-summary-secs" => {
                        let raw = next_arg(rest, &mut i, "--repeat-summary-secs")?;
                        cfg.repeat_summary_secs = raw
                            .parse()
                            .map_err(|_| format!("invalid repeat-summary-secs: {raw}"))?;
                    }
                    other => return Err(format!("unknown flag: {other}")),
                }
                i += 1;
            }
            run_collector(&cfg)
        }
        "logs" => {
            let mut query = LogsQuery {
                log_dir: String::from(DEFAULT_LOG_DIR),
                tail: 200,
                show_all: false,
                follow: false,
                boot: String::from("latest"),
                grep: None,
                json: false,
                print_path: false,
                color: ColorMode::Auto,
                raw_ansi: false,
            };
            let mut i = 0;
            while i < rest.len() {
                match rest[i].as_str() {
                    "--log-dir" => query.log_dir = next_arg(rest, &mut i, "--log-dir")?,
                    "--tail" => {
                        let raw = next_arg(rest, &mut i, "--tail")?;
                        query.tail = raw.parse().map_err(|_| format!("invalid tail: {raw}"))?;
                    }
                    "--all" => query.show_all = true,
                    "--follow" | "-f" => query.follow = true,
                    "--boot" => query.boot = next_arg(rest, &mut i, "--boot")?,
                    "--grep" => query.grep = Some(next_arg(rest, &mut i, "--grep")?),
                    "--color" => {
                        let raw = next_arg(rest, &mut i, "--color")?;
                        query.color = ColorMode::parse(&raw)?;
                    }
                    "--raw-ansi" => query.raw_ansi = true,
                    "--json" => query.json = true,
                    "--path" => query.print_path = true,
                    other => return Err(format!("unknown flag: {other}")),
                }
                i += 1;
            }
            run_logs_query(&query)
        }
        "update-l1" => {
            let mut kernel: Option<String> = None;
            let mut initrd: Option<String> = None;
            let mut cmdline: Option<String> = None;
            let mut efi: Option<String> = None;
            let mut helper_arg: Option<String> = None;
            let mut restart = true;
            let mut dry_run = false;
            let mut i = 0;
            while i < rest.len() {
                match rest[i].as_str() {
                    "--kernel" => kernel = Some(next_arg(rest, &mut i, "--kernel")?),
                    "--initrd" => initrd = Some(next_arg(rest, &mut i, "--initrd")?),
                    "--cmdline" => cmdline = Some(next_arg(rest, &mut i, "--cmdline")?),
                    "--efi" => efi = Some(next_arg(rest, &mut i, "--efi")?),
                    "--helper" => helper_arg = Some(next_arg(rest, &mut i, "--helper")?),
                    "--no-restart" => restart = false,
                    "--dry-run" => dry_run = true,
                    other => return Err(format!("unknown flag: {other}")),
                }
                i += 1;
            }
            let kernel_path =
                kernel.ok_or_else(|| String::from("missing required --kernel PATH"))?;
            let initrd_path =
                initrd.ok_or_else(|| String::from("missing required --initrd PATH"))?;
            let read_boot_artifact = |label: &str, path: &str| -> Result<(String, u64), String> {
                validate_boot_source_path(path)
                    .map_err(|e| format!("invalid --{label} path: {e:?}"))?;
                if dry_run && !Path::new(path).exists() {
                    return Ok((sha256_hex(format!("dry-run-{label}").as_bytes()), 1u64));
                }
                let meta = fs::symlink_metadata(path)
                    .map_err(|e| format!("stat {label} '{path}': {e}"))?;
                if meta.file_type().is_symlink() || !meta.file_type().is_file() {
                    return Err(format!(
                        "{label} '{path}' must be a regular non-symlink file"
                    ));
                }
                let len = meta.len();
                validate_boot_image_size(len).map_err(|_| {
                    format!(
                        "{label} '{path}' size {len} out of bounds (1..={MAX_BOOT_IMAGE_BYTES})"
                    )
                })?;
                let data = fs::read(path).map_err(|e| format!("read {label} '{path}': {e}"))?;
                if data.len() as u64 != len {
                    return Err(format!("{label} '{path}' size changed during read"));
                }
                Ok((sha256_hex(&data), len))
            };
            let (kernel_sha256, kernel_bytes) = read_boot_artifact("kernel", &kernel_path)?;
            let (initrd_sha256, initrd_bytes) = read_boot_artifact("initrd", &initrd_path)?;
            let (efi_sha256, efi_bytes) = if let Some(ref efi_path) = efi {
                let (sha, len) = read_boot_artifact("efi", efi_path)?;
                (Some(sha), Some(len))
            } else {
                (None, None)
            };
            let helper = resolve_polkit_helper(
                POLKIT_ACTION_UPDATE_BOOT,
                helper_arg.as_deref(),
                "ELYSIAN_SUBHOST_UPDATE_BOOT_HELPER",
                option_env!("ELYSIAN_SUBHOST_UPDATE_BOOT_HELPER"),
                SYSTEM_UPDATE_BOOT_HELPER_LINK,
            )?
            .ok_or_else(|| {
                String::from(
                    "unable to resolve elysian-subhost-update-boot helper (pass --helper /nix/store/.../elysian-subhost-update-boot)",
                )
            })?;
            let manifest = BootUpdateManifest {
                kernel_path,
                kernel_sha256,
                kernel_bytes,
                initrd_path,
                initrd_sha256,
                initrd_bytes,
                cmdline,
                efi_path: efi,
                efi_sha256,
                efi_bytes,
                restart,
            };
            let spec = build_update_boot_cmd(&helper, &manifest)
                .map_err(|e| format!("boot update validation failed: {e:?}"))?;
            exec_spec(&spec, dry_run)
        }
        "l1-update" => {
            let mut flake = String::from("path:.#subhost-l1");
            let mut dry_run = false;
            let mut reboot = false;
            let mut force_local = false;
            let mut port = DEFAULT_SSH_PORT;
            let mut user = String::from(DEFAULT_SSH_USER);
            let mut key_path = default_key_path();
            let mut i = 0;
            while i < rest.len() {
                match rest[i].as_str() {
                    "--flake" => flake = next_arg(rest, &mut i, "--flake")?,
                    "--dry-run" => dry_run = true,
                    "--reboot" => reboot = true,
                    "--local" => force_local = true,
                    "--port" => {
                        let raw = next_arg(rest, &mut i, "--port")?;
                        port = raw.parse().map_err(|_| format!("invalid port: {raw}"))?;
                    }
                    "--user" => user = next_arg(rest, &mut i, "--user")?,
                    "--key-path" => key_path = next_arg(rest, &mut i, "--key-path")?,
                    other => return Err(format!("unknown flag: {other}")),
                }
                i += 1;
            }
            let spec = if force_local || is_inside_l1() {
                build_l1_update_cmd_with_reboot(&flake, dry_run, reboot).map_err(policy_err)?
            } else {
                let agent_sock = resolve_agent_sock(None)?;
                let (cp, kh) = resolve_mux_paths();
                build_remote_l1_update_cmd(
                    port,
                    &user,
                    &key_path,
                    agent_sock.as_deref(),
                    cp.as_deref(),
                    kh.as_deref(),
                    &flake,
                    dry_run,
                    reboot,
                )
                .map_err(policy_err)?
            };
            exec_spec(&spec, dry_run)
        }
        "l2-chaos" => {
            let mut scenario = String::from("power-loss");
            let mut target = format!("{DEFAULT_STATE_DIR}/chaos");
            let mut dry_run = false;
            let mut i = 0;
            while i < rest.len() {
                match rest[i].as_str() {
                    "--scenario" => scenario = next_arg(rest, &mut i, "--scenario")?,
                    "--target" => target = next_arg(rest, &mut i, "--target")?,
                    "--dry-run" => dry_run = true,
                    other => return Err(format!("unknown flag: {other}")),
                }
                i += 1;
            }
            let parsed = ChaosScenario::parse(&scenario).map_err(policy_err)?;
            let spec = build_l2_chaos_cmd(parsed, &target, dry_run).map_err(policy_err)?;
            exec_spec(&spec, dry_run)
        }
        "--help" | "-h" | "help" => {
            usage();
            Ok(())
        }
        other => Err(format!("unknown subcommand: {other}")),
    }
}

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    match run(&args) {
        Ok(()) => ExitCode::SUCCESS,
        Err(msg) => {
            eprintln!("elysian-dev-env: {msg}");
            ExitCode::FAILURE
        }
    }
}
