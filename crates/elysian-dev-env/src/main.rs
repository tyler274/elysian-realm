//! CLI entrypoint for `elysian-dev-env` (`DAB-1846`, `M45.2`).

#![forbid(unsafe_code)]
#![warn(missing_docs)]

use std::env;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::process::{Command, ExitCode};

use elysian_dev_env::commands::{
    ArgvSpec, build_keygen_cmd, build_l1_update_cmd, build_l2_chaos_cmd, build_reset_cmd,
    build_ssh_add_cmd, build_ssh_cmd, default_kdf_rounds, validate_status_paths,
};
use elysian_dev_env::policy::{
    ChaosScenario, DEFAULT_DEV_KEY_NAME, DEFAULT_RUNTIME_DIR, DEFAULT_SSH_PORT, DEFAULT_SSH_USER,
    DEFAULT_STATE_DIR, M45_PRIVKEY_MODE, M45_PUBKEY_MODE, POLKIT_ACTION_SUBHOST_MANAGE,
    PolicyError, select_askpass_mode, validate_dev_key_path, validate_ed25519_public_key,
    validate_state_dir,
};

fn default_key_path() -> String {
    let home = env::var("HOME").unwrap_or_else(|_| String::from("/nonexistent"));
    format!("{home}/.ssh/{DEFAULT_DEV_KEY_NAME}")
}

fn usage() {
    eprintln!(
        "usage: elysian-dev-env <subcommand> [options]\n\
         subcommands:\n\
           init [--key-path PATH] [--seed-dir DIR] [--dry-run]\n\
           keygen [--key-path PATH] [--comment TEXT] [--rounds N] [--dry-run]\n\
           ssh [--port PORT] [--user USER] [--key-path PATH] [--dry-run] [-- ARGS...]\n\
           reset [--helper PATH] [--refresh-base] [--dry-run]\n\
           status [--state-dir DIR] [--runtime-dir DIR]\n\
           l1-update [--flake REF] [--dry-run]\n\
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
            let mut rounds = default_kdf_rounds();
            let mut dry_run = false;
            let mut i = 0;
            while i < rest.len() {
                match rest[i].as_str() {
                    "--key-path" => key_path = next_arg(rest, &mut i, "--key-path")?,
                    "--comment" => comment = next_arg(rest, &mut i, "--comment")?,
                    "--seed-dir" => seed_dir = next_arg(rest, &mut i, "--seed-dir")?,
                    "--rounds" => {
                        let raw = next_arg(rest, &mut i, "--rounds")?;
                        rounds = raw.parse().map_err(|_| format!("invalid rounds: {raw}"))?;
                    }
                    "--dry-run" => dry_run = true,
                    other => return Err(format!("unknown flag: {other}")),
                }
                i += 1;
            }
            if !Path::new(&key_path).exists() || sub == "keygen" {
                let spec = build_keygen_cmd(&key_path, &comment, rounds).map_err(policy_err)?;
                exec_spec(&spec, dry_run)?;
            }
            if sub == "init" {
                let has_display =
                    env::var_os("DISPLAY").is_some() || env::var_os("WAYLAND_DISPLAY").is_some();
                let askpass_env = env::var("SSH_ASKPASS").ok();
                let _mode = select_askpass_mode(has_display, askpass_env.is_some());
                let add_spec =
                    build_ssh_add_cmd(&key_path, askpass_env.as_deref()).map_err(policy_err)?;
                exec_spec(&add_spec, dry_run)?;
                stage_public_key(&key_path, &seed_dir, dry_run)?;
            }
            Ok(())
        }
        "ssh" => {
            let mut port = DEFAULT_SSH_PORT;
            let mut user = String::from(DEFAULT_SSH_USER);
            let mut key_path = default_key_path();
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
                    "--dry-run" => dry_run = true,
                    "--" => {
                        extra.extend(rest[i + 1..].iter().cloned());
                        break;
                    }
                    other => return Err(format!("unknown flag: {other}")),
                }
                i += 1;
            }
            let spec = build_ssh_cmd(port, &user, &key_path, &extra).map_err(policy_err)?;
            exec_spec(&spec, dry_run)
        }
        "reset" => {
            let mut helper = option_env!("ELYSIAN_SUBHOST_RESET_HELPER").map(String::from);
            let mut refresh_base = false;
            let mut dry_run = false;
            let mut i = 0;
            while i < rest.len() {
                match rest[i].as_str() {
                    "--helper" => helper = Some(next_arg(rest, &mut i, "--helper")?),
                    "--refresh-base" => refresh_base = true,
                    "--dry-run" => dry_run = true,
                    other => return Err(format!("unknown flag: {other}")),
                }
                i += 1;
            }
            let helper_path = helper.ok_or_else(|| {
                String::from("reset requires --helper /nix/store/.../elysian-subhost-reset")
            })?;
            let spec = build_reset_cmd(POLKIT_ACTION_SUBHOST_MANAGE, &helper_path, refresh_base)
                .map_err(policy_err)?;
            exec_spec(&spec, dry_run)
        }
        "status" => {
            let mut state_dir = String::from(DEFAULT_STATE_DIR);
            let mut runtime_dir = String::from(DEFAULT_RUNTIME_DIR);
            let mut i = 0;
            while i < rest.len() {
                match rest[i].as_str() {
                    "--state-dir" => state_dir = next_arg(rest, &mut i, "--state-dir")?,
                    "--runtime-dir" => runtime_dir = next_arg(rest, &mut i, "--runtime-dir")?,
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
            println!(
                "state_dir={state_dir} exists={state_exists}\n\
                 runtime_dir={runtime_dir} qmp_sock={qmp_exists} seed_keys={seed_exists}"
            );
            Ok(())
        }
        "l1-update" => {
            let mut flake = String::from("path:.#subhost-l1");
            let mut dry_run = false;
            let mut i = 0;
            while i < rest.len() {
                match rest[i].as_str() {
                    "--flake" => flake = next_arg(rest, &mut i, "--flake")?,
                    "--dry-run" => dry_run = true,
                    other => return Err(format!("unknown flag: {other}")),
                }
                i += 1;
            }
            let spec = build_l1_update_cmd(&flake, dry_run).map_err(policy_err)?;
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
