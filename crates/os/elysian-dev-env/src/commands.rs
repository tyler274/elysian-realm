//! Pure-safe argv-only command builders for `elysian-dev-env`.
//!
//! No function in this module invokes a shell or constructs shell command
//! strings; every external invocation is represented as an explicit
//! `(program, args, env)` specification validated against [`crate::policy`].

use crate::policy::{
    ChaosScenario, M45_MIN_KDF_ROUNDS, POLKIT_ACTION_ENROLL_KEY, PolicyError,
    SSH_CONTROL_PERSIST_SECS, is_safe_known_hosts_path, validate_agent_socket_path,
    validate_chaos_target, validate_dev_key_path, validate_flake_ref, validate_kdf_rounds,
    validate_key_comment, validate_polkit_rule, validate_runtime_dir, validate_ssh_port,
    validate_state_dir, validate_username,
};

/// Validated argv-only command specification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ArgvSpec {
    /// Executable name or pinned `/nix/store/...` path.
    pub program: String,
    /// Explicit argument list passed directly to `execve`.
    pub args: Vec<String>,
    /// Explicit environment variable overrides.
    pub env: Vec<(String, String)>,
}

/// Builds the `ssh-keygen` command for a passphrase-encrypted ED25519 key.
///
/// The passphrase is never placed on argv; OpenSSH prompts interactively (or
/// via `SSH_ASKPASS` with `SSH_ASKPASS_REQUIRE=prefer`).
pub fn build_keygen_cmd(
    key_path: &str,
    comment: &str,
    kdf_rounds: u32,
) -> Result<ArgvSpec, PolicyError> {
    validate_dev_key_path(key_path)?;
    validate_key_comment(comment)?;
    validate_kdf_rounds(kdf_rounds)?;
    Ok(ArgvSpec {
        program: String::from("ssh-keygen"),
        args: vec![
            String::from("-t"),
            String::from("ed25519"),
            String::from("-a"),
            kdf_rounds.to_string(),
            String::from("-f"),
            key_path.to_string(),
            String::from("-C"),
            comment.to_string(),
        ],
        env: vec![(String::from("SSH_ASKPASS_REQUIRE"), String::from("prefer"))],
    })
}

/// Builds the `ssh-agent` startup command bound to a dedicated writable socket.
pub fn build_agent_start_cmd(agent_sock: &str) -> Result<ArgvSpec, PolicyError> {
    validate_agent_socket_path(agent_sock)?;
    Ok(ArgvSpec {
        program: String::from("ssh-agent"),
        args: vec![String::from("-a"), agent_sock.to_string()],
        env: Vec::new(),
    })
}

/// Builds the `ssh-add` command to unlock the developer key into the dedicated agent.
pub fn build_ssh_add_cmd(
    key_path: &str,
    askpass_bin: Option<&str>,
    agent_sock: Option<&str>,
) -> Result<ArgvSpec, PolicyError> {
    validate_dev_key_path(key_path)?;
    let mut env = vec![(String::from("SSH_ASKPASS_REQUIRE"), String::from("prefer"))];
    if let Some(sock) = agent_sock {
        validate_agent_socket_path(sock)?;
        env.push((String::from("SSH_AUTH_SOCK"), sock.to_string()));
    }
    if let Some(bin) = askpass_bin {
        validate_polkit_rule("moe.dabney.elysian.subhost.askpass", bin)?;
        env.push((String::from("SSH_ASKPASS"), bin.to_string()));
    }
    Ok(ArgvSpec {
        program: String::from("ssh-add"),
        args: vec![key_path.to_string()],
        env,
    })
}

/// Builds the Polkit-gated public key enrollment command (`pkexec <pinned-helper>`).
///
/// The single validated `ssh-ed25519` public key line is written to `stdin`,
/// never passed on `argv`.
pub fn build_enroll_key_cmd(helper_path: &str) -> Result<ArgvSpec, PolicyError> {
    validate_polkit_rule(POLKIT_ACTION_ENROLL_KEY, helper_path)?;
    Ok(ArgvSpec {
        program: String::from("pkexec"),
        args: vec![helper_path.to_string()],
        // Override non-/etc/shells login shells (e.g. brush) so pkexec accepts SHELL.
        env: vec![(String::from("SHELL"), String::from("/bin/sh"))],
    })
}

/// Builds the loopback-only `ssh` command to connect into the L1 sub-host VM.
pub fn build_ssh_cmd(
    port: u16,
    user: &str,
    key_path: &str,
    agent_sock: Option<&str>,
    extra_args: &[String],
) -> Result<ArgvSpec, PolicyError> {
    build_ssh_cmd_with_mux(port, user, key_path, agent_sock, None, None, extra_args)
}

/// Builds a loopback-only `ssh` command with optional `ControlMaster` multiplexing
/// and dedicated `UserKnownHostsFile`.
pub fn build_ssh_cmd_with_mux(
    port: u16,
    user: &str,
    key_path: &str,
    agent_sock: Option<&str>,
    control_path: Option<&str>,
    known_hosts_path: Option<&str>,
    extra_args: &[String],
) -> Result<ArgvSpec, PolicyError> {
    validate_ssh_port(port)?;
    validate_username(user)?;
    validate_dev_key_path(key_path)?;
    let mut env = Vec::new();
    if let Some(sock) = agent_sock {
        validate_agent_socket_path(sock)?;
        env.push((String::from("SSH_AUTH_SOCK"), sock.to_string()));
    }
    let mut args = vec![
        String::from("-p"),
        port.to_string(),
        String::from("-i"),
        key_path.to_string(),
        String::from("-o"),
        String::from("IdentitiesOnly=yes"),
        String::from("-o"),
        String::from("StrictHostKeyChecking=accept-new"),
    ];
    if let Some(cp) = control_path {
        validate_agent_socket_path(cp)?;
        args.push(String::from("-o"));
        args.push(String::from("ControlMaster=auto"));
        args.push(String::from("-o"));
        args.push(format!("ControlPersist={SSH_CONTROL_PERSIST_SECS}s"));
        args.push(String::from("-o"));
        args.push(format!("ControlPath={cp}"));
    }
    if let Some(kh) = known_hosts_path {
        if !is_safe_known_hosts_path(kh) {
            return Err(PolicyError::DeniedHostPath);
        }
        args.push(String::from("-o"));
        args.push(format!("UserKnownHostsFile={kh}"));
    }
    args.push(String::from("--"));
    args.push(format!("{user}@127.0.0.1"));
    args.extend(extra_args.iter().cloned());
    Ok(ArgvSpec {
        program: String::from("ssh"),
        args,
        env,
    })
}

/// Builds a short non-interactive SSH health probe (`BatchMode=yes`, `ConnectTimeout=2`).
pub fn build_ssh_health_probe_cmd(
    port: u16,
    user: &str,
    key_path: &str,
    agent_sock: Option<&str>,
    control_path: Option<&str>,
    known_hosts_path: Option<&str>,
) -> Result<ArgvSpec, PolicyError> {
    let mut spec = build_ssh_cmd_with_mux(
        port,
        user,
        key_path,
        agent_sock,
        control_path,
        known_hosts_path,
        &[String::from("true")],
    )?;
    if let Some(dd_pos) = spec.args.iter().position(|a| a == "--") {
        spec.args.insert(dd_pos, String::from("ConnectTimeout=2"));
        spec.args.insert(dd_pos, String::from("-o"));
        spec.args.insert(dd_pos, String::from("BatchMode=yes"));
        spec.args.insert(dd_pos, String::from("-o"));
    }
    Ok(spec)
}

/// Builds the `ssh-keygen -R` command pruning `[127.0.0.1]:<port>` from a dedicated `known_hosts`.
pub fn build_prune_known_hosts_cmd(
    port: u16,
    known_hosts_path: &str,
) -> Result<ArgvSpec, PolicyError> {
    validate_ssh_port(port)?;
    if !is_safe_known_hosts_path(known_hosts_path) {
        return Err(PolicyError::DeniedHostPath);
    }
    Ok(ArgvSpec {
        program: String::from("ssh-keygen"),
        args: vec![
            String::from("-R"),
            format!("[127.0.0.1]:{port}"),
            String::from("-f"),
            known_hosts_path.to_string(),
        ],
        env: Vec::new(),
    })
}

/// Builds a remote L1 self-update command dispatched over SSH without L0 `sudo`.
#[allow(clippy::too_many_arguments)]
pub fn build_remote_l1_update_cmd(
    port: u16,
    user: &str,
    key_path: &str,
    agent_sock: Option<&str>,
    control_path: Option<&str>,
    known_hosts_path: Option<&str>,
    flake_ref: &str,
    dry_run: bool,
    reboot: bool,
) -> Result<ArgvSpec, PolicyError> {
    validate_flake_ref(flake_ref)?;
    let mut remote = vec![
        String::from("elysian-l1-self-update"),
        String::from("--flake"),
        flake_ref.to_string(),
    ];
    if dry_run {
        remote.push(String::from("--dry-run"));
    }
    if reboot && !dry_run {
        remote.push(String::from("--reboot"));
    }
    build_ssh_cmd_with_mux(
        port,
        user,
        key_path,
        agent_sock,
        control_path,
        known_hosts_path,
        &remote,
    )
}

/// Parsed CLI options for the non-destructive `restart` subcommand.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RestartArgs {
    /// Optional explicit `/nix/store/...` helper path override.
    pub helper: Option<String>,
    /// When `true`, print the validated command without executing it.
    pub dry_run: bool,
}

/// Parses and validates argv for `elysian-dev-env restart [--helper PATH] [--dry-run]`.
pub fn parse_restart_args(args: &[String]) -> Result<RestartArgs, String> {
    let mut helper = None;
    let mut dry_run = false;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--helper" => {
                i += 1;
                let value = args
                    .get(i)
                    .ok_or_else(|| String::from("missing value for --helper"))?;
                if value.is_empty() {
                    return Err(String::from("missing value for --helper"));
                }
                helper = Some(value.clone());
            }
            "--dry-run" => dry_run = true,
            other => return Err(format!("unknown flag: {other}")),
        }
        i += 1;
    }
    Ok(RestartArgs { helper, dry_run })
}

/// Builds the Polkit-gated non-destructive L1 restart command (`pkexec <pinned-helper>`).
///
/// The helper accepts zero arguments and never touches ZFS datasets or disk images.
pub fn build_restart_cmd(action_id: &str, helper_path: &str) -> Result<ArgvSpec, PolicyError> {
    validate_polkit_rule(action_id, helper_path)?;
    Ok(ArgvSpec {
        program: String::from("pkexec"),
        args: vec![helper_path.to_string()],
        // Override non-/etc/shells login shells (e.g. brush) so pkexec accepts SHELL.
        env: vec![(String::from("SHELL"), String::from("/bin/sh"))],
    })
}

/// Builds the Polkit-gated L1 reset command (`pkexec <pinned-helper>`).
pub fn build_reset_cmd(
    action_id: &str,
    helper_path: &str,
    refresh_base: bool,
) -> Result<ArgvSpec, PolicyError> {
    validate_polkit_rule(action_id, helper_path)?;
    let mut args = vec![helper_path.to_string()];
    if refresh_base {
        args.push(String::from("--refresh-base"));
    }
    Ok(ArgvSpec {
        program: String::from("pkexec"),
        args,
        // Override non-/etc/shells login shells (e.g. brush) so pkexec accepts SHELL.
        env: vec![(String::from("SHELL"), String::from("/bin/sh"))],
    })
}

/// Builds the L1 self-update command run inside L1 without L0 `sudo`.
pub fn build_l1_update_cmd(flake_ref: &str, dry_run: bool) -> Result<ArgvSpec, PolicyError> {
    build_l1_update_cmd_with_reboot(flake_ref, dry_run, false)
}

/// Builds the local L1 self-update command with optional clean reboot on success.
pub fn build_l1_update_cmd_with_reboot(
    flake_ref: &str,
    dry_run: bool,
    reboot: bool,
) -> Result<ArgvSpec, PolicyError> {
    validate_flake_ref(flake_ref)?;
    let mut args = vec![String::from("--flake"), flake_ref.to_string()];
    if dry_run {
        args.push(String::from("--dry-run"));
    } else if reboot {
        args.push(String::from("--reboot"));
    }
    Ok(ArgvSpec {
        program: String::from("elysian-l1-self-update"),
        args,
        env: Vec::new(),
    })
}

/// Builds an L1-driven L2+ degraded-hardware/power-failure chaos runner command.
pub fn build_l2_chaos_cmd(
    scenario: ChaosScenario,
    target_dir: &str,
    dry_run: bool,
) -> Result<ArgvSpec, PolicyError> {
    validate_chaos_target(target_dir)?;
    let mut args = vec![
        String::from("--scenario"),
        scenario.as_str().to_string(),
        String::from("--target"),
        target_dir.to_string(),
    ];
    if dry_run {
        args.push(String::from("--dry-run"));
    }
    Ok(ArgvSpec {
        program: String::from("elysian-fault-lab"),
        args,
        env: Vec::new(),
    })
}

/// Builds a read-only status probe specification for `state_dir` and `runtime_dir`.
pub fn validate_status_paths(state_dir: &str, runtime_dir: &str) -> Result<(), PolicyError> {
    validate_state_dir(state_dir)?;
    validate_runtime_dir(runtime_dir)?;
    Ok(())
}

/// Returns the default recommended `ssh-keygen` KDF rounds.
pub const fn default_kdf_rounds() -> u32 {
    M45_MIN_KDF_ROUNDS
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::policy::{POLKIT_ACTION_RESTART, POLKIT_ACTION_SUBHOST_MANAGE};

    #[test]
    fn keygen_never_puts_passphrase_on_argv() {
        let cmd = build_keygen_cmd(
            "/home/dev/.ssh/elysian_dev_ed25519",
            "dev@elysian",
            default_kdf_rounds(),
        )
        .expect("valid keygen");
        assert_eq!(cmd.program, "ssh-keygen");
        assert!(!cmd.args.iter().any(|a| a == "-N"));
        assert!(cmd.args.contains(&String::from("ed25519")));
        assert!(cmd.args.contains(&String::from("100")));
    }

    #[test]
    fn ssh_and_reset_builders_enforce_policy() {
        let sock = "/run/user/1000/elysian-dev-ssh-agent.sock";
        let ssh = build_ssh_cmd(
            2222,
            "elysian",
            "/home/dev/.ssh/elysian_dev_ed25519",
            Some(sock),
            &[String::from("uname"), String::from("-a")],
        )
        .expect("valid ssh");
        assert_eq!(ssh.program, "ssh");
        let dd_pos = ssh
            .args
            .iter()
            .position(|a| a == "--")
            .expect("double dash separator");
        assert_eq!(ssh.args[dd_pos + 1], "elysian@127.0.0.1");
        assert!(
            ssh.env
                .contains(&(String::from("SSH_AUTH_SOCK"), sock.to_string()))
        );
        assert_eq!(
            build_ssh_cmd(
                22,
                "elysian",
                "/home/dev/.ssh/elysian_dev_ed25519",
                None,
                &[]
            ),
            Err(PolicyError::PrivilegedPort)
        );
        let add = build_ssh_add_cmd("/home/dev/.ssh/elysian_dev_ed25519", None, Some(sock))
            .expect("valid ssh-add");
        assert!(
            add.env
                .contains(&(String::from("SSH_AUTH_SOCK"), sock.to_string()))
        );
        let enroll = build_enroll_key_cmd(
            "/nix/store/abc-elysian-subhost-enroll-key/bin/elysian-subhost-enroll-key",
        )
        .expect("valid enroll-key");
        assert_eq!(enroll.program, "pkexec");
        assert!(
            enroll
                .env
                .contains(&(String::from("SHELL"), String::from("/bin/sh")))
        );
        let agent = build_agent_start_cmd(sock).expect("valid agent start");
        assert_eq!(agent.program, "ssh-agent");
        let reset = build_reset_cmd(
            POLKIT_ACTION_SUBHOST_MANAGE,
            "/nix/store/abc-elysian-subhost-reset/bin/elysian-subhost-reset",
            true,
        )
        .expect("valid reset");
        assert_eq!(reset.program, "pkexec");
        assert!(
            reset
                .env
                .contains(&(String::from("SHELL"), String::from("/bin/sh")))
        );
        assert!(reset.args.contains(&String::from("--refresh-base")));
    }

    #[test]
    fn restart_args_and_builder_are_strict_and_non_destructive() {
        let helper = "/nix/store/abc-elysian-subhost-restart/bin/elysian-subhost-restart";
        assert_eq!(
            parse_restart_args(&[]),
            Ok(RestartArgs {
                helper: None,
                dry_run: false,
            })
        );
        assert_eq!(
            parse_restart_args(&[
                String::from("--dry-run"),
                String::from("--helper"),
                String::from(helper),
            ]),
            Ok(RestartArgs {
                helper: Some(String::from(helper)),
                dry_run: true,
            })
        );
        assert!(parse_restart_args(&[String::from("--helper")]).is_err());
        assert!(parse_restart_args(&[String::from("--helper"), String::new()]).is_err());
        assert!(parse_restart_args(&[String::from("--refresh-base")]).is_err());
        assert!(parse_restart_args(&[String::from("--unknown")]).is_err());
        assert!(parse_restart_args(&[String::from("extra")]).is_err());

        let cmd = build_restart_cmd(POLKIT_ACTION_RESTART, helper).expect("valid restart");
        assert_eq!(cmd.program, "pkexec");
        assert_eq!(cmd.args, vec![String::from(helper)]);
        assert!(
            cmd.env
                .contains(&(String::from("SHELL"), String::from("/bin/sh")))
        );
        assert_eq!(
            build_restart_cmd(POLKIT_ACTION_RESTART, "/usr/bin/systemctl"),
            Err(PolicyError::InvalidPolkitHelper)
        );
        assert_eq!(
            build_restart_cmd(POLKIT_ACTION_RESTART, "/nix/store/../evil"),
            Err(PolicyError::InvalidPolkitHelper)
        );
        assert_eq!(
            build_restart_cmd("org.freedesktop.evil", helper),
            Err(PolicyError::InvalidPolkitAction)
        );
    }

    #[test]
    fn l1_update_and_l2_chaos_reject_unsafe_inputs() {
        let up = build_l1_update_cmd("path:.#subhost-l1", true).expect("valid l1 update");
        assert_eq!(up.program, "elysian-l1-self-update");
        assert!(up.args.contains(&String::from("--dry-run")));
        let up_rb = build_l1_update_cmd_with_reboot("path:.#subhost-l1", false, true)
            .expect("valid l1 update reboot");
        assert!(up_rb.args.contains(&String::from("--reboot")));
        let remote = build_remote_l1_update_cmd(
            2222,
            "elysian",
            "/home/dev/.ssh/elysian_dev_ed25519",
            None,
            Some("/run/user/1000/elysian-dev-cm-%C"),
            Some("/run/user/1000/elysian_dev_known_hosts"),
            "path:.#subhost-l1",
            false,
            true,
        )
        .expect("valid remote l1 update");
        assert_eq!(remote.program, "ssh");
        assert!(remote.args.iter().any(|a| a == "ControlMaster=auto"));
        assert!(remote.args.iter().any(|a| a == "ControlPersist=60s"));
        assert!(remote.args.iter().any(|a| a == "elysian-l1-self-update"));
        let prune = build_prune_known_hosts_cmd(2222, "/run/user/1000/elysian_dev_known_hosts")
            .expect("valid prune");
        assert_eq!(prune.program, "ssh-keygen");
        assert!(prune.args.contains(&String::from("[127.0.0.1]:2222")));
        let probe = build_ssh_health_probe_cmd(
            2222,
            "elysian",
            "/home/dev/.ssh/elysian_dev_ed25519",
            None,
            None,
            None,
        )
        .expect("valid probe");
        assert!(probe.args.iter().any(|a| a == "BatchMode=yes"));
        assert_eq!(
            build_l1_update_cmd("path:.#x;rm -rf /", false),
            Err(PolicyError::InvalidFlakeRef)
        );
        for bad in [
            "path:.#>out",
            "path:.#<in",
            "path:.#(id)",
            "path:.#'x'",
            "path:.#\"x\"",
            "path:.#a\\b",
            "-L",
            "path:.#a*b",
            "path:.#a?b",
            "path:.#{a,b}",
            "path:.#~",
        ] {
            assert_eq!(
                build_l1_update_cmd(bad, false),
                Err(PolicyError::InvalidFlakeRef),
                "expected reject for flake ref {bad}"
            );
            assert_eq!(
                build_remote_l1_update_cmd(
                    2222,
                    "elysian",
                    "/home/dev/.ssh/elysian_dev_ed25519",
                    None,
                    None,
                    None,
                    bad,
                    false,
                    false,
                ),
                Err(PolicyError::InvalidFlakeRef),
                "expected remote reject for flake ref {bad}"
            );
        }
        let chaos = build_l2_chaos_cmd(
            ChaosScenario::PowerLoss,
            "/agents/elysian/vms/subhost-l1/chaos",
            true,
        )
        .expect("valid chaos");
        assert_eq!(chaos.program, "elysian-fault-lab");
        assert_eq!(
            build_l2_chaos_cmd(ChaosScenario::DegradedStorage, "/dev/sdd", false),
            Err(PolicyError::DeniedHostPath)
        );
    }
}
