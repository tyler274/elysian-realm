//! Pure-safe argv-only command builders for `elysian-dev-env`.
//!
//! No function in this module invokes a shell or constructs shell command
//! strings; every external invocation is represented as an explicit
//! `(program, args, env)` specification validated against [`crate::policy`].

use crate::policy::{
    ChaosScenario, M45_MIN_KDF_ROUNDS, POLKIT_ACTION_ENROLL_KEY, PolicyError,
    validate_agent_socket_path, validate_chaos_target, validate_dev_key_path, validate_flake_ref,
    validate_kdf_rounds, validate_key_comment, validate_polkit_rule, validate_runtime_dir,
    validate_ssh_port, validate_state_dir, validate_username,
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
        String::from("--"),
        format!("{user}@127.0.0.1"),
    ];
    args.extend(extra_args.iter().cloned());
    Ok(ArgvSpec {
        program: String::from("ssh"),
        args,
        env,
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
    validate_flake_ref(flake_ref)?;
    let mut args = vec![
        String::from(if dry_run { "dry-activate" } else { "switch" }),
        String::from("--flake"),
        flake_ref.to_string(),
    ];
    if dry_run {
        args.push(String::from("--show-trace"));
    }
    Ok(ArgvSpec {
        program: String::from("nixos-rebuild"),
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
    use crate::policy::POLKIT_ACTION_SUBHOST_MANAGE;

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
    fn l1_update_and_l2_chaos_reject_unsafe_inputs() {
        let up = build_l1_update_cmd("path:.#subhost-l1", true).expect("valid l1 update");
        assert_eq!(up.program, "nixos-rebuild");
        assert_eq!(up.args[0], "dry-activate");
        assert_eq!(
            build_l1_update_cmd("path:.#x;rm -rf /", false),
            Err(PolicyError::InvalidFlakeRef)
        );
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
