//! Hardened OpenSSH client argv builder for remote LiveUSB/installer sessions.
//!
//! Security invariants:
//! - Pure argv construction only (never spawns a shell, never accepts passwords
//!   or raw private key bytes).
//! - Fails closed via [`RemoteInstallSshProfile::validate_target`].
//! - Pins key-only Ed25519/FIDO2 auth, disables password/kbd-interactive/agent
//!   forwarding, enforces `StrictHostKeyChecking=yes`, and pins
//!   `mlkem768x25519-sha256` whenever `require_pq_kex` is true.

use crate::ssh::policy::{
    CLASSICAL_KEX_CURVE25519, PQ_KEX_MLKEM768_X25519, RemoteInstallSshProfile,
    is_safe_sftp_virtual_path,
};

/// Construct a hardened OpenSSH `ssh` invocation argv for remote installer access.
///
/// The caller executes the returned argv directly (without a shell). Passing an
/// optional `identity_file` forwards only the path via `-i <path>` (never key
/// contents); paths containing control bytes, whitespace, traversal segments,
/// or leading `-` are rejected.
pub fn build_remote_ssh_args(
    profile: &RemoteInstallSshProfile,
    user: &str,
    host: &str,
    identity_file: Option<&str>,
) -> Result<Vec<String>, String> {
    profile
        .validate_target(user, host)
        .map_err(|e| e.as_str().to_string())?;

    let kex = if profile.require_pq_kex {
        PQ_KEX_MLKEM768_X25519.to_string()
    } else {
        format!("{PQ_KEX_MLKEM768_X25519},{CLASSICAL_KEX_CURVE25519}")
    };

    let mut args = vec![
        "-o".to_string(),
        format!("KexAlgorithms={kex}"),
        "-o".to_string(),
        "PubkeyAuthentication=yes".to_string(),
        "-o".to_string(),
        "PasswordAuthentication=no".to_string(),
        "-o".to_string(),
        "KbdInteractiveAuthentication=no".to_string(),
        "-o".to_string(),
        "ForwardAgent=no".to_string(),
        "-o".to_string(),
        "StrictHostKeyChecking=yes".to_string(),
        "-o".to_string(),
        "IdentitiesOnly=yes".to_string(),
        "-p".to_string(),
        profile.port.to_string(),
    ];

    if profile.batch_mode {
        args.push("-o".to_string());
        args.push("BatchMode=yes".to_string());
    }

    if let Some(path) = identity_file {
        if path.is_empty()
            || path.starts_with('-')
            || path.bytes().any(|b| b <= 0x20 || b == 0x7f)
            || !is_safe_sftp_virtual_path(path)
        {
            return Err("invalid identity_file path for remote SSH profile".to_string());
        }
        args.push("-i".to_string());
        args.push(path.to_string());
    }

    args.push(format!("{user}@{host}"));
    Ok(args)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builds_hardened_pq_openssh_argv_without_secrets() {
        let profile = RemoteInstallSshProfile::default();
        let argv = build_remote_ssh_args(
            &profile,
            "cyrene",
            "192.0.2.42",
            Some("/home/user/.ssh/id_ed25519"),
        )
        .expect("default profile should build valid argv");

        assert!(argv.contains(&"KexAlgorithms=mlkem768x25519-sha256".to_string()));
        assert!(argv.contains(&"PasswordAuthentication=no".to_string()));
        assert!(argv.contains(&"KbdInteractiveAuthentication=no".to_string()));
        assert!(argv.contains(&"ForwardAgent=no".to_string()));
        assert!(argv.contains(&"StrictHostKeyChecking=yes".to_string()));
        assert!(argv.contains(&"BatchMode=yes".to_string()));
        assert!(argv.contains(&"IdentitiesOnly=yes".to_string()));
        assert_eq!(argv.last().map(String::as_str), Some("cyrene@192.0.2.42"));
        assert!(argv.windows(2).any(|w| w[0] == "-p" && w[1] == "42069"));
        assert!(
            argv.windows(2)
                .any(|w| w[0] == "-i" && w[1] == "/home/user/.ssh/id_ed25519")
        );

        assert!(build_remote_ssh_args(&profile, "cyrene", "192.0.2.42", Some("../bad")).is_err());
        assert!(build_remote_ssh_args(&profile, "cyrene", "192.0.2.42", Some("-oBad")).is_err());
        assert!(build_remote_ssh_args(&profile, "cyrene", "192.0.2.42", Some("a b")).is_err());
    }
}
