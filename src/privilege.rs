//! Least-privilege, action-scoped elevation broker (Polkit / `run0` / `sudo`).
//!
//! Design invariants:
//! - Separates unprivileged actions from allowlisted privileged actions.
//! - Unprivileged actions never produce an elevated command.
//! - Deterministic backend selection from an explicit [`EnvProbe`].
//! - Strict argv-only execution: never invokes a shell (`sh`/`bash`/`dash`/etc.)
//!   or `-c`, scrubs caller environment variables, rejects secret-bearing
//!   flags/env keys, rejects empty or `..`-traversing paths, and enforces
//!   `/dev/` prefixes on block-device targets unless explicitly opted in.

use std::collections::BTreeMap;
use std::fmt;

/// Fixed safe `PATH` passed to elevated helpers after environment scrubbing.
pub const SAFE_PATH: &str = "/run/current-system/sw/bin:/usr/sbin:/usr/bin:/sbin:/bin";

/// Polkit action IDs for the allowlisted privileged actions.
pub const POLKIT_LIVEUSB_FLASH: &str = "moe.dabney.elysian.liveusb.flash";
pub const POLKIT_ZFS_PROVISION: &str = "moe.dabney.elysian.zfs.provision";
pub const POLKIT_BOOT_INSTALL: &str = "moe.dabney.elysian.boot.install";
pub const POLKIT_NET_APPLY: &str = "moe.dabney.elysian.net.apply";

/// Shell and wrapper basenames forbidden as elevated executables.
const FORBIDDEN_EXECUTABLES: &[&str] = &[
    "sh", "bash", "dash", "ash", "zsh", "ksh", "csh", "tcsh", "fish", "env", "eval", "exec",
];

/// CLI flags rejected anywhere in elevated argv to avoid secret leakage.
const FORBIDDEN_SECRET_FLAGS: &[&str] = &[
    "--passphrase",
    "--password",
    "--raw-key",
    "--key-bytes",
    "--key-hex",
    "--key-b64",
    "--secret",
    "--token",
];

/// Environment variable names never forwarded to elevated helpers.
const FORBIDDEN_ENV_KEYS: &[&str] = &[
    "LD_PRELOAD",
    "LD_LIBRARY_PATH",
    "LD_AUDIT",
    "IFS",
    "BASH_ENV",
    "ENV",
    "SHELLOPTS",
    "BASHOPTS",
    "PYTHONINSPECT",
    "PYTHONPATH",
];

/// Every action managed by the Elysian-Realm privilege broker.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Action {
    // Unprivileged actions — never elevate.
    Plan,
    Info,
    Oracle,
    VerifyImage,
    TuiNavigate,
    DryRun,
    // Allowlisted privileged actions — strictly scoped.
    LiveUsbFlash,
    ZfsProvision,
    BootInstall,
    NetApply,
}

impl Action {
    /// Returns `true` only for allowlisted privileged actions.
    pub const fn is_privileged(self) -> bool {
        matches!(
            self,
            Self::LiveUsbFlash | Self::ZfsProvision | Self::BootInstall | Self::NetApply
        )
    }

    /// Returns the scoped Polkit action ID for privileged actions, or `None`
    /// for unprivileged actions.
    pub const fn polkit_action_id(self) -> Option<&'static str> {
        match self {
            Self::LiveUsbFlash => Some(POLKIT_LIVEUSB_FLASH),
            Self::ZfsProvision => Some(POLKIT_ZFS_PROVISION),
            Self::BootInstall => Some(POLKIT_BOOT_INSTALL),
            Self::NetApply => Some(POLKIT_NET_APPLY),
            Self::Plan
            | Self::Info
            | Self::Oracle
            | Self::VerifyImage
            | Self::TuiNavigate
            | Self::DryRun => None,
        }
    }

    /// Short kebab-case slug used in diagnostics and `run0` unit naming.
    pub const fn slug(self) -> &'static str {
        match self {
            Self::Plan => "plan",
            Self::Info => "info",
            Self::Oracle => "oracle",
            Self::VerifyImage => "verify-image",
            Self::TuiNavigate => "tui-navigate",
            Self::DryRun => "dry-run",
            Self::LiveUsbFlash => "liveusb-flash",
            Self::ZfsProvision => "zfs-provision",
            Self::BootInstall => "boot-install",
            Self::NetApply => "net-apply",
        }
    }
}

/// Caller-supplied environment capabilities used for deterministic backend selection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EnvProbe {
    pub is_root: bool,
    pub graphical: bool,
    pub interactive: bool,
    pub has_pkexec: bool,
    pub has_run0: bool,
    pub has_sudo: bool,
}

/// Selected elevation backend.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Backend {
    AlreadyRoot,
    Polkit,
    Run0,
    Sudo,
    Refuse { reason: &'static str },
}

/// Deterministically select an elevation backend from `probe`.
pub const fn select_backend(probe: EnvProbe) -> Backend {
    if probe.is_root {
        return Backend::AlreadyRoot;
    }
    if probe.graphical && probe.has_pkexec {
        return Backend::Polkit;
    }
    if probe.interactive && probe.has_run0 {
        return Backend::Run0;
    }
    if probe.interactive && probe.has_sudo {
        return Backend::Sudo;
    }
    if probe.interactive && probe.has_pkexec {
        return Backend::Polkit;
    }
    if !probe.interactive && !probe.graphical {
        return Backend::Refuse {
            reason: "non-interactive session cannot prompt for elevation",
        };
    }
    Backend::Refuse {
        reason: "no supported elevation backend (pkexec/run0/sudo) available",
    }
}

/// Validated target path argument carried by a [`CommandRequest`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TargetPath {
    pub path: String,
    pub requires_dev_prefix: bool,
    pub allow_non_dev_opt_in: bool,
}

impl TargetPath {
    pub fn block_device(path: impl Into<String>, allow_non_dev_opt_in: bool) -> Self {
        Self {
            path: path.into(),
            requires_dev_prefix: true,
            allow_non_dev_opt_in,
        }
    }

    pub fn regular_path(path: impl Into<String>) -> Self {
        Self {
            path: path.into(),
            requires_dev_prefix: false,
            allow_non_dev_opt_in: true,
        }
    }
}

/// Request to construct a least-privilege elevated helper command.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommandRequest {
    pub action: Action,
    pub executable: String,
    pub args: Vec<String>,
    pub targets: Vec<TargetPath>,
    pub extra_env: BTreeMap<String, String>,
}

/// Fully validated, argv-only elevated command with a scrubbed environment.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ElevatedCommand {
    pub action: Action,
    pub backend: Backend,
    pub polkit_action_id: Option<&'static str>,
    pub argv: Vec<String>,
    pub env_clear: bool,
    pub env: BTreeMap<String, String>,
}

/// Fail-closed error returned by the elevation broker.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PrivilegeError {
    UnprivilegedAction(Action),
    BackendRefused(&'static str),
    InvalidExecutable(String),
    ForbiddenShellExecutable(String),
    InvalidArg(String),
    ForbiddenSecretFlag(String),
    InvalidTargetPath(String),
    NonDevTargetRefused(String),
    ForbiddenEnvKey(String),
    SecretEnvKey(String),
}

impl fmt::Display for PrivilegeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnprivilegedAction(a) => {
                write!(
                    f,
                    "action `{}` is unprivileged and must not be elevated",
                    a.slug()
                )
            }
            Self::BackendRefused(reason) => write!(f, "elevation refused: {reason}"),
            Self::InvalidExecutable(exe) => write!(f, "invalid elevated executable: {exe:?}"),
            Self::ForbiddenShellExecutable(exe) => {
                write!(f, "refusing shell/wrapper executable: {exe:?}")
            }
            Self::InvalidArg(arg) => write!(f, "invalid argument: {arg:?}"),
            Self::ForbiddenSecretFlag(flag) => {
                write!(f, "refusing secret-bearing CLI flag: {flag}")
            }
            Self::InvalidTargetPath(p) => write!(f, "invalid target path: {p:?}"),
            Self::NonDevTargetRefused(p) => {
                write!(
                    f,
                    "refusing non-/dev/ target without explicit opt-in: {p:?}"
                )
            }
            Self::ForbiddenEnvKey(k) => write!(f, "refusing forbidden environment variable: {k}"),
            Self::SecretEnvKey(k) => write!(f, "refusing secret-bearing environment variable: {k}"),
        }
    }
}

impl std::error::Error for PrivilegeError {}

fn has_control_bytes(s: &str) -> bool {
    s.bytes().any(|b| b == 0 || b == b'\n' || b == b'\r')
}

fn has_parent_traversal(s: &str) -> bool {
    s.split('/').any(|seg| seg == "..")
}

fn validate_executable(exe: &str) -> Result<(), PrivilegeError> {
    if exe.is_empty()
        || !exe.starts_with('/')
        || has_control_bytes(exe)
        || has_parent_traversal(exe)
    {
        return Err(PrivilegeError::InvalidExecutable(exe.to_string()));
    }
    let base = exe.rsplit('/').next().unwrap_or(exe);
    if base.is_empty() || FORBIDDEN_EXECUTABLES.contains(&base) {
        return Err(PrivilegeError::ForbiddenShellExecutable(exe.to_string()));
    }
    Ok(())
}

fn validate_arg(arg: &str) -> Result<(), PrivilegeError> {
    if has_control_bytes(arg) {
        return Err(PrivilegeError::InvalidArg(arg.to_string()));
    }
    let key = arg.split_once('=').map_or(arg, |(k, _)| k);
    if FORBIDDEN_SECRET_FLAGS.contains(&key) {
        return Err(PrivilegeError::ForbiddenSecretFlag(key.to_string()));
    }
    Ok(())
}

fn validate_target(target: &TargetPath) -> Result<(), PrivilegeError> {
    let p = target.path.as_str();
    if p.is_empty() || !p.starts_with('/') || has_control_bytes(p) || has_parent_traversal(p) {
        return Err(PrivilegeError::InvalidTargetPath(p.to_string()));
    }
    if target.requires_dev_prefix && !p.starts_with("/dev/") && !target.allow_non_dev_opt_in {
        return Err(PrivilegeError::NonDevTargetRefused(p.to_string()));
    }
    Ok(())
}

fn is_secret_env_name(key: &str) -> bool {
    let upper = key.to_ascii_uppercase();
    upper.contains("PASS")
        || upper.contains("SECRET")
        || upper.contains("TOKEN")
        || upper.contains("PRIVATE_KEY")
        || upper.ends_with("_KEY")
        || upper == "KEY"
}

fn build_scrubbed_env(
    backend: Backend,
    extra: &BTreeMap<String, String>,
) -> Result<BTreeMap<String, String>, PrivilegeError> {
    let mut env = BTreeMap::new();
    env.insert("PATH".to_string(), SAFE_PATH.to_string());
    env.insert("LC_ALL".to_string(), "C".to_string());
    env.insert("LANG".to_string(), "C".to_string());

    for (k, v) in extra {
        if has_control_bytes(k) || has_control_bytes(v) || k.is_empty() {
            return Err(PrivilegeError::ForbiddenEnvKey(k.clone()));
        }
        let upper = k.to_ascii_uppercase();
        if FORBIDDEN_ENV_KEYS.contains(&upper.as_str()) {
            return Err(PrivilegeError::ForbiddenEnvKey(k.clone()));
        }
        if is_secret_env_name(&upper) {
            return Err(PrivilegeError::SecretEnvKey(k.clone()));
        }
        // Only display/session vars are permitted for Polkit graphical auth agents.
        let allowed_for_polkit = matches!(backend, Backend::Polkit)
            && matches!(
                k.as_str(),
                "DISPLAY" | "WAYLAND_DISPLAY" | "XDG_RUNTIME_DIR"
            );
        if allowed_for_polkit {
            env.insert(k.clone(), v.clone());
        } else {
            return Err(PrivilegeError::ForbiddenEnvKey(k.clone()));
        }
    }
    Ok(env)
}

/// Build a validated, least-privilege, argv-only command for `req`.
///
/// Unprivileged actions always return [`PrivilegeError::UnprivilegedAction`].
pub fn build_elevated_command(
    req: &CommandRequest,
    probe: EnvProbe,
) -> Result<ElevatedCommand, PrivilegeError> {
    if !req.action.is_privileged() {
        return Err(PrivilegeError::UnprivilegedAction(req.action));
    }
    let backend = select_backend(probe);
    if let Backend::Refuse { reason } = backend {
        return Err(PrivilegeError::BackendRefused(reason));
    }
    validate_executable(&req.executable)?;
    for arg in &req.args {
        validate_arg(arg)?;
    }
    for target in &req.targets {
        validate_target(target)?;
        validate_arg(&target.path)?;
    }
    let env = build_scrubbed_env(backend, &req.extra_env)?;

    let mut argv = match backend {
        Backend::AlreadyRoot => Vec::new(),
        Backend::Polkit => vec!["pkexec".to_string()],
        Backend::Run0 => vec![
            "run0".to_string(),
            format!("--unit=elysian-{}", req.action.slug()),
            "--".to_string(),
        ],
        Backend::Sudo => vec!["sudo".to_string(), "--".to_string()],
        Backend::Refuse { .. } => unreachable!(),
    };
    argv.push(req.executable.clone());
    argv.extend(req.args.iter().cloned());

    Ok(ElevatedCommand {
        action: req.action,
        backend,
        polkit_action_id: req.action.polkit_action_id(),
        argv,
        env_clear: true,
        env,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn req(action: Action, exe: &str, args: &[&str], targets: Vec<TargetPath>) -> CommandRequest {
        CommandRequest {
            action,
            executable: exe.to_string(),
            args: args.iter().map(|s| (*s).to_string()).collect(),
            targets,
            extra_env: BTreeMap::new(),
        }
    }

    #[test]
    fn action_classification_and_polkit_ids() {
        for unpriv in [
            Action::Plan,
            Action::Info,
            Action::Oracle,
            Action::VerifyImage,
            Action::TuiNavigate,
            Action::DryRun,
        ] {
            assert!(!unpriv.is_privileged());
            assert_eq!(unpriv.polkit_action_id(), None);
        }
        assert_eq!(
            Action::LiveUsbFlash.polkit_action_id(),
            Some("moe.dabney.elysian.liveusb.flash")
        );
        assert_eq!(
            Action::ZfsProvision.polkit_action_id(),
            Some("moe.dabney.elysian.zfs.provision")
        );
        assert_eq!(
            Action::BootInstall.polkit_action_id(),
            Some("moe.dabney.elysian.boot.install")
        );
        assert_eq!(
            Action::NetApply.polkit_action_id(),
            Some("moe.dabney.elysian.net.apply")
        );
    }

    #[test]
    fn backend_selection_is_deterministic() {
        assert_eq!(
            select_backend(EnvProbe {
                is_root: true,
                graphical: true,
                interactive: true,
                has_pkexec: true,
                has_run0: true,
                has_sudo: true,
            }),
            Backend::AlreadyRoot
        );
        assert_eq!(
            select_backend(EnvProbe {
                is_root: false,
                graphical: true,
                interactive: true,
                has_pkexec: true,
                has_run0: true,
                has_sudo: true,
            }),
            Backend::Polkit
        );
        assert_eq!(
            select_backend(EnvProbe {
                is_root: false,
                graphical: false,
                interactive: true,
                has_pkexec: true,
                has_run0: true,
                has_sudo: true,
            }),
            Backend::Run0
        );
        assert_eq!(
            select_backend(EnvProbe {
                is_root: false,
                graphical: false,
                interactive: true,
                has_pkexec: true,
                has_run0: false,
                has_sudo: true,
            }),
            Backend::Sudo
        );
        assert_eq!(
            select_backend(EnvProbe {
                is_root: false,
                graphical: false,
                interactive: true,
                has_pkexec: true,
                has_run0: false,
                has_sudo: false,
            }),
            Backend::Polkit
        );
        assert!(matches!(
            select_backend(EnvProbe {
                is_root: false,
                graphical: false,
                interactive: false,
                has_pkexec: true,
                has_run0: true,
                has_sudo: true,
            }),
            Backend::Refuse { .. }
        ));
    }

    #[test]
    fn unprivileged_actions_never_elevate() {
        let probe = EnvProbe {
            is_root: false,
            graphical: true,
            interactive: true,
            has_pkexec: true,
            has_run0: true,
            has_sudo: true,
        };
        for unpriv in [
            Action::Plan,
            Action::Info,
            Action::Oracle,
            Action::VerifyImage,
            Action::TuiNavigate,
            Action::DryRun,
        ] {
            let r = req(unpriv, "/nix/store/x/bin/elysian-realm", &["info"], vec![]);
            assert_eq!(
                build_elevated_command(&r, probe),
                Err(PrivilegeError::UnprivilegedAction(unpriv))
            );
        }
    }

    #[test]
    fn builds_clean_argv_for_each_backend_with_scrubbed_env() {
        let base_req = req(
            Action::LiveUsbFlash,
            "/nix/store/abc/bin/elysian-realm",
            &[
                "live-usb",
                "flash",
                "--iso",
                "/tmp/a.iso",
                "--target",
                "/dev/sdb",
            ],
            vec![TargetPath::block_device("/dev/sdb", false)],
        );

        let root_cmd = build_elevated_command(
            &base_req,
            EnvProbe {
                is_root: true,
                graphical: false,
                interactive: false,
                has_pkexec: false,
                has_run0: false,
                has_sudo: false,
            },
        )
        .unwrap();
        assert_eq!(root_cmd.argv[0], "/nix/store/abc/bin/elysian-realm");
        assert!(root_cmd.env_clear);
        assert_eq!(
            root_cmd.env.get("PATH").map(String::as_str),
            Some(SAFE_PATH)
        );

        let mut gui_req = base_req.clone();
        gui_req
            .extra_env
            .insert("WAYLAND_DISPLAY".into(), "wayland-0".into());
        let pk_cmd = build_elevated_command(
            &gui_req,
            EnvProbe {
                is_root: false,
                graphical: true,
                interactive: false,
                has_pkexec: true,
                has_run0: false,
                has_sudo: false,
            },
        )
        .unwrap();
        assert_eq!(pk_cmd.argv[0], "pkexec");
        assert_eq!(pk_cmd.polkit_action_id, Some(POLKIT_LIVEUSB_FLASH));
        assert_eq!(
            pk_cmd.env.get("WAYLAND_DISPLAY").map(String::as_str),
            Some("wayland-0")
        );

        let run0_cmd = build_elevated_command(
            &base_req,
            EnvProbe {
                is_root: false,
                graphical: false,
                interactive: true,
                has_pkexec: false,
                has_run0: true,
                has_sudo: true,
            },
        )
        .unwrap();
        assert_eq!(run0_cmd.argv[0], "run0");
        assert_eq!(run0_cmd.argv[1], "--unit=elysian-liveusb-flash");
        assert_eq!(run0_cmd.argv[2], "--");

        let sudo_cmd = build_elevated_command(
            &base_req,
            EnvProbe {
                is_root: false,
                graphical: false,
                interactive: true,
                has_pkexec: false,
                has_run0: false,
                has_sudo: true,
            },
        )
        .unwrap();
        assert_eq!(sudo_cmd.argv[0], "sudo");
        assert_eq!(sudo_cmd.argv[1], "--");
    }

    #[test]
    fn rejects_shells_secrets_traversal_and_non_dev_targets() {
        let probe = EnvProbe {
            is_root: false,
            graphical: false,
            interactive: true,
            has_pkexec: false,
            has_run0: true,
            has_sudo: false,
        };
        for shell in ["/bin/sh", "/usr/bin/bash", "/bin/dash", "/usr/bin/env"] {
            let r = req(Action::ZfsProvision, shell, &["-c", "id"], vec![]);
            assert!(matches!(
                build_elevated_command(&r, probe),
                Err(PrivilegeError::ForbiddenShellExecutable(_))
            ));
        }

        let rel_exe = req(Action::ZfsProvision, "elysian-realm", &[], vec![]);
        assert!(matches!(
            build_elevated_command(&rel_exe, probe),
            Err(PrivilegeError::InvalidExecutable(_))
        ));

        let secret_flag = req(
            Action::BootInstall,
            "/nix/store/x/bin/elysian-realm",
            &["--passphrase=leak"],
            vec![],
        );
        assert!(matches!(
            build_elevated_command(&secret_flag, probe),
            Err(PrivilegeError::ForbiddenSecretFlag(_))
        ));

        let traversal = req(
            Action::LiveUsbFlash,
            "/nix/store/x/bin/elysian-realm",
            &[],
            vec![TargetPath::regular_path("/tmp/../etc/shadow")],
        );
        assert!(matches!(
            build_elevated_command(&traversal, probe),
            Err(PrivilegeError::InvalidTargetPath(_))
        ));

        let non_dev = req(
            Action::LiveUsbFlash,
            "/nix/store/x/bin/elysian-realm",
            &[],
            vec![TargetPath::block_device("/tmp/disk.img", false)],
        );
        assert!(matches!(
            build_elevated_command(&non_dev, probe),
            Err(PrivilegeError::NonDevTargetRefused(_))
        ));

        let non_dev_opt_in = req(
            Action::LiveUsbFlash,
            "/nix/store/x/bin/elysian-realm",
            &[],
            vec![TargetPath::block_device("/tmp/disk.img", true)],
        );
        assert!(build_elevated_command(&non_dev_opt_in, probe).is_ok());

        let mut bad_env = req(
            Action::NetApply,
            "/nix/store/x/bin/elysian-realm",
            &[],
            vec![],
        );
        bad_env
            .extra_env
            .insert("LD_PRELOAD".into(), "/tmp/evil.so".into());
        assert!(matches!(
            build_elevated_command(&bad_env, probe),
            Err(PrivilegeError::ForbiddenEnvKey(_))
        ));

        let mut secret_env = req(
            Action::NetApply,
            "/nix/store/x/bin/elysian-realm",
            &[],
            vec![],
        );
        secret_env
            .extra_env
            .insert("ZFS_PASSPHRASE".into(), "nope".into());
        assert!(matches!(
            build_elevated_command(&secret_env, probe),
            Err(PrivilegeError::SecretEnvKey(_))
        ));
    }
}
