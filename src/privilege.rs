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
pub const POLKIT_CPU_TUNE: &str = "moe.dabney.elysian.cpu.tune";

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
    CpuTune,
}

impl Action {
    /// Returns `true` only for allowlisted privileged actions.
    pub const fn is_privileged(self) -> bool {
        matches!(
            self,
            Self::LiveUsbFlash
                | Self::ZfsProvision
                | Self::BootInstall
                | Self::NetApply
                | Self::CpuTune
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
            Self::CpuTune => Some(POLKIT_CPU_TUNE),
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
            Self::CpuTune => "cpu-tune",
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
    /// Zero-SUID object-capability Unix-socket elevation (`capsudo-rs` model).
    OcapSocket,
    Refuse {
        reason: &'static str,
    },
}

/// Returns `true` if `arg` carries a forbidden secret-bearing CLI flag
/// (either bare `--flag` or `--flag=value`).
pub fn is_forbidden_secret_flag(arg: &str) -> bool {
    let key = split_flag_name(arg);
    FORBIDDEN_SECRET_FLAGS.contains(&key)
}

/// Parse an action slug back into an [`Action`].
pub fn parse_action_slug(slug: &str) -> Option<Action> {
    match slug {
        "plan" => Some(Action::Plan),
        "info" => Some(Action::Info),
        "oracle" => Some(Action::Oracle),
        "verify-image" => Some(Action::VerifyImage),
        "tui-navigate" => Some(Action::TuiNavigate),
        "dry-run" => Some(Action::DryRun),
        "liveusb-flash" => Some(Action::LiveUsbFlash),
        "zfs-provision" => Some(Action::ZfsProvision),
        "boot-install" => Some(Action::BootInstall),
        "net-apply" => Some(Action::NetApply),
        "cpu-tune" => Some(Action::CpuTune),
        _ => None,
    }
}

/// Static lowercase identifier for a [`Backend`].
pub const fn backend_slug(backend: Backend) -> &'static str {
    match backend {
        Backend::AlreadyRoot => "already-root",
        Backend::Polkit => "polkit",
        Backend::Run0 => "run0",
        Backend::Sudo => "sudo",
        Backend::OcapSocket => "ocap-socket",
        Backend::Refuse { .. } => "refuse",
    }
}

fn path_has_executable(name: &str) -> bool {
    let Some(path_var) = std::env::var_os("PATH") else {
        return false;
    };
    std::env::split_paths(&path_var).any(|dir| dir.join(name).is_file())
}

fn is_effective_root() -> bool {
    let Ok(status) = std::fs::read_to_string("/proc/self/status") else {
        return false;
    };
    for line in status.lines() {
        if let Some(rest) = line.strip_prefix("Uid:") {
            // Format: real effective saved fs
            return rest.split_whitespace().nth(1) == Some("0");
        }
    }
    false
}

/// Probe the live process environment without invoking external commands or `unsafe`.
pub fn probe_env(interactive: bool) -> EnvProbe {
    EnvProbe {
        is_root: is_effective_root(),
        graphical: std::env::var_os("DISPLAY").is_some()
            || std::env::var_os("WAYLAND_DISPLAY").is_some(),
        interactive,
        has_pkexec: path_has_executable("pkexec"),
        has_run0: path_has_executable("run0"),
        has_sudo: path_has_executable("sudo"),
    }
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
    /// Validated target paths referenced by `args`. Callers must list every target path
    /// here as well as in `args` so `/dev/` prefix and traversal checks run fail closed.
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
    let b = s.as_bytes();
    let mut start = 0;
    let mut i = 0;
    while i <= b.len() {
        if i == b.len() || b[i] == b'/' {
            if i - start == 2 && b[start] == b'.' && b[start + 1] == b'.' {
                return true;
            }
            start = i + 1;
        }
        i += 1;
    }
    false
}

fn path_basename(path: &str) -> &str {
    let b = path.as_bytes();
    let mut i = b.len();
    while i > 0 {
        i -= 1;
        if b[i] == b'/' {
            return &path[i + 1..];
        }
    }
    path
}

fn validate_executable(exe: &str) -> Result<(), PrivilegeError> {
    if exe.is_empty()
        || !exe.starts_with('/')
        || has_control_bytes(exe)
        || has_parent_traversal(exe)
    {
        return Err(PrivilegeError::InvalidExecutable(exe.to_string()));
    }
    let base = path_basename(exe);
    if base.is_empty() || FORBIDDEN_EXECUTABLES.contains(&base) {
        return Err(PrivilegeError::ForbiddenShellExecutable(exe.to_string()));
    }
    Ok(())
}

fn validate_arg(arg: &str) -> Result<(), PrivilegeError> {
    if has_control_bytes(arg) {
        return Err(PrivilegeError::InvalidArg(arg.to_string()));
    }
    let key = split_flag_name(arg);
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

fn split_flag_name(arg: &str) -> &str {
    let bytes = arg.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'=' {
            return &arg[..i];
        }
        i += 1;
    }
    arg
}

fn contains_ascii_icase(haystack: &str, needle_upper: &[u8]) -> bool {
    let h = haystack.as_bytes();
    if needle_upper.is_empty() || needle_upper.len() > h.len() {
        return false;
    }
    let mut i = 0;
    while i + needle_upper.len() <= h.len() {
        let mut j = 0;
        let mut matched = true;
        while j < needle_upper.len() {
            if h[i + j].to_ascii_uppercase() != needle_upper[j] {
                matched = false;
                break;
            }
            j += 1;
        }
        if matched {
            return true;
        }
        i += 1;
    }
    false
}

fn ends_with_ascii_icase(haystack: &str, suffix_upper: &[u8]) -> bool {
    let h = haystack.as_bytes();
    if suffix_upper.len() > h.len() {
        return false;
    }
    let start = h.len() - suffix_upper.len();
    let mut j = 0;
    while j < suffix_upper.len() {
        if h[start + j].to_ascii_uppercase() != suffix_upper[j] {
            return false;
        }
        j += 1;
    }
    true
}

fn is_forbidden_env_key(key: &str) -> bool {
    FORBIDDEN_ENV_KEYS
        .iter()
        .any(|forbidden| key.eq_ignore_ascii_case(forbidden))
}

fn is_secret_env_name(key: &str) -> bool {
    contains_ascii_icase(key, b"PASS")
        || contains_ascii_icase(key, b"SECRET")
        || contains_ascii_icase(key, b"TOKEN")
        || contains_ascii_icase(key, b"PRIVATE_KEY")
        || ends_with_ascii_icase(key, b"_KEY")
        || key.eq_ignore_ascii_case("KEY")
}

fn check_env_entry(backend: Backend, k: &str, v: &str) -> Result<bool, PrivilegeError> {
    if has_control_bytes(k) || has_control_bytes(v) || k.is_empty() {
        return Err(PrivilegeError::ForbiddenEnvKey(k.to_string()));
    }
    if is_forbidden_env_key(k) {
        return Err(PrivilegeError::ForbiddenEnvKey(k.to_string()));
    }
    if is_secret_env_name(k) {
        return Err(PrivilegeError::SecretEnvKey(k.to_string()));
    }
    // Only display/session vars are permitted for Polkit graphical auth agents.
    let allowed_for_polkit = matches!(backend, Backend::Polkit)
        && matches!(k, "DISPLAY" | "WAYLAND_DISPLAY" | "XDG_RUNTIME_DIR");
    if allowed_for_polkit {
        Ok(true)
    } else {
        Err(PrivilegeError::ForbiddenEnvKey(k.to_string()))
    }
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
        if check_env_entry(backend, k, v)? {
            env.insert(k.clone(), v.clone());
        }
    }
    Ok(env)
}

/// Rejects unprivileged actions before any backend selection or command construction.
pub const fn ensure_privileged(action: Action) -> Result<(), PrivilegeError> {
    if !action.is_privileged() {
        return Err(PrivilegeError::UnprivilegedAction(action));
    }
    Ok(())
}

/// Least-privilege elevation broker parameterized by an [`EnvProbe`] and `dry_run` flag.
///
/// Always validates requests through [`build_elevated_command`] so unprivileged actions,
/// shells, secret flags/env vars, traversal paths, and unapproved non-`/dev/` targets fail
/// closed in both `dry-run` and live modes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ElevationBroker {
    pub probe: EnvProbe,
    pub dry_run: bool,
}

impl ElevationBroker {
    /// Constructs a new [`ElevationBroker`].
    pub const fn new(probe: EnvProbe, dry_run: bool) -> Self {
        Self { probe, dry_run }
    }

    /// Returns `"dry-run"` when dry-run mode is active, otherwise the selected backend slug.
    pub const fn mode_label(&self) -> &'static str {
        if self.dry_run {
            "dry-run"
        } else {
            backend_slug(select_backend(self.probe))
        }
    }

    /// Validates `req` and produces a scrubbed, argv-only [`ElevatedCommand`].
    ///
    /// In `dry_run` mode, if live session detection would only refuse because stdin/stdout are
    /// non-interactive while a backend binary is installed, policy validation still runs against
    /// an interactive probe so callers get full path/flag/env validation before execution.
    pub fn plan(&self, req: &CommandRequest) -> Result<ElevatedCommand, PrivilegeError> {
        ensure_privileged(req.action)?;
        let effective_probe = if self.dry_run
            && matches!(select_backend(self.probe), Backend::Refuse { .. })
            && (self.probe.has_pkexec || self.probe.has_run0 || self.probe.has_sudo)
        {
            EnvProbe {
                interactive: true,
                ..self.probe
            }
        } else {
            self.probe
        };
        build_elevated_command(req, effective_probe)
    }

    /// Plan a zero-SUID object-capability socket elevation (`Backend::OcapSocket`)
    /// constrained by a scoped [`crate::ocap::CapsudoCapability`].
    pub fn plan_ocap(
        &self,
        req: &CommandRequest,
        cap: &crate::ocap::CapsudoCapability,
    ) -> Result<ElevatedCommand, PrivilegeError> {
        ensure_privileged(req.action)?;
        validate_executable(&req.executable)?;
        for arg in &req.args {
            validate_arg(arg)?;
        }
        for target in &req.targets {
            validate_target(target)?;
            validate_arg(&target.path)?;
        }
        let env = build_scrubbed_env(Backend::OcapSocket, &req.extra_env)?;
        let cap_req = crate::ocap::CapsudoRequest {
            executable: req.executable.clone(),
            args: req.args.clone(),
            env: req.extra_env.clone(),
            cwd: None,
        };
        crate::ocap::validate_capsudo_request(cap, &cap_req).map_err(|e| match e {
            crate::ocap::CapsudoError::InvalidPath => {
                PrivilegeError::InvalidExecutable(cap.socket_path.clone())
            }
            crate::ocap::CapsudoError::ForbiddenExecutable => {
                PrivilegeError::ForbiddenShellExecutable(req.executable.clone())
            }
            crate::ocap::CapsudoError::ExecutableMismatch => {
                PrivilegeError::InvalidExecutable(req.executable.clone())
            }
            crate::ocap::CapsudoError::ForbiddenArg => {
                PrivilegeError::ForbiddenSecretFlag(req.executable.clone())
            }
            crate::ocap::CapsudoError::EnvNotAllowlisted => {
                PrivilegeError::ForbiddenEnvKey("ocap-env-denied".into())
            }
            crate::ocap::CapsudoError::ArgLimitExceeded
            | crate::ocap::CapsudoError::ArgNotAllowlisted
            | crate::ocap::CapsudoError::CwdDenied
            | crate::ocap::CapsudoError::InvalidFrame => {
                PrivilegeError::InvalidArg("ocap-policy-denied".into())
            }
        })?;
        let mut argv = Vec::with_capacity(2 + req.args.len());
        argv.push(cap.socket_path.clone());
        argv.push(req.executable.clone());
        argv.extend(req.args.iter().cloned());
        Ok(ElevatedCommand {
            action: req.action,
            backend: Backend::OcapSocket,
            polkit_action_id: req.action.polkit_action_id(),
            argv,
            env_clear: true,
            env,
        })
    }
}

/// Build a validated, least-privilege, argv-only command for `req`.
///
/// Unprivileged actions always return [`PrivilegeError::UnprivilegedAction`].
pub fn build_elevated_command(
    req: &CommandRequest,
    probe: EnvProbe,
) -> Result<ElevatedCommand, PrivilegeError> {
    ensure_privileged(req.action)?;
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
        Backend::OcapSocket | Backend::Refuse { .. } => unreachable!(),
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
    fn action_slug_backend_slug_and_secret_flag_helpers() {
        for action in [
            Action::Plan,
            Action::Info,
            Action::Oracle,
            Action::VerifyImage,
            Action::TuiNavigate,
            Action::DryRun,
            Action::LiveUsbFlash,
            Action::ZfsProvision,
            Action::BootInstall,
            Action::NetApply,
        ] {
            assert_eq!(parse_action_slug(action.slug()), Some(action));
        }
        assert_eq!(parse_action_slug("unknown"), None);
        assert!(is_forbidden_secret_flag("--token=leak"));
        assert!(is_forbidden_secret_flag("--passphrase"));
        assert!(!is_forbidden_secret_flag("--profile"));
        assert_eq!(backend_slug(Backend::Polkit), "polkit");
        assert_eq!(backend_slug(Backend::Refuse { reason: "x" }), "refuse");

        let headless_with_run0 = EnvProbe {
            is_root: false,
            graphical: false,
            interactive: false,
            has_pkexec: false,
            has_run0: true,
            has_sudo: false,
        };
        let dry_broker = ElevationBroker::new(headless_with_run0, true);
        assert_eq!(dry_broker.mode_label(), "dry-run");
        let zfs_req = req(
            Action::ZfsProvision,
            "/nix/store/x/bin/elysian-realm",
            &["provision", "apply", "--profile", "cyrene"],
            vec![TargetPath::block_device("/dev/nvme0n1", false)],
        );
        let planned = dry_broker.plan(&zfs_req).unwrap();
        assert_eq!(planned.polkit_action_id, Some(POLKIT_ZFS_PROVISION));
        assert!(planned.env_clear);
        assert_eq!(planned.argv[0], "run0");

        let live_broker = ElevationBroker::new(headless_with_run0, false);
        assert_eq!(live_broker.mode_label(), "refuse");
        assert!(matches!(
            live_broker.plan(&zfs_req),
            Err(PrivilegeError::BackendRefused(_))
        ));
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

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    const ALL_ACTIONS: [Action; 11] = [
        Action::Plan,
        Action::Info,
        Action::Oracle,
        Action::VerifyImage,
        Action::TuiNavigate,
        Action::DryRun,
        Action::LiveUsbFlash,
        Action::ZfsProvision,
        Action::BootInstall,
        Action::NetApply,
        Action::CpuTune,
    ];

    fn any_action() -> Action {
        let idx: usize = kani::any();
        ALL_ACTIONS[idx % ALL_ACTIONS.len()]
    }

    fn any_probe() -> EnvProbe {
        EnvProbe {
            is_root: kani::any(),
            graphical: kani::any(),
            interactive: kani::any(),
            has_pkexec: kani::any(),
            has_run0: kani::any(),
            has_sudo: kani::any(),
        }
    }

    #[kani::proof]
    fn proof_unprivileged_actions_never_elevate() {
        let action = any_action();
        let probe = any_probe();
        // Exercise the exact gate called first by `build_elevated_command` without
        // dragging unreachable `BTreeMap` node-rebalancing paths into CBMC.
        let gate = ensure_privileged(action);
        if !action.is_privileged() {
            assert!(action.polkit_action_id().is_none());
            assert!(matches!(
                gate,
                Err(PrivilegeError::UnprivilegedAction(a)) if a as u8 == action as u8
            ));
        } else {
            assert!(gate.is_ok());
            assert!(action.polkit_action_id().is_some());
            if !probe.is_root && !probe.interactive && !probe.graphical {
                assert!(matches!(select_backend(probe), Backend::Refuse { .. }));
            }
        }
    }

    #[kani::proof]
    fn proof_select_backend_total_and_deterministic() {
        let probe = any_probe();
        let first = select_backend(probe);
        let second = select_backend(probe);
        // Compare variant tags and static reason pointers/lengths directly so
        // CBMC does not unwind builtin `memcmp` over `&'static str`.
        let same = match (first, second) {
            (Backend::AlreadyRoot, Backend::AlreadyRoot)
            | (Backend::Polkit, Backend::Polkit)
            | (Backend::Run0, Backend::Run0)
            | (Backend::Sudo, Backend::Sudo)
            | (Backend::OcapSocket, Backend::OcapSocket) => true,
            (Backend::Refuse { reason: a }, Backend::Refuse { reason: b }) => {
                a.len() == b.len() && core::ptr::eq(a.as_ptr(), b.as_ptr())
            }
            _ => false,
        };
        assert!(same);

        if probe.is_root {
            assert!(matches!(first, Backend::AlreadyRoot));
        } else if !probe.interactive && !probe.graphical {
            assert!(matches!(first, Backend::Refuse { .. }));
        } else if !probe.has_pkexec && !probe.has_run0 && !probe.has_sudo {
            assert!(matches!(first, Backend::Refuse { .. }));
        } else if probe.graphical && probe.has_pkexec {
            assert!(matches!(first, Backend::Polkit));
        }
    }

    #[kani::proof]
    #[kani::unwind(16)]
    fn proof_validate_executable_rejects_shells_and_traversal() {
        assert!(validate_executable("").is_err());
        assert!(validate_executable("rel").is_err());
        assert!(validate_executable("/a/../b").is_err());
        assert!(validate_executable("/a\0").is_err());
        assert!(validate_executable("/a\n").is_err());

        const SHELLS: [&str; 6] = [
            "/bin/sh",
            "/bin/bash",
            "/bin/dash",
            "/bin/zsh",
            "/bin/env",
            "/bin/exec",
        ];
        let idx: usize = kani::any();
        assert!(matches!(
            validate_executable(SHELLS[idx % SHELLS.len()]),
            Err(PrivilegeError::ForbiddenShellExecutable(_))
        ));
    }

    #[kani::proof]
    #[kani::unwind(16)]
    fn proof_validate_target_enforces_dev_prefix_fail_closed() {
        let requires_dev: bool = kani::any();
        let opt_in: bool = kani::any();
        let target = TargetPath {
            path: "/tmp/a".to_string(),
            requires_dev_prefix: requires_dev,
            allow_non_dev_opt_in: opt_in,
        };
        let res = validate_target(&target);
        if requires_dev && !opt_in {
            assert!(matches!(res, Err(PrivilegeError::NonDevTargetRefused(_))));
        } else {
            assert!(res.is_ok());
        }

        let traversal = TargetPath {
            path: "/dev/../x".to_string(),
            requires_dev_prefix: requires_dev,
            allow_non_dev_opt_in: opt_in,
        };
        assert!(matches!(
            validate_target(&traversal),
            Err(PrivilegeError::InvalidTargetPath(_))
        ));
    }

    #[kani::proof]
    #[kani::unwind(16)]
    fn proof_secret_flags_and_forbidden_env_rejected() {
        assert!(is_forbidden_secret_flag("--passphrase"));
        assert!(is_forbidden_secret_flag("--passphrase=x"));
        assert!(is_forbidden_secret_flag("--raw-key"));
        assert!(is_forbidden_secret_flag("--token=a"));
        assert!(!is_forbidden_secret_flag("--profile"));

        assert!(is_forbidden_env_key("LD_PRELOAD"));
        assert!(is_forbidden_env_key("ld_preload"));
        assert!(is_forbidden_env_key("PYTHONPATH"));
        assert!(!is_forbidden_env_key("WAYLAND_DISPLAY"));

        assert!(is_secret_env_name("ZFS_PASSPHRASE"));
        assert!(is_secret_env_name("API_TOKEN"));
        assert!(is_secret_env_name("MY_SECRET"));
        assert!(!is_secret_env_name("DISPLAY"));
    }
}
