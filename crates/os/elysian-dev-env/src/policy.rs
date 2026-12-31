//! Pure-safe policy validation for Elysian developer environments (`M45.2`).
//!
//! Every numeric bound and rule in this module mirrors the standalone Verus
//! proof `formal/verus/m45_2_dev_env_key_polkit.rs` so that CLI validation,
//! NixOS module assertions, and formal proofs share one contract.

/// Minimum passphrase length required for encrypted developer ED25519 keys.
pub const M45_MIN_PASSPHRASE_LEN: usize = 12;
/// Maximum accepted passphrase length to bound memory and argv/buffer handling.
pub const M45_MAX_PASSPHRASE_LEN: usize = 256;
/// Minimum OpenSSH KDF rounds (`ssh-keygen -a`).
pub const M45_MIN_KDF_ROUNDS: u32 = 100;
/// Maximum OpenSSH KDF rounds accepted without risking accidental DoS.
pub const M45_MAX_KDF_ROUNDS: u32 = 1000;
/// Minimum unprivileged loopback TCP port for SSH forwarding into L1.
pub const M45_MIN_UNPRIV_PORT: u16 = 1024;
/// Maximum TCP port number.
pub const M45_MAX_PORT: u16 = 65535;
/// Minimum vCPU count for an L1 sub-host VM.
pub const M45_MIN_VCPUS: u32 = 2;
/// Minimum guest RAM in MiB for an L1 sub-host VM.
pub const M45_MIN_MEMORY_MIB: u64 = 4096;
/// Minimum vhost-vsock guest CID.
pub const M45_MIN_VSOCK_CID: u32 = 3;
/// Private key file mode required for developer ED25519 keys.
pub const M45_PRIVKEY_MODE: u32 = 0o600;
/// Public key file mode required for staged developer ED25519 keys.
pub const M45_PUBKEY_MODE: u32 = 0o644;
/// Exact prefix required for Polkit `exec.path` helper pinning.
pub const POLKIT_STORE_PREFIX: &str = "/nix/store/";
/// Canonical Polkit action ID for L1 sub-host VM management.
pub const POLKIT_ACTION_SUBHOST_MANAGE: &str = "moe.dabney.elysian.subhost.manage";
/// Canonical Polkit action ID for non-destructive L1 sub-host VM restart.
pub const POLKIT_ACTION_RESTART: &str = "moe.dabney.elysian.subhost.restart";
/// Canonical Polkit action ID for enrolling a single developer ED25519 `.pub` key.
pub const POLKIT_ACTION_ENROLL_KEY: &str = "moe.dabney.elysian.subhost.enroll-key";
/// Canonical Polkit action ID for atomic decoupled L1 boot-slot updates.
pub const POLKIT_ACTION_UPDATE_BOOT: &str = "moe.dabney.elysian.subhost.update-boot";
/// Default runtime directory symlink to the pinned `elysian-subhost-enroll-key` helper.
pub const SYSTEM_ENROLL_HELPER_LINK: &str = "/run/current-system/sw/bin/elysian-subhost-enroll-key";
/// Default runtime directory symlink to the pinned `elysian-subhost-reset` helper.
pub const SYSTEM_RESET_HELPER_LINK: &str = "/run/current-system/sw/bin/elysian-subhost-reset";
/// Default runtime directory symlink to the pinned `elysian-subhost-restart` helper.
pub const SYSTEM_RESTART_HELPER_LINK: &str = "/run/current-system/sw/bin/elysian-subhost-restart";
/// Default runtime directory symlink to the pinned `elysian-subhost-update-boot` helper.
pub const SYSTEM_UPDATE_BOOT_HELPER_LINK: &str =
    "/run/current-system/sw/bin/elysian-subhost-update-boot";
/// Dedicated writable SSH agent socket filename under `$XDG_RUNTIME_DIR`.
pub const DEFAULT_DEV_AGENT_SOCK_NAME: &str = "elysian-dev-ssh-agent.sock";
/// Default SSH `ControlPersist` lifetime in seconds for multiplexed L1 sessions.
pub const SSH_CONTROL_PERSIST_SECS: u32 = 60;
/// OpenSSH `ControlPath` filename pattern under `$XDG_RUNTIME_DIR`.
pub const DEFAULT_SSH_CONTROL_PATTERN_NAME: &str = "elysian-dev-cm-%C";
/// Dedicated L1 host-key file pruned automatically on `reset --refresh-base`.
pub const DEFAULT_DEV_KNOWN_HOSTS_NAME: &str = "elysian_dev_known_hosts";
/// Required directory mode (`0700`) for SSH `ControlPath` runtime directories.
pub const M52_CONTROL_DIR_MODE: u32 = 0o700;
/// Default key filename placed inside `~/.ssh/`.
pub const DEFAULT_DEV_KEY_NAME: &str = "elysian_dev_ed25519";
/// Default SSH forwarding port on loopback.
pub const DEFAULT_SSH_PORT: u16 = 2222;
/// Default SSH username inside L1.
pub const DEFAULT_SSH_USER: &str = "elysian";
/// Default L1 state directory on hosts using the `agents` ZFS pool.
pub const DEFAULT_STATE_DIR: &str = "/agents/elysian/vms/subhost-l1";
/// Default runtime socket and seed directory.
pub const DEFAULT_RUNTIME_DIR: &str = "/run/elysian-subhost";

/// Legacy four-byte prefix rejected fail-closed in key paths and usernames.
/// Encoded numerically to avoid reproducing deprecated naming literals.
const LEGACY_PREFIX_BYTES: [u8; 4] = [0x63, 0x6f, 0x64, 0x61];

/// Protected PCI vendor:device IDs forbidden from passthrough (M28.6).
pub const DENIED_PCI_IDS: [&str; 2] = ["144d:a80a", "144d:a80c"];

/// Protected host path prefixes forbidden from destructive or passthrough ops.
pub const DENIED_PATH_PREFIXES: [&str; 6] = [
    "/boot",
    "/etc/nixos",
    "/var/lib/sbctl",
    "/dev/sdd",
    "/tmp",
    "/var/tmp",
];

/// Supported L2+ degraded-hardware and power-failure chaos scenarios.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChaosScenario {
    /// Simulated abrupt power loss followed by journal/ZFS replay check.
    PowerLoss,
    /// Simulated degraded storage latency and transient I/O errors.
    DegradedStorage,
    /// Simulated partial NVMe write-back flush interruption.
    FlushInterruption,
    /// Simulated NIC link flap during L1/L2 sync.
    LinkFlap,
}

impl ChaosScenario {
    /// Parses a scenario token strictly without fuzzy matching.
    pub fn parse(raw: &str) -> Result<Self, PolicyError> {
        match raw {
            "power-loss" => Ok(Self::PowerLoss),
            "degraded-storage" => Ok(Self::DegradedStorage),
            "flush-interruption" => Ok(Self::FlushInterruption),
            "link-flap" => Ok(Self::LinkFlap),
            _ => Err(PolicyError::InvalidChaosScenario),
        }
    }

    /// Returns the canonical CLI name for the scenario.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::PowerLoss => "power-loss",
            Self::DegradedStorage => "degraded-storage",
            Self::FlushInterruption => "flush-interruption",
            Self::LinkFlap => "link-flap",
        }
    }
}

/// Askpass selection mode for Polkit-aware SSH key unlocking.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AskpassMode {
    /// Desktop session with graphical askpass helper (`SSH_ASKPASS_REQUIRE=prefer`).
    Desktop,
    /// Headless terminal or SSH session using CLI/TUI prompt fallback.
    Headless,
}

/// Errors returned by pure-safe policy checks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PolicyError {
    /// Passphrase is empty or shorter than [`M45_MIN_PASSPHRASE_LEN`].
    PassphraseTooShort,
    /// Passphrase exceeds [`M45_MAX_PASSPHRASE_LEN`].
    PassphraseTooLong,
    /// Passphrase contains ASCII control characters.
    PassphraseControlByte,
    /// KDF round count is outside `[M45_MIN_KDF_ROUNDS, M45_MAX_KDF_ROUNDS]`.
    InvalidKdfRounds,
    /// Key path is empty, relative, or contains traversal/forbidden tokens.
    InvalidKeyPath,
    /// Key path or identifier uses a forbidden legacy name prefix.
    ForbiddenLegacyName,
    /// Key path points into `/nix/store/`, where private keys are forbidden.
    StoreSecretForbidden,
    /// Path targets a protected host path or M28.6 storage denylist entry.
    DeniedHostPath,
    /// PCI ID matches the M28.6 storage denylist or is malformed.
    DeniedPciId,
    /// ZFS dataset targets `rpool` or uses unsafe characters.
    DeniedDataset,
    /// SSH port is privileged (`< 1024`).
    PrivilegedPort,
    /// Username is empty or contains invalid characters.
    InvalidUsername,
    /// Polkit action ID does not match the scoped `moe.dabney.elysian.*` prefix.
    InvalidPolkitAction,
    /// Polkit helper executable path is not pinned under `/nix/store/`.
    InvalidPolkitHelper,
    /// VM sizing violates minimum safety bounds (`vcpus >= 2`, `memoryMiB >= 4096`).
    InvalidVmSizing,
    /// vhost-vsock CID is below [`M45_MIN_VSOCK_CID`].
    InvalidVsockCid,
    /// File permissions do not match required least-privilege mode.
    InvalidKeyMode,
    /// L2 chaos scenario token is unrecognized.
    InvalidChaosScenario,
    /// Flake reference is empty or contains shell/control characters.
    InvalidFlakeRef,
    /// Key comment contains control characters or excessive length.
    InvalidComment,
    /// SSH agent Unix socket path is not a safe path under `/run/`.
    InvalidAgentSocket,
}

/// Returns `true` if `raw` contains the legacy four-byte prefix (ASCII CI).
pub fn contains_legacy_prefix(raw: &str) -> bool {
    let bytes = raw.as_bytes();
    if bytes.len() < LEGACY_PREFIX_BYTES.len() {
        return false;
    }
    let mut i = 0;
    while i + LEGACY_PREFIX_BYTES.len() <= bytes.len() {
        let mut matched = true;
        let mut j = 0;
        while j < LEGACY_PREFIX_BYTES.len() {
            if bytes[i + j].to_ascii_lowercase() != LEGACY_PREFIX_BYTES[j] {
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

/// Checks whether a byte slice is free of ASCII control characters (`< 0x20` or `0x7f`).
pub const fn has_no_control_bytes(bytes: &[u8]) -> bool {
    let mut i = 0;
    while i < bytes.len() {
        let b = bytes[i];
        if b < 0x20 || b == 0x7f {
            return false;
        }
        i += 1;
    }
    true
}

/// Checks whether `raw` contains `..`, `.zfs`, backslashes, or commas.
pub fn has_unsafe_path_tokens(raw: &str) -> bool {
    if raw.contains('\\') || raw.contains(',') || !has_no_control_bytes(raw.as_bytes()) {
        return true;
    }
    raw.split('/')
        .any(|seg| seg == ".." || seg.eq_ignore_ascii_case(".zfs"))
}

/// Validates a passphrase used to encrypt a developer ED25519 keypair.
pub fn validate_passphrase(passphrase: &str) -> Result<(), PolicyError> {
    let bytes = passphrase.as_bytes();
    if bytes.len() < M45_MIN_PASSPHRASE_LEN {
        return Err(PolicyError::PassphraseTooShort);
    }
    if bytes.len() > M45_MAX_PASSPHRASE_LEN {
        return Err(PolicyError::PassphraseTooLong);
    }
    if !has_no_control_bytes(bytes) {
        return Err(PolicyError::PassphraseControlByte);
    }
    Ok(())
}

/// Validates the OpenSSH KDF round count (`ssh-keygen -a`).
pub const fn validate_kdf_rounds(rounds: u32) -> Result<(), PolicyError> {
    if rounds < M45_MIN_KDF_ROUNDS || rounds > M45_MAX_KDF_ROUNDS {
        return Err(PolicyError::InvalidKdfRounds);
    }
    Ok(())
}

/// Validates a developer key file path (private key path; `.pub` derived from it).
pub fn validate_dev_key_path(path: &str) -> Result<(), PolicyError> {
    if path.is_empty() || !path.starts_with('/') || path.ends_with('/') {
        return Err(PolicyError::InvalidKeyPath);
    }
    if has_unsafe_path_tokens(path) {
        return Err(PolicyError::InvalidKeyPath);
    }
    if contains_legacy_prefix(path) {
        return Err(PolicyError::ForbiddenLegacyName);
    }
    if path == "/nix/store" || path.starts_with("/nix/store/") {
        return Err(PolicyError::StoreSecretForbidden);
    }
    if matches_denied_prefix(path) {
        return Err(PolicyError::DeniedHostPath);
    }
    Ok(())
}

/// Returns `true` if `path` matches or lies beneath a protected host prefix.
pub fn matches_denied_prefix(path: &str) -> bool {
    let mut i = 0;
    while i < DENIED_PATH_PREFIXES.len() {
        let prefix = DENIED_PATH_PREFIXES[i];
        if path == prefix {
            return true;
        }
        if let Some(rest) = path.strip_prefix(prefix)
            && rest.starts_with('/')
        {
            return true;
        }
        i += 1;
    }
    false
}

/// Validates an ED25519 key comment.
pub fn validate_key_comment(comment: &str) -> Result<(), PolicyError> {
    if comment.is_empty() || comment.len() > 128 || !has_no_control_bytes(comment.as_bytes()) {
        return Err(PolicyError::InvalidComment);
    }
    if contains_legacy_prefix(comment) {
        return Err(PolicyError::ForbiddenLegacyName);
    }
    Ok(())
}

/// Validates private/public file modes (`0600` private, `0644` public).
pub const fn validate_key_modes(priv_mode: u32, pub_mode: u32) -> Result<(), PolicyError> {
    if (priv_mode & 0o777) != M45_PRIVKEY_MODE || (pub_mode & 0o777) != M45_PUBKEY_MODE {
        return Err(PolicyError::InvalidKeyMode);
    }
    Ok(())
}

/// Validates a host runtime directory (must be under `/run/` without traversal).
pub fn validate_runtime_dir(path: &str) -> Result<(), PolicyError> {
    if !path.starts_with("/run/") || path == "/run/" || has_unsafe_path_tokens(path) {
        return Err(PolicyError::DeniedHostPath);
    }
    if contains_legacy_prefix(path) {
        return Err(PolicyError::ForbiddenLegacyName);
    }
    Ok(())
}

/// Validates a dedicated writable SSH agent Unix socket path under `/run/`.
pub fn validate_agent_socket_path(path: &str) -> Result<(), PolicyError> {
    if !path.starts_with("/run/") || path == "/run/" || path.ends_with('/') {
        return Err(PolicyError::InvalidAgentSocket);
    }
    if has_unsafe_path_tokens(path) || path.contains(' ') || path.contains('\t') {
        return Err(PolicyError::InvalidAgentSocket);
    }
    if contains_legacy_prefix(path) {
        return Err(PolicyError::ForbiddenLegacyName);
    }
    Ok(())
}

/// Computes the default dedicated writable SSH agent socket path.
///
/// Prefers `$XDG_RUNTIME_DIR/elysian-dev-ssh-agent.sock` when valid under
/// `/run/`, otherwise falls back to `/run/user/<uid>/elysian-dev-ssh-agent.sock`.
pub fn default_agent_socket_path(
    xdg_runtime_dir: Option<&str>,
    uid: Option<u32>,
) -> Option<String> {
    if let Some(dir) = xdg_runtime_dir {
        let trimmed = dir.trim_end_matches('/');
        let candidate = format!("{trimmed}/{DEFAULT_DEV_AGENT_SOCK_NAME}");
        if validate_agent_socket_path(&candidate).is_ok() {
            return Some(candidate);
        }
    }
    if let Some(id) = uid {
        let candidate = format!("/run/user/{id}/{DEFAULT_DEV_AGENT_SOCK_NAME}");
        if validate_agent_socket_path(&candidate).is_ok() {
            return Some(candidate);
        }
    }
    None
}

/// Validates that an SSH `ControlPath` runtime directory is not a symlink and has mode `0700`.
#[must_use]
pub const fn validate_control_dir_perms(mode: u32, is_symlink: bool) -> bool {
    !is_symlink && (mode & 0o777) == M52_CONTROL_DIR_MODE
}

/// Validates a dedicated `known_hosts` path under `/run/`.
pub fn is_safe_known_hosts_path(path: &str) -> bool {
    path.starts_with("/run/")
        && !path.ends_with('/')
        && !has_unsafe_path_tokens(path)
        && !contains_legacy_prefix(path)
        && (path.ends_with("/elysian_dev_known_hosts") || path.ends_with("/known_hosts"))
}

/// Computes the default multiplexed SSH `ControlPath` under `$XDG_RUNTIME_DIR`.
pub fn default_control_path(xdg_runtime_dir: Option<&str>, uid: Option<u32>) -> Option<String> {
    if let Some(dir) = xdg_runtime_dir {
        let trimmed = dir.trim_end_matches('/');
        let candidate = format!("{trimmed}/{DEFAULT_SSH_CONTROL_PATTERN_NAME}");
        if validate_agent_socket_path(&candidate).is_ok() {
            return Some(candidate);
        }
    }
    if let Some(id) = uid {
        let candidate = format!("/run/user/{id}/{DEFAULT_SSH_CONTROL_PATTERN_NAME}");
        if validate_agent_socket_path(&candidate).is_ok() {
            return Some(candidate);
        }
    }
    None
}

/// Computes the default dedicated `elysian_dev_known_hosts` path under `$XDG_RUNTIME_DIR`.
pub fn default_known_hosts_path(xdg_runtime_dir: Option<&str>, uid: Option<u32>) -> Option<String> {
    if let Some(dir) = xdg_runtime_dir {
        let trimmed = dir.trim_end_matches('/');
        let candidate = format!("{trimmed}/{DEFAULT_DEV_KNOWN_HOSTS_NAME}");
        if is_safe_known_hosts_path(&candidate) {
            return Some(candidate);
        }
    }
    if let Some(id) = uid {
        let candidate = format!("/run/user/{id}/{DEFAULT_DEV_KNOWN_HOSTS_NAME}");
        if is_safe_known_hosts_path(&candidate) {
            return Some(candidate);
        }
    }
    None
}

/// Returns `true` when an existing keypair is complete and satisfies `0600`/`0644`.
pub const fn is_valid_existing_keypair(
    priv_exists: bool,
    pub_exists: bool,
    priv_mode: u32,
    pub_mode: u32,
) -> bool {
    priv_exists
        && pub_exists
        && (priv_mode & 0o777) == M45_PRIVKEY_MODE
        && (pub_mode & 0o777) == M45_PUBKEY_MODE
}

/// Validates a mutable VM state directory (must never live in `/tmp`, `rpool`,
/// `/boot`, `/etc/nixos`, `/var/lib/sbctl`, `/dev/sdd`, or `/nix/store`).
pub fn validate_state_dir(path: &str) -> Result<(), PolicyError> {
    if !path.starts_with('/') || path == "/" || has_unsafe_path_tokens(path) {
        return Err(PolicyError::DeniedHostPath);
    }
    if matches_denied_prefix(path) {
        return Err(PolicyError::DeniedHostPath);
    }
    if path == "/nix/store" || path.starts_with("/nix/store/") {
        return Err(PolicyError::StoreSecretForbidden);
    }
    if path.split('/').any(|seg| seg.eq_ignore_ascii_case("rpool")) {
        return Err(PolicyError::DeniedDataset);
    }
    if contains_legacy_prefix(path) {
        return Err(PolicyError::ForbiddenLegacyName);
    }
    Ok(())
}

/// Validates a target path for L2+ chaos simulations (strictly confined to VM
/// scratch/test paths and never host root/boot/rpool/NVMe).
pub fn validate_chaos_target(path: &str) -> Result<(), PolicyError> {
    validate_state_dir(path)?;
    if path.starts_with("/dev/") {
        return Err(PolicyError::DeniedHostPath);
    }
    Ok(())
}

/// Validates a ZFS dataset name against `rpool` and unsafe tokens.
pub fn validate_zfs_dataset(dataset: &str) -> Result<(), PolicyError> {
    if dataset.is_empty()
        || dataset.starts_with('/')
        || dataset.ends_with('/')
        || has_unsafe_path_tokens(dataset)
    {
        return Err(PolicyError::DeniedDataset);
    }
    let first = dataset.split('/').next().unwrap_or("");
    if first.eq_ignore_ascii_case("rpool") || first.is_empty() {
        return Err(PolicyError::DeniedDataset);
    }
    if contains_legacy_prefix(dataset) {
        return Err(PolicyError::ForbiddenLegacyName);
    }
    let valid_chars = dataset
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b'/'));
    if !valid_chars {
        return Err(PolicyError::DeniedDataset);
    }
    Ok(())
}

/// Validates a PCI `vendor:device` ID against format and M28.6 storage denylist.
pub fn validate_passthrough_pci_id(pci_id: &str) -> Result<(), PolicyError> {
    let bytes = pci_id.as_bytes();
    if bytes.len() != 9 || bytes[4] != b':' {
        return Err(PolicyError::DeniedPciId);
    }
    let valid_hex = bytes
        .iter()
        .enumerate()
        .all(|(i, b)| i == 4 || b.is_ascii_hexdigit());
    if !valid_hex {
        return Err(PolicyError::DeniedPciId);
    }
    let lower = pci_id.to_ascii_lowercase();
    if DENIED_PCI_IDS.iter().any(|denied| *denied == lower) {
        return Err(PolicyError::DeniedPciId);
    }
    Ok(())
}

/// Validates an unprivileged loopback SSH forwarding port.
pub const fn validate_ssh_port(port: u16) -> Result<(), PolicyError> {
    if port < M45_MIN_UNPRIV_PORT {
        return Err(PolicyError::PrivilegedPort);
    }
    Ok(())
}

/// Validates a POSIX username used for SSH or Polkit delegation.
pub fn validate_username(user: &str) -> Result<(), PolicyError> {
    if user.is_empty() || user.len() > 32 {
        return Err(PolicyError::InvalidUsername);
    }
    if contains_legacy_prefix(user) {
        return Err(PolicyError::ForbiddenLegacyName);
    }
    let bytes = user.as_bytes();
    if !(bytes[0].is_ascii_lowercase() || bytes[0] == b'_') {
        return Err(PolicyError::InvalidUsername);
    }
    let rest_ok = bytes
        .iter()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'_' || *b == b'-');
    if !rest_ok {
        return Err(PolicyError::InvalidUsername);
    }
    Ok(())
}

/// Selects and validates a pinned Polkit helper path with strict precedence:
/// explicit CLI flag, non-empty environment override, then canonicalized system link.
///
/// Always enforces `/nix/store/...` pinning via [`validate_polkit_rule`] before
/// returning a helper path.
pub fn select_polkit_helper_path(
    action_id: &str,
    explicit: Option<&str>,
    env_val: Option<&str>,
    canonical_fallback: Option<&str>,
) -> Result<Option<String>, PolicyError> {
    let candidate = explicit
        .filter(|s| !s.is_empty())
        .or_else(|| env_val.filter(|s| !s.is_empty()))
        .or_else(|| canonical_fallback.filter(|s| !s.is_empty()));
    match candidate {
        Some(path) => {
            validate_polkit_rule(action_id, path)?;
            Ok(Some(path.to_string()))
        }
        None => Ok(None),
    }
}

/// Validates a Polkit action ID and helper executable path.
pub fn validate_polkit_rule(action_id: &str, helper_path: &str) -> Result<(), PolicyError> {
    if !action_id.starts_with("moe.dabney.elysian.")
        || action_id.len() <= "moe.dabney.elysian.".len()
        || !action_id
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'.' || b == b'-')
    {
        return Err(PolicyError::InvalidPolkitAction);
    }
    if !helper_path.starts_with(POLKIT_STORE_PREFIX)
        || helper_path.len() <= POLKIT_STORE_PREFIX.len()
        || has_unsafe_path_tokens(helper_path)
        || helper_path.contains("//")
        || helper_path.contains("/./")
        || helper_path.ends_with("/.")
        || helper_path.contains(' ')
        || helper_path.contains('\t')
    {
        return Err(PolicyError::InvalidPolkitHelper);
    }
    Ok(())
}

/// Validates VM sizing parameters (`vcpus`, `memory_mib`, `vsock_cid`).
pub const fn validate_vm_sizing(
    vcpus: u32,
    memory_mib: u64,
    vsock_cid: u32,
) -> Result<(), PolicyError> {
    if vcpus < M45_MIN_VCPUS || memory_mib < M45_MIN_MEMORY_MIB {
        return Err(PolicyError::InvalidVmSizing);
    }
    if vsock_cid < M45_MIN_VSOCK_CID {
        return Err(PolicyError::InvalidVsockCid);
    }
    Ok(())
}

/// Validates an L1 self-update flake reference string using a strict safe ASCII allowlist.
pub fn validate_flake_ref(flake_ref: &str) -> Result<(), PolicyError> {
    let bytes = flake_ref.as_bytes();
    if bytes.is_empty()
        || bytes.len() > 256
        || bytes[0] == b'-'
        || !bytes.iter().all(|&b| {
            b.is_ascii_alphanumeric()
                || matches!(
                    b,
                    b'.' | b'_' | b':' | b'/' | b'#' | b'@' | b'+' | b'=' | b',' | b'-'
                )
        })
    {
        return Err(PolicyError::InvalidFlakeRef);
    }
    if contains_legacy_prefix(flake_ref) {
        return Err(PolicyError::ForbiddenLegacyName);
    }
    Ok(())
}

/// Selects graphical vs headless askpass mode from session indicator booleans.
pub const fn select_askpass_mode(has_display: bool, has_askpass_bin: bool) -> AskpassMode {
    if has_display && has_askpass_bin {
        AskpassMode::Desktop
    } else {
        AskpassMode::Headless
    }
}

/// Validates an `ssh-ed25519` or `sk-ssh-ed25519@openssh.com` public key line.
pub fn validate_ed25519_public_key(line: &str) -> bool {
    if !has_no_control_bytes(line.as_bytes()) || line.contains('\t') {
        return false;
    }
    let mut parts = line.split(' ');
    let kind = match parts.next() {
        Some(k) if k == "ssh-ed25519" || k == "sk-ssh-ed25519@openssh.com" => k,
        _ => return false,
    };
    let _ = kind;
    let body = match parts.next() {
        Some(b) if b.len() >= 20 => b,
        _ => return false,
    };
    let body_ok = body
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'='));
    if !body_ok {
        return false;
    }
    // At most one trailing comment without forced options prefix.
    if let Some(comment) = parts.next()
        && (comment.is_empty() || contains_legacy_prefix(comment))
    {
        return false;
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn passphrase_bounds_and_control_bytes() {
        assert_eq!(
            validate_passphrase(""),
            Err(PolicyError::PassphraseTooShort)
        );
        assert_eq!(
            validate_passphrase("shortpass"),
            Err(PolicyError::PassphraseTooShort)
        );
        assert!(validate_passphrase("twelve-chars").is_ok());
        assert!(validate_passphrase("strong-passphrase-2026").is_ok());
        assert_eq!(
            validate_passphrase("has-newline\ninside"),
            Err(PolicyError::PassphraseControlByte)
        );
        let too_long = "a".repeat(M45_MAX_PASSPHRASE_LEN + 1);
        assert_eq!(
            validate_passphrase(&too_long),
            Err(PolicyError::PassphraseTooLong)
        );
    }

    #[test]
    fn legacy_prefix_is_rejected_case_insensitively() {
        let mut legacy_path = String::from("/home/dev/.ssh/");
        legacy_path.push('C');
        legacy_path.push('o');
        legacy_path.push('D');
        legacy_path.push('a');
        legacy_path.push_str("_id_ed25519");
        assert_eq!(
            validate_dev_key_path(&legacy_path),
            Err(PolicyError::ForbiddenLegacyName)
        );
        assert!(validate_dev_key_path("/home/dev/.ssh/elysian_dev_ed25519").is_ok());
    }

    #[test]
    fn store_paths_and_m28_6_denylist_are_blocked() {
        assert_eq!(
            validate_dev_key_path("/nix/store/abc/elysian_dev_ed25519"),
            Err(PolicyError::StoreSecretForbidden)
        );
        assert_eq!(
            validate_passthrough_pci_id("144d:a80a"),
            Err(PolicyError::DeniedPciId)
        );
        assert_eq!(
            validate_passthrough_pci_id("144D:A80C"),
            Err(PolicyError::DeniedPciId)
        );
        assert!(validate_passthrough_pci_id("10de:2684").is_ok());
        assert_eq!(
            validate_state_dir("/boot/efi"),
            Err(PolicyError::DeniedHostPath)
        );
        assert_eq!(
            validate_state_dir("/tmp/vm"),
            Err(PolicyError::DeniedHostPath)
        );
        assert_eq!(
            validate_state_dir("/rpool/vm"),
            Err(PolicyError::DeniedDataset)
        );
        assert_eq!(
            validate_zfs_dataset("rpool/ROOT/nixos"),
            Err(PolicyError::DeniedDataset)
        );
        assert!(validate_zfs_dataset("agents/elysian/vms/subhost-l1").is_ok());
        assert_eq!(
            validate_chaos_target("/dev/sdd"),
            Err(PolicyError::DeniedHostPath)
        );
        assert_eq!(
            validate_chaos_target("/dev/nvme0n1"),
            Err(PolicyError::DeniedHostPath)
        );
        assert!(validate_chaos_target("/agents/elysian/vms/subhost-l1/chaos").is_ok());
    }

    #[test]
    fn polkit_pinning_and_modes() {
        assert!(
            validate_polkit_rule(
                POLKIT_ACTION_SUBHOST_MANAGE,
                "/nix/store/0123456789abcdef-elysian-subhost-ctl/bin/elysian-subhost-ctl"
            )
            .is_ok()
        );
        assert_eq!(
            validate_polkit_rule("org.freedesktop.evil", "/nix/store/x/bin/x"),
            Err(PolicyError::InvalidPolkitAction)
        );
        assert_eq!(
            validate_polkit_rule(POLKIT_ACTION_SUBHOST_MANAGE, "/usr/bin/env"),
            Err(PolicyError::InvalidPolkitHelper)
        );
        assert_eq!(
            validate_polkit_rule(POLKIT_ACTION_SUBHOST_MANAGE, "/nix/store//x/bin/x"),
            Err(PolicyError::InvalidPolkitHelper)
        );
        assert_eq!(
            validate_polkit_rule(POLKIT_ACTION_SUBHOST_MANAGE, "/nix/store/./x/bin/x"),
            Err(PolicyError::InvalidPolkitHelper)
        );
        assert!(validate_key_modes(0o600, 0o644).is_ok());
        assert_eq!(
            validate_key_modes(0o644, 0o644),
            Err(PolicyError::InvalidKeyMode)
        );
        assert_eq!(
            validate_key_modes(0o600, 0o600),
            Err(PolicyError::InvalidKeyMode)
        );
    }

    #[test]
    fn askpass_and_public_key_validation() {
        assert_eq!(select_askpass_mode(true, true), AskpassMode::Desktop);
        assert_eq!(select_askpass_mode(true, false), AskpassMode::Headless);
        assert_eq!(select_askpass_mode(false, true), AskpassMode::Headless);
        assert!(validate_ed25519_public_key(
            "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIMockKeyDataForUnitTestsOnly dev@elysian"
        ));
        assert!(!validate_ed25519_public_key(
            "command=\"/bin/sh\" ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIMockKeyDataForUnitTestsOnly"
        ));
    }

    #[test]
    fn agent_socket_and_idempotent_keypair_checks() {
        assert_eq!(
            default_agent_socket_path(Some("/run/user/1000"), None),
            Some(String::from("/run/user/1000/elysian-dev-ssh-agent.sock"))
        );
        assert_eq!(
            default_agent_socket_path(Some("/tmp/bad"), Some(1000)),
            Some(String::from("/run/user/1000/elysian-dev-ssh-agent.sock"))
        );
        assert_eq!(
            validate_agent_socket_path("/tmp/agent.sock"),
            Err(PolicyError::InvalidAgentSocket)
        );
        assert_eq!(
            validate_agent_socket_path("/run/user/1000/../escape.sock"),
            Err(PolicyError::InvalidAgentSocket)
        );
        assert!(is_valid_existing_keypair(true, true, 0o600, 0o644));
        assert!(!is_valid_existing_keypair(true, false, 0o600, 0o644));
        assert!(!is_valid_existing_keypair(true, true, 0o644, 0o644));
    }

    #[test]
    fn polkit_helper_auto_resolution_precedence_and_pinning() {
        let store_env = "/nix/store/111-elysian-subhost-reset/bin/elysian-subhost-reset";
        let store_fb = "/nix/store/222-elysian-subhost-reset/bin/elysian-subhost-reset";
        let store_cli = "/nix/store/333-elysian-subhost-reset/bin/elysian-subhost-reset";
        assert_eq!(
            select_polkit_helper_path(
                POLKIT_ACTION_SUBHOST_MANAGE,
                Some(store_cli),
                Some(store_env),
                Some(store_fb),
            ),
            Ok(Some(store_cli.to_string()))
        );
        assert_eq!(
            select_polkit_helper_path(
                POLKIT_ACTION_SUBHOST_MANAGE,
                None,
                Some(store_env),
                Some(store_fb),
            ),
            Ok(Some(store_env.to_string()))
        );
        assert_eq!(
            select_polkit_helper_path(POLKIT_ACTION_SUBHOST_MANAGE, None, Some(""), Some(store_fb)),
            Ok(Some(store_fb.to_string()))
        );
        assert_eq!(
            select_polkit_helper_path(POLKIT_ACTION_SUBHOST_MANAGE, None, None, None),
            Ok(None)
        );
        assert_eq!(
            select_polkit_helper_path(
                POLKIT_ACTION_ENROLL_KEY,
                None,
                Some("/run/current-system/sw/bin/elysian-subhost-enroll-key"),
                Some(store_fb),
            ),
            Err(PolicyError::InvalidPolkitHelper)
        );
        assert_eq!(
            select_polkit_helper_path(
                POLKIT_ACTION_SUBHOST_MANAGE,
                None,
                None,
                Some("/usr/local/bin/evil"),
            ),
            Err(PolicyError::InvalidPolkitHelper)
        );
    }
}
