//! Core policy validation rules mirroring `nix/modules/uutils-coreutils.nix`
//! and `formal/verus/uutils_compat_policy.rs`.

use std::collections::BTreeSet;

/// Maximum number of explicit entries permitted in `fallbackToGnu`.
pub const MAX_FALLBACK_ENTRIES: usize = 64;

/// Maximum byte length permitted for a canonical `/nix/store/` binary path.
pub const MAX_PATH_BYTES: usize = 256;

/// Maximum byte length permitted for a bare POSIX utility name.
pub const MAX_UTILITY_NAME_BYTES: usize = 64;

/// Maximum number of cases allowed in a single differential compatibility baseline.
pub const MAX_COMPAT_CASES: usize = 256;

/// Minimum acceptable parity score in basis points (`95.00%`).
pub const MIN_PARITY_BPS: u32 = 9500;

/// Full parity score in basis points (`100.00%`).
pub const FULL_PARITY_BPS: u32 = 10000;

/// Length of a Nix store base32 hash prefix.
const NIX_HASH_LEN: usize = 32;

/// Canonical Nix store prefix required for pinned fallback binaries.
const NIX_STORE_PREFIX: &[u8] = b"/nix/store/";

/// Progressive rollout tier for the `uutils` coreutils NixOS module.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RolloutMode {
    /// Override `PATH` via `lib.hiPrio` without altering `stdenv`.
    PathOverride,
    /// Publish policy metadata and systemd global mode marker alongside `PATH` override.
    ElysianServices,
    /// Strictest L1 VM tier requiring canonical `/nix/store/` paths for every fallback.
    StrictL1Vm,
}

impl RolloutMode {
    /// Parses a rollout mode name from CLI or JSON metadata.
    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "path-override" => Some(Self::PathOverride),
            "elysian-services" => Some(Self::ElysianServices),
            "strict-l1-vm" => Some(Self::StrictL1Vm),
            _ => None,
        }
    }

    /// Returns the monotonic strictness rank (`0 <= 1 <= 2`).
    pub const fn strictness_rank(self) -> u8 {
        match self {
            Self::PathOverride => 0,
            Self::ElysianServices => 1,
            Self::StrictL1Vm => 2,
        }
    }
}

/// Utility family covered by the tiered rollout.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UtilityTier {
    /// Core `uutils-coreutils-noprefix` package.
    Coreutils,
    /// Opt-in `uutils-findutils` package (`find`, `xargs`, `locate`, `updatedb`).
    Findutils,
    /// Opt-in `uutils-diffutils` package (`cmp`, `diff`).
    Diffutils,
}

/// Validated policy configuration for a NixOS deployment.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PolicyConfig {
    /// Progressive rollout mode.
    pub mode: RolloutMode,
    /// Must always remain `false`; `stdenv` overrides are forbidden.
    pub stdenv_override: bool,
    /// Whether `uutils-findutils` is explicitly enabled.
    pub enable_findutils: bool,
    /// Whether `uutils-diffutils` is explicitly enabled.
    pub enable_diffutils: bool,
    /// Explicit GNU fallback entries (bare names or canonical `/nix/store/.../bin/...` paths).
    pub fallback_to_gnu: Vec<String>,
    /// Effective `PATH` string to audit for hijacking vectors.
    pub path_env: String,
}

/// Errors produced when validating a `uutils` rollout policy.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PolicyError {
    /// `stdenv_override` was set to `true`.
    StdenvOverrideForbidden,
    /// `fallbackToGnu` exceeded [`MAX_FALLBACK_ENTRIES`].
    TooManyFallbacks,
    /// Two entries in `fallbackToGnu` resolved to the same utility name.
    DuplicateFallback(String),
    /// A fallback entry failed bare-name or canonical Nix-store binary validation.
    InvalidFallbackEntry(String),
    /// `strict-l1-vm` mode received a non-canonical bare name fallback entry.
    StrictModeRequiresStorePath(String),
    /// `PATH` contained an empty segment, relative path, traversal, or writable temp directory.
    UnsafePathEnv,
}

const fn is_nix_base32(b: u8) -> bool {
    matches!(b, b'0'..=b'9' | b'a'..=b'd' | b'f'..=b'n' | b'p'..=b's' | b'v'..=b'z')
}

const fn is_safe_path_char(b: u8) -> bool {
    matches!(b, b'0'..=b'9' | b'A'..=b'Z' | b'a'..=b'z' | b'.' | b'_' | b'+' | b'-')
}

const fn is_safe_util_char(b: u8) -> bool {
    matches!(b, b'0'..=b'9' | b'a'..=b'z' | b'.' | b'_' | b'+' | b'-')
}

const fn has_disallowed_control_or_sep(bytes: &[u8]) -> bool {
    let mut i = 0;
    while i < bytes.len() {
        let b = bytes[i];
        if b < 0x21 || b == 0x7f || b == b'\\' || b == b':' {
            return true;
        }
        i += 1;
    }
    false
}

/// Returns `true` iff `path` is a canonical `/nix/store/<32-base32>-<pkg>/bin/<tool>` path
/// with no traversal segments, duplicate slashes, backslashes, colons, whitespace, or control bytes.
pub const fn is_nix_store_binary_path(path: &str) -> bool {
    is_nix_store_binary_path_bytes(path.as_bytes())
}

/// Byte-slice implementation of [`is_nix_store_binary_path`].
pub const fn is_nix_store_binary_path_bytes(bytes: &[u8]) -> bool {
    if bytes.is_empty() || bytes.len() > MAX_PATH_BYTES {
        return false;
    }
    if has_disallowed_control_or_sep(bytes) {
        return false;
    }
    if bytes.len() <= NIX_STORE_PREFIX.len() + NIX_HASH_LEN + 1 + 5 + 1 {
        return false;
    }
    let mut i = 0;
    while i < NIX_STORE_PREFIX.len() {
        if bytes[i] != NIX_STORE_PREFIX[i] {
            return false;
        }
        i += 1;
    }
    let hash_start = NIX_STORE_PREFIX.len();
    let hash_end = hash_start + NIX_HASH_LEN;
    i = hash_start;
    while i < hash_end {
        if !is_nix_base32(bytes[i]) {
            return false;
        }
        i += 1;
    }
    if bytes[hash_end] != b'-' {
        return false;
    }
    let pkg_start = hash_end + 1;
    let mut pkg_end = pkg_start;
    while pkg_end < bytes.len() && bytes[pkg_end] != b'/' {
        if !is_safe_path_char(bytes[pkg_end]) {
            return false;
        }
        pkg_end += 1;
    }
    let pkg_len = pkg_end - pkg_start;
    if pkg_len == 0 {
        return false;
    }
    if (pkg_len == 1 && bytes[pkg_start] == b'.')
        || (pkg_len == 2 && bytes[pkg_start] == b'.' && bytes[pkg_start + 1] == b'.')
    {
        return false;
    }
    // Expect exact "/bin/" after package directory.
    if pkg_end + 5 >= bytes.len() {
        return false;
    }
    if bytes[pkg_end] != b'/'
        || bytes[pkg_end + 1] != b'b'
        || bytes[pkg_end + 2] != b'i'
        || bytes[pkg_end + 3] != b'n'
        || bytes[pkg_end + 4] != b'/'
    {
        return false;
    }
    let tool_start = pkg_end + 5;
    let tool_len = bytes.len() - tool_start;
    if tool_len == 0 {
        return false;
    }
    if (tool_len == 1 && bytes[tool_start] == b'.')
        || (tool_len == 2 && bytes[tool_start] == b'.' && bytes[tool_start + 1] == b'.')
    {
        return false;
    }
    i = tool_start;
    while i < bytes.len() {
        if !is_safe_path_char(bytes[i]) {
            return false;
        }
        i += 1;
    }
    true
}

/// Returns `true` iff `name` is a safe bare utility name (`[a-z0-9][a-z0-9._+-]{0,63}`)
/// with no slashes, `..`, whitespace, or control bytes.
pub const fn is_safe_utility_name(name: &str) -> bool {
    is_safe_utility_name_bytes(name.as_bytes())
}

/// Byte-slice implementation of [`is_safe_utility_name`].
pub const fn is_safe_utility_name_bytes(bytes: &[u8]) -> bool {
    if bytes.is_empty() || bytes.len() > MAX_UTILITY_NAME_BYTES {
        return false;
    }
    if !matches!(bytes[0], b'a'..=b'z' | b'0'..=b'9') {
        return false;
    }
    let mut i = 0;
    while i < bytes.len() {
        let b = bytes[i];
        if !is_safe_util_char(b) {
            return false;
        }
        if i + 1 < bytes.len() && b == b'.' && bytes[i + 1] == b'.' {
            return false;
        }
        i += 1;
    }
    true
}

/// Validates a `PATH` environment string against hijack and traversal vectors.
///
/// Rejects empty `PATH`, empty segments (`::`, leading/trailing `:`), relative entries,
/// `.` or `..` segments, backslashes, control bytes, whitespace, and world-writable temp roots
/// (`/tmp`, `/var/tmp`, `/dev/shm`). In [`RolloutMode::StrictL1Vm`], every segment must reside
/// under `/nix/store/`.
pub fn is_safe_path_env(mode: RolloutMode, path_env: &str) -> bool {
    if path_env.is_empty() {
        return false;
    }
    if path_env
        .bytes()
        .any(|b| b < 0x21 || b == 0x7f || b == b'\\')
    {
        return false;
    }
    for seg in path_env.split(':') {
        if seg.is_empty() || !seg.starts_with('/') {
            return false;
        }
        if seg == "/tmp"
            || seg.starts_with("/tmp/")
            || seg == "/var/tmp"
            || seg.starts_with("/var/tmp/")
            || seg == "/dev/shm"
            || seg.starts_with("/dev/shm/")
        {
            return false;
        }
        if seg
            .split('/')
            .skip(1)
            .any(|c| c.is_empty() || c == "." || c == "..")
        {
            return false;
        }
        if mode == RolloutMode::StrictL1Vm && !seg.starts_with("/nix/store/") {
            return false;
        }
    }
    true
}

/// Validates every entry in `fallbackToGnu` and returns deduplicated utility names.
pub fn validate_fallback_list(
    mode: RolloutMode,
    entries: &[String],
) -> Result<Vec<String>, PolicyError> {
    if entries.len() > MAX_FALLBACK_ENTRIES {
        return Err(PolicyError::TooManyFallbacks);
    }
    let mut seen = BTreeSet::new();
    let mut resolved_names = Vec::with_capacity(entries.len());
    for entry in entries {
        let base_name = if is_nix_store_binary_path(entry) {
            entry
                .rsplit('/')
                .next()
                .ok_or_else(|| PolicyError::InvalidFallbackEntry(entry.clone()))?
        } else if is_safe_utility_name(entry) {
            if mode == RolloutMode::StrictL1Vm {
                return Err(PolicyError::StrictModeRequiresStorePath(entry.clone()));
            }
            entry.as_str()
        } else {
            return Err(PolicyError::InvalidFallbackEntry(entry.clone()));
        };
        if !seen.insert(base_name.to_string()) {
            return Err(PolicyError::DuplicateFallback(base_name.to_string()));
        }
        resolved_names.push(base_name.to_string());
    }
    Ok(resolved_names)
}

/// Validates a full rollout policy configuration fail-closed.
pub fn validate_policy_config(cfg: &PolicyConfig) -> Result<(), PolicyError> {
    if cfg.stdenv_override {
        return Err(PolicyError::StdenvOverrideForbidden);
    }
    if !is_safe_path_env(cfg.mode, &cfg.path_env) {
        return Err(PolicyError::UnsafePathEnv);
    }
    let _ = validate_fallback_list(cfg.mode, &cfg.fallback_to_gnu)?;
    Ok(())
}

/// Computes integer parity in basis points (`0..=10000`) without overflow.
pub const fn compute_parity_bps(passed: u32, total: u32) -> u32 {
    if total == 0 {
        return 0;
    }
    let clamped = if passed > total { total } else { passed };
    ((clamped as u64 * FULL_PARITY_BPS as u64) / (total as u64)) as u32
}

/// Enforces monotonic non-regression against an established compatibility baseline.
pub const fn check_baseline_non_regression(
    baseline_bps: u32,
    candidate_bps: u32,
    baseline_pass: u32,
    candidate_pass: u32,
) -> bool {
    candidate_bps >= baseline_bps && candidate_pass >= baseline_pass
}

/// Classifies a differential test surface as safe iff no symlink escape, TOCTOU race,
/// or `PATH` hijack vector was observed.
pub const fn classify_syscall_surface_safe(
    has_symlink_escape: bool,
    has_toctou_race: bool,
    has_path_hijack: bool,
) -> bool {
    !has_symlink_escape && !has_toctou_race && !has_path_hijack
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE_GNU_CHCON: &str =
        "/nix/store/dq6g7c4js4914pngiy51mj19jj1fnd27-coreutils-9.12/bin/chcon";

    #[test]
    fn accepts_canonical_nix_store_binary_paths() {
        assert!(is_nix_store_binary_path(SAMPLE_GNU_CHCON));
        assert!(is_nix_store_binary_path(
            "/nix/store/0vgcx6hpqh7l14isjh0hinfdww6qv5pi-uutils-coreutils-0.13.0/bin/ls"
        ));
    }

    #[test]
    fn rejects_non_store_and_escape_paths() {
        for bad in [
            "",
            "chcon",
            "/bin/ls",
            "/usr/bin/ls",
            "/tmp/fake/bin/ls",
            "/nix/store/../bin/sh",
            "/nix/store/dq6g7c4js4914pngiy51mj19jj1fnd27-coreutils-9.12/bin/..",
            "/nix/store/dq6g7c4js4914pngiy51mj19jj1fnd27-coreutils-9.12/bin/.",
            "/nix/store/dq6g7c4js4914pngiy51mj19jj1fnd27-coreutils-9.12//bin/ls",
            "/nix/store/dq6g7c4js4914pngiy51mj19jj1fnd27-coreutils-9.12/sbin/ls",
            "/nix/store/eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee-bad/bin/ls",
            "/nix/store/dq6g7c4js4914pngiy51mj19jj1fnd27-coreutils-9.12/bin/ls:evil",
            "/nix/store/dq6g7c4js4914pngiy51mj19jj1fnd27-coreutils-9.12/bin/ls ",
            "/nix/store/dq6g7c4js4914pngiy51mj19jj1fnd27-coreutils-9.12/bin/ls\n",
            "/nix/store/dq6g7c4js4914pngiy51mj19jj1fnd27-coreutils-9.12/bin/a\\b",
        ] {
            assert!(!is_nix_store_binary_path(bad), "should reject {bad:?}");
        }
    }

    #[test]
    fn validates_bare_utility_names() {
        assert!(is_safe_utility_name("chcon"));
        assert!(is_safe_utility_name("sha256sum"));
        assert!(is_safe_utility_name("diff3"));
        for bad in ["", "../sh", "a/b", "-rf", "a..b", "LS", "a b", "a:b"] {
            assert!(!is_safe_utility_name(bad), "should reject {bad:?}");
        }
    }

    #[test]
    fn validates_path_env_hijack_guards() {
        let store_path = "/nix/store/0vgcx6hpqh7l14isjh0hinfdww6qv5pi-uutils-coreutils-0.13.0/bin";
        assert!(is_safe_path_env(RolloutMode::StrictL1Vm, store_path));
        assert!(is_safe_path_env(
            RolloutMode::PathOverride,
            "/run/current-system/sw/bin:/nix/store/dq6g7c4js4914pngiy51mj19jj1fnd27-coreutils-9.12/bin"
        ));
        assert!(!is_safe_path_env(
            RolloutMode::StrictL1Vm,
            "/run/current-system/sw/bin"
        ));
        for bad in [
            "",
            ":/nix/store/a/bin",
            "/nix/store/a/bin:",
            "/nix/store/a/bin::/nix/store/b/bin",
            "./bin",
            "/tmp/bin",
            "/var/tmp/bin",
            "/dev/shm/bin",
            "/nix/store/a/../b/bin",
        ] {
            assert!(
                !is_safe_path_env(RolloutMode::PathOverride, bad),
                "bad={bad:?}"
            );
        }
    }

    #[test]
    fn validates_fallback_and_policy_config() {
        assert_eq!(
            validate_fallback_list(
                RolloutMode::PathOverride,
                &["chcon".to_string(), "runcon".to_string()]
            ),
            Ok(vec!["chcon".to_string(), "runcon".to_string()])
        );
        assert_eq!(
            validate_fallback_list(RolloutMode::StrictL1Vm, &["chcon".to_string()]),
            Err(PolicyError::StrictModeRequiresStorePath(
                "chcon".to_string()
            ))
        );
        assert_eq!(
            validate_fallback_list(RolloutMode::StrictL1Vm, &[SAMPLE_GNU_CHCON.to_string()]),
            Ok(vec!["chcon".to_string()])
        );
        assert_eq!(
            validate_fallback_list(
                RolloutMode::PathOverride,
                &["chcon".to_string(), SAMPLE_GNU_CHCON.to_string()]
            ),
            Err(PolicyError::DuplicateFallback("chcon".to_string()))
        );

        let too_many: Vec<String> = (0..=MAX_FALLBACK_ENTRIES)
            .map(|i| format!("tool{i}"))
            .collect();
        assert_eq!(
            validate_fallback_list(RolloutMode::PathOverride, &too_many),
            Err(PolicyError::TooManyFallbacks)
        );

        let bad_stdenv = PolicyConfig {
            mode: RolloutMode::PathOverride,
            stdenv_override: true,
            enable_findutils: false,
            enable_diffutils: false,
            fallback_to_gnu: vec![],
            path_env: "/nix/store/0vgcx6hpqh7l14isjh0hinfdww6qv5pi-uutils-coreutils-0.13.0/bin"
                .to_string(),
        };
        assert_eq!(
            validate_policy_config(&bad_stdenv),
            Err(PolicyError::StdenvOverrideForbidden)
        );
    }

    #[test]
    fn parity_and_non_regression_math() {
        assert_eq!(compute_parity_bps(0, 0), 0);
        assert_eq!(compute_parity_bps(50, 100), 5000);
        assert_eq!(compute_parity_bps(100, 100), FULL_PARITY_BPS);
        assert_eq!(compute_parity_bps(150, 100), FULL_PARITY_BPS);
        assert!(check_baseline_non_regression(9500, 9500, 40, 40));
        assert!(check_baseline_non_regression(9500, 9800, 40, 45));
        assert!(!check_baseline_non_regression(9500, 9499, 40, 40));
        assert!(!check_baseline_non_regression(9500, 9600, 40, 39));
        assert!(classify_syscall_surface_safe(false, false, false));
        assert!(!classify_syscall_surface_safe(true, false, false));
        assert!(!classify_syscall_surface_safe(false, true, false));
        assert!(!classify_syscall_surface_safe(false, false, true));
    }
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    #[kani::proof]
    fn kani_compute_parity_bps_bounded() {
        let passed: u32 = kani::any();
        let total: u32 = kani::any();
        let bps = compute_parity_bps(passed, total);
        if total == 0 {
            assert!(bps == 0);
        } else {
            assert!(bps <= FULL_PARITY_BPS);
        }
    }

    #[kani::proof]
    fn kani_baseline_non_regression_monotonic() {
        let b_bps: u32 = kani::any();
        let c_bps: u32 = kani::any();
        let b_pass: u32 = kani::any();
        let c_pass: u32 = kani::any();
        if check_baseline_non_regression(b_bps, c_bps, b_pass, c_pass) {
            assert!(c_bps >= b_bps);
            assert!(c_pass >= b_pass);
        }
    }

    #[kani::proof]
    fn kani_non_store_prefix_rejected() {
        let b0: u8 = kani::any();
        let b1: u8 = kani::any();
        let b2: u8 = kani::any();
        let b3: u8 = kani::any();
        let b4: u8 = kani::any();
        let buf = [b0, b1, b2, b3, b4];
        assert!(!is_nix_store_binary_path_bytes(&buf));
    }

    #[kani::proof]
    fn kani_safe_utility_name_no_slash_or_dotdot() {
        let b0: u8 = kani::any();
        let b1: u8 = kani::any();
        let b2: u8 = kani::any();
        let buf = [b0, b1, b2];
        if is_safe_utility_name_bytes(&buf) {
            assert!(b0 != b'/' && b1 != b'/' && b2 != b'/');
            assert!(!(b0 == b'.' && b1 == b'.'));
            assert!(!(b1 == b'.' && b2 == b'.'));
        }
    }
}
