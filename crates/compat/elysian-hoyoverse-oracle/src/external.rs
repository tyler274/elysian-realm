//! Mode 2 opt-in confined black-box policy for user-owned local AAGL prefixes
//! inside ZFS-cloned L1/L2 sandboxes.

use crate::profiles::{
    IntegrityCheck, LauncherProfile, OracleError, validate_cache_path, validate_integrity_policy,
    validate_zfs_prefix_policy,
};

/// Configuration for evaluating an optional external user-owned AAGL prefix.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ExternalPrefixConfig<'a> {
    /// Target launcher profile.
    pub profile: LauncherProfile,
    /// Optional local prefix directory (skips cleanly when `None`).
    pub prefix_dir: Option<&'a str>,
    /// Confined `VK_EXT_graphics_pipeline_library` disk shader cache directory.
    pub shader_cache_dir: &'a str,
    /// ZFS clone dataset hosting the sandboxed prefix.
    pub zfs_clone_dataset: &'a str,
    /// Whether the ZFS clone uses `casesensitivity=insensitive`.
    pub case_insensitive: bool,
    /// Explicit operator opt-in required before touching any external prefix.
    pub opt_in_external: bool,
    /// Authentic `M7.15` anti-tamper flags.
    pub integrity: IntegrityCheck,
    /// Whether physical RTX 4090 / DualSense hardware is available.
    pub hardware_available: bool,
}

/// Outcome of evaluating a Mode 2 external black-box request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode2Status {
    /// Skipped gracefully because no external prefix is present.
    SkippedAbsent,
    /// Skipped gracefully because operator did not opt in.
    SkippedNotOptIn,
    /// Policy passed, but physical GPU/controller silicon is unavailable (`DAB-638`).
    HardwareBlocked,
    /// Policy and integrity gates passed; ready for ZFS-cloned L1/L2 sandbox run.
    ReadyForClonedSandbox,
    /// Rejected fail-closed due to policy, path, dataset, or integrity violation.
    DeniedPolicy(OracleError),
}

fn validate_external_prefix_dir(path: &str) -> Result<(), OracleError> {
    let bytes = path.as_bytes();
    if bytes.is_empty() || bytes[0] != b'/' || bytes.contains(&b'\\') {
        return Err(OracleError::UnsafePath);
    }
    if bytes.iter().any(|&b| b < 0x20 || b == 0x7f) {
        return Err(OracleError::UnsafePath);
    }
    if path.contains("..") || path.contains("//") || path.contains("/./") || path.ends_with("/.") {
        return Err(OracleError::UnsafePath);
    }
    for forbidden in [
        "/tmp",
        "/boot",
        "/etc",
        "/var/lib/sbctl",
        "/dev",
        "/proc",
        "/sys",
    ] {
        if path == forbidden || path.starts_with(forbidden) {
            return Err(OracleError::UnsafePath);
        }
    }
    Ok(())
}

/// Evaluates Mode 2 policy without executing any external binary or mutating disk.
#[must_use]
pub fn evaluate_mode2_prefix(cfg: &ExternalPrefixConfig<'_>) -> Mode2Status {
    if let Err(err) = validate_integrity_policy(&cfg.integrity) {
        return Mode2Status::DeniedPolicy(err);
    }
    let Some(prefix_dir) = cfg.prefix_dir else {
        return Mode2Status::SkippedAbsent;
    };
    if !cfg.opt_in_external {
        return Mode2Status::SkippedNotOptIn;
    }
    if let Err(err) = validate_external_prefix_dir(prefix_dir) {
        return Mode2Status::DeniedPolicy(err);
    }
    if let Err(err) = validate_cache_path(cfg.shader_cache_dir) {
        return Mode2Status::DeniedPolicy(err);
    }
    if let Err(err) = validate_zfs_prefix_policy(cfg.zfs_clone_dataset, cfg.case_insensitive) {
        return Mode2Status::DeniedPolicy(err);
    }
    if !cfg.hardware_available {
        return Mode2Status::HardwareBlocked;
    }
    Mode2Status::ReadyForClonedSandbox
}

#[cfg(test)]
mod tests {
    use super::*;

    fn base_cfg() -> ExternalPrefixConfig<'static> {
        ExternalPrefixConfig {
            profile: LauncherProfile::HonkersRailwayLauncher,
            prefix_dir: None,
            shader_cache_dir: "/agents/elysian/host/cache/vk-gpl/hsr",
            zfs_clone_dataset: "agents/elysian/prefixes/hsr-clone",
            case_insensitive: true,
            opt_in_external: false,
            integrity: IntegrityCheck::authentic(),
            hardware_available: false,
        }
    }

    #[test]
    fn skips_absent_blocks_tamper_and_enforces_confinement() {
        assert_eq!(
            evaluate_mode2_prefix(&base_cfg()),
            Mode2Status::SkippedAbsent
        );

        let mut present = base_cfg();
        present.prefix_dir = Some("/agents/elysian/host/cache/prefixes/hsr");
        assert_eq!(
            evaluate_mode2_prefix(&present),
            Mode2Status::SkippedNotOptIn
        );

        present.opt_in_external = true;
        assert_eq!(
            evaluate_mode2_prefix(&present),
            Mode2Status::HardwareBlocked
        );

        present.hardware_available = true;
        assert_eq!(
            evaluate_mode2_prefix(&present),
            Mode2Status::ReadyForClonedSandbox
        );

        let mut bypass = present;
        bypass.integrity.patch_requested = true;
        assert_eq!(
            evaluate_mode2_prefix(&bypass),
            Mode2Status::DeniedPolicy(OracleError::TamperOrBypassDenied)
        );

        let mut bad_prefix = present;
        bad_prefix.prefix_dir = Some("/tmp/hsr");
        assert_eq!(
            evaluate_mode2_prefix(&bad_prefix),
            Mode2Status::DeniedPolicy(OracleError::UnsafePath)
        );
    }
}
