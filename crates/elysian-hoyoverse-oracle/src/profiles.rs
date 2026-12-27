//! Launcher profile metadata, confined path/ZFS validators, and authentic
//! `M7.15` integrity policy guards.

/// Total number of supported Cyrene AAGL launcher profiles.
pub const LAUNCHER_PROFILE_COUNT: usize = 6;

/// Confined root directory for `VK_EXT_graphics_pipeline_library` disk shader cache.
pub const CACHE_ROOT_PREFIX: &str = "/agents/elysian/host/cache/";

/// Confined ZFS parent prefix for cloned L1/L2 prefix datasets.
pub const ZFS_PREFIX_ROOT: &str = "agents/elysian/";

/// Cyrene's 6 HoYoverse / AAGL Windows launcher profiles.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LauncherProfile {
    /// `anime-game-launcher`.
    AnimeGameLauncher,
    /// `anime-games-launcher`.
    AnimeGamesLauncher,
    /// `honkers-railway-launcher`.
    HonkersRailwayLauncher,
    /// `honkers-launcher`.
    HonkersLauncher,
    /// `sleepy-launcher`.
    SleepyLauncher,
    /// `wavey-launcher`.
    WaveyLauncher,
}

/// Ordered array of all 6 supported launcher profiles.
pub const ALL_PROFILES: [LauncherProfile; LAUNCHER_PROFILE_COUNT] = [
    LauncherProfile::AnimeGameLauncher,
    LauncherProfile::AnimeGamesLauncher,
    LauncherProfile::HonkersRailwayLauncher,
    LauncherProfile::HonkersLauncher,
    LauncherProfile::SleepyLauncher,
    LauncherProfile::WaveyLauncher,
];

/// Declarative subsystem requirement spec for a launcher profile.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LauncherSpec {
    /// Profile identifier.
    pub profile: LauncherProfile,
    /// Canonical lowercase slug.
    pub slug: &'static str,
    /// Bit position inside `ORACLE_PROFILES_MASK` (`0..6`).
    pub mask_bit: u64,
    /// Requires `casesensitivity=insensitive` ZFS dataset for prefix.
    pub requires_case_insensitive_zfs: bool,
    /// Requires confined `VK_EXT_graphics_pipeline_library` disk shader cache.
    pub requires_gpl_shader_cache: bool,
    /// Requires RT `hidraw` DualSense/XInput hotplug contract.
    pub requires_rt_hidraw: bool,
    /// Requires Media Foundation to PipeWire zero-xrun path.
    pub requires_media_foundation_audio: bool,
    /// Requires HDR10/VRR/borderless fullscreen & pointer lock.
    pub requires_hdr_vrr: bool,
    /// Minimum Unity JobSystem wait threads modeled in Mode 1.
    pub min_job_system_threads: u8,
}

/// Errors produced by oracle policy and integrity validators.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OracleError {
    /// Shader cache or prefix path escapes confinement or contains traversal/control bytes.
    UnsafePath,
    /// ZFS prefix dataset violates confinement, naming, or protected-pool rules.
    UnsafeDataset,
    /// ZFS prefix dataset is not configured with `casesensitivity=insensitive`.
    CaseSensitivePrefixDenied,
    /// Anti-cheat bypass, evasion, patching, spoofing, or tampering requested (always denied).
    TamperOrBypassDenied,
    /// Authentic `M7.15` Lockdown, `/proc`, `sysfs`, or `uname` visibility missing.
    InauthenticEnvironment,
    /// Mode 1 subsystem contract violation.
    SubsystemContractFailed,
}

/// Authentic `M7.15` integrity and anti-tamper flags.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IntegrityCheck {
    /// Kernel Lockdown integrity mode is enabled.
    pub lockdown_enabled: bool,
    /// `/proc` reflects authentic kernel state.
    pub authentic_proc: bool,
    /// `sysfs` reflects authentic device/driver state.
    pub authentic_sysfs: bool,
    /// `uname` reflects authentic OS identity (no spoofing).
    pub authentic_uname: bool,
    /// Must be `false`: anti-cheat bypass request.
    pub bypass_requested: bool,
    /// Must be `false`: identity/environment spoofing request.
    pub spoof_requested: bool,
    /// Must be `false`: binary/memory patching request.
    pub patch_requested: bool,
    /// Must be `false`: runtime tampering request.
    pub tamper_requested: bool,
}

impl IntegrityCheck {
    /// Returns the baseline authentic, zero-tamper configuration.
    #[must_use]
    pub const fn authentic() -> Self {
        Self {
            lockdown_enabled: true,
            authentic_proc: true,
            authentic_sysfs: true,
            authentic_uname: true,
            bypass_requested: false,
            spoof_requested: false,
            patch_requested: false,
            tamper_requested: false,
        }
    }
}

/// Returns the canonical requirement spec for `profile`.
#[must_use]
pub const fn launcher_spec(profile: LauncherProfile) -> LauncherSpec {
    match profile {
        LauncherProfile::AnimeGameLauncher => LauncherSpec {
            profile,
            slug: "anime-game-launcher",
            mask_bit: 1u64 << 0,
            requires_case_insensitive_zfs: true,
            requires_gpl_shader_cache: true,
            requires_rt_hidraw: true,
            requires_media_foundation_audio: true,
            requires_hdr_vrr: true,
            min_job_system_threads: 8,
        },
        LauncherProfile::AnimeGamesLauncher => LauncherSpec {
            profile,
            slug: "anime-games-launcher",
            mask_bit: 1u64 << 1,
            requires_case_insensitive_zfs: true,
            requires_gpl_shader_cache: true,
            requires_rt_hidraw: true,
            requires_media_foundation_audio: true,
            requires_hdr_vrr: true,
            min_job_system_threads: 8,
        },
        LauncherProfile::HonkersRailwayLauncher => LauncherSpec {
            profile,
            slug: "honkers-railway-launcher",
            mask_bit: 1u64 << 2,
            requires_case_insensitive_zfs: true,
            requires_gpl_shader_cache: true,
            requires_rt_hidraw: true,
            requires_media_foundation_audio: true,
            requires_hdr_vrr: true,
            min_job_system_threads: 8,
        },
        LauncherProfile::HonkersLauncher => LauncherSpec {
            profile,
            slug: "honkers-launcher",
            mask_bit: 1u64 << 3,
            requires_case_insensitive_zfs: true,
            requires_gpl_shader_cache: true,
            requires_rt_hidraw: true,
            requires_media_foundation_audio: true,
            requires_hdr_vrr: true,
            min_job_system_threads: 6,
        },
        LauncherProfile::SleepyLauncher => LauncherSpec {
            profile,
            slug: "sleepy-launcher",
            mask_bit: 1u64 << 4,
            requires_case_insensitive_zfs: true,
            requires_gpl_shader_cache: true,
            requires_rt_hidraw: true,
            requires_media_foundation_audio: true,
            requires_hdr_vrr: true,
            min_job_system_threads: 8,
        },
        LauncherProfile::WaveyLauncher => LauncherSpec {
            profile,
            slug: "wavey-launcher",
            mask_bit: 1u64 << 5,
            requires_case_insensitive_zfs: true,
            requires_gpl_shader_cache: true,
            requires_rt_hidraw: true,
            requires_media_foundation_audio: true,
            requires_hdr_vrr: true,
            min_job_system_threads: 8,
        },
    }
}

/// Resolves a canonical lowercase launcher slug to [`LauncherProfile`].
#[must_use]
pub fn parse_launcher_slug(slug: &str) -> Option<LauncherProfile> {
    match slug.trim() {
        "anime-game-launcher" => Some(LauncherProfile::AnimeGameLauncher),
        "anime-games-launcher" => Some(LauncherProfile::AnimeGamesLauncher),
        "honkers-railway-launcher" => Some(LauncherProfile::HonkersRailwayLauncher),
        "honkers-launcher" => Some(LauncherProfile::HonkersLauncher),
        "sleepy-launcher" => Some(LauncherProfile::SleepyLauncher),
        "wavey-launcher" => Some(LauncherProfile::WaveyLauncher),
        _ => None,
    }
}

fn has_bad_path_bytes(s: &str) -> bool {
    let bytes = s.as_bytes();
    if bytes.is_empty() || bytes[0] == b'-' {
        return true;
    }
    for &b in bytes {
        if b < 0x20 || b == 0x7f || b == b'\\' {
            return true;
        }
    }
    s.contains("..") || s.contains("//") || s.contains("/./") || s.ends_with("/.")
}

fn starts_with_ignore_ascii_case(haystack: &str, prefix: &str) -> bool {
    let h = haystack.as_bytes();
    let p = prefix.as_bytes();
    if h.len() < p.len() {
        return false;
    }
    let mut i = 0;
    while i < p.len() {
        if !h[i].eq_ignore_ascii_case(&p[i]) {
            return false;
        }
        i += 1;
    }
    true
}

/// Validates that a disk shader cache path is strictly confined beneath
/// [`CACHE_ROOT_PREFIX`] with zero traversal, control bytes, or forbidden roots.
pub fn validate_cache_path(path: &str) -> Result<(), OracleError> {
    if has_bad_path_bytes(path) || !path.starts_with('/') {
        return Err(OracleError::UnsafePath);
    }
    if !path.starts_with(CACHE_ROOT_PREFIX) || path.len() == CACHE_ROOT_PREFIX.len() {
        return Err(OracleError::UnsafePath);
    }
    for forbidden in ["/tmp", "/boot", "/etc", "/var/lib/sbctl", "/dev"] {
        if starts_with_ignore_ascii_case(path, forbidden) {
            return Err(OracleError::UnsafePath);
        }
    }
    Ok(())
}

/// Validates a ZFS prefix dataset name and requires `casesensitivity=insensitive`.
pub fn validate_zfs_prefix_policy(
    dataset: &str,
    case_insensitive: bool,
) -> Result<(), OracleError> {
    if has_bad_path_bytes(dataset) || dataset.starts_with('/') {
        return Err(OracleError::UnsafeDataset);
    }
    if starts_with_ignore_ascii_case(dataset, "rpool")
        && (dataset.len() == 5 || matches!(dataset.as_bytes()[5], b'/' | b'@' | b':'))
    {
        return Err(OracleError::UnsafeDataset);
    }
    if !dataset.starts_with(ZFS_PREFIX_ROOT) || dataset.len() == ZFS_PREFIX_ROOT.len() {
        return Err(OracleError::UnsafeDataset);
    }
    if !case_insensitive {
        return Err(OracleError::CaseSensitivePrefixDenied);
    }
    Ok(())
}

/// Enforces the strict anti-tamper / authentic `M7.15` visibility contract.
pub const fn validate_integrity_policy(req: &IntegrityCheck) -> Result<(), OracleError> {
    if req.bypass_requested || req.spoof_requested || req.patch_requested || req.tamper_requested {
        return Err(OracleError::TamperOrBypassDenied);
    }
    if !(req.lockdown_enabled && req.authentic_proc && req.authentic_sysfs && req.authentic_uname) {
        return Err(OracleError::InauthenticEnvironment);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolves_all_6_profiles_with_distinct_mask_bits() {
        let mut combined = 0u64;
        for &p in &ALL_PROFILES {
            let spec = launcher_spec(p);
            assert_eq!(parse_launcher_slug(spec.slug), Some(p));
            assert_eq!(combined & spec.mask_bit, 0);
            combined |= spec.mask_bit;
        }
        assert_eq!(combined, 0x3f);
        assert_eq!(parse_launcher_slug("unknown-launcher"), None);
    }

    #[test]
    fn confines_shader_cache_and_zfs_prefix_datasets() {
        assert_eq!(
            validate_cache_path("/agents/elysian/host/cache/vk-gpl/anime"),
            Ok(())
        );
        for bad in [
            "/tmp/vk-gpl",
            "/agents/elysian/host/cache/",
            "/agents/elysian/host/cache/../escape",
            "/agents/elysian/host/cache//dup",
            "/agents/elysian/host/cache/a/.",
            "-flag",
        ] {
            assert_eq!(validate_cache_path(bad), Err(OracleError::UnsafePath));
        }

        assert_eq!(
            validate_zfs_prefix_policy("agents/elysian/prefixes/sleepy", true),
            Ok(())
        );
        assert_eq!(
            validate_zfs_prefix_policy("agents/elysian/prefixes/sleepy", false),
            Err(OracleError::CaseSensitivePrefixDenied)
        );
        for bad in [
            "rpool/pfx",
            "RPOOL",
            "/agents/elysian/pfx",
            "agents/elysian/../x",
        ] {
            assert_eq!(
                validate_zfs_prefix_policy(bad, true),
                Err(OracleError::UnsafeDataset)
            );
        }
    }

    #[test]
    fn rejects_tamper_bypass_spoof_and_inauthentic_env() {
        assert_eq!(
            validate_integrity_policy(&IntegrityCheck::authentic()),
            Ok(())
        );
        let mut bypass = IntegrityCheck::authentic();
        bypass.bypass_requested = true;
        assert_eq!(
            validate_integrity_policy(&bypass),
            Err(OracleError::TamperOrBypassDenied)
        );
        let mut spoof = IntegrityCheck::authentic();
        spoof.spoof_requested = true;
        assert_eq!(
            validate_integrity_policy(&spoof),
            Err(OracleError::TamperOrBypassDenied)
        );
        let mut bad_uname = IntegrityCheck::authentic();
        bad_uname.authentic_uname = false;
        assert_eq!(
            validate_integrity_policy(&bad_uname),
            Err(OracleError::InauthenticEnvironment)
        );
    }
}
