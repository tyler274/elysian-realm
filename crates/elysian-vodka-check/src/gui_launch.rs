//! VODKA `0.9.2` GUI launch contract, SDL3 `3.4.20` runtime/Wayland checks,
//! deterministic frame-pacing jitter budget validation, and mod-profile
//! integrity and isolation verification.
//!
//! Pure-safe (`#![forbid(unsafe_code)]`), zero external runtime dependencies,
//! clean-room `MIT OR Apache-2.0`.

use std::collections::BTreeSet;

#[cfg(not(all(test, loom)))]
use core::sync::atomic::{AtomicU64, Ordering};
#[cfg(all(test, loom))]
use loom::sync::atomic::{AtomicU64, Ordering};

use crate::{
    MountMode, is_safe_manifest_path, is_sensitive_host_path, is_valid_abs_path,
    validate_mount_policy, verify_sha256_bytes,
};

/// Minimum required VODKA GUI launcher version tuple (`0.9.2`).
pub const VODKA_MIN_MAJOR: u16 = 0;
/// Minimum required VODKA minor version (`0.9.2`).
pub const VODKA_MIN_MINOR: u16 = 9;
/// Minimum required VODKA patch version (`0.9.2`).
pub const VODKA_MIN_PATCH: u16 = 2;
/// Minimum required VODKA GUI launcher version string.
pub const VODKA_MIN_VERSION_STR: &str = "0.9.2";

/// Minimum required SDL3 runtime version tuple (`3.4.20`).
pub const SDL3_MIN_MAJOR: u16 = 3;
/// Minimum required SDL3 minor version (`3.4.20`).
pub const SDL3_MIN_MINOR: u16 = 4;
/// Minimum required SDL3 patch version (`3.4.20`).
pub const SDL3_MIN_PATCH: u16 = 20;
/// Minimum required SDL3 runtime version string.
pub const SDL3_MIN_VERSION_STR: &str = "3.4.20";

/// Maximum entries permitted inside a single mod profile manifest.
pub const MAX_MOD_FILES_PER_PROFILE: usize = 4_096;
/// Maximum byte length permitted for a mod profile name.
pub const MAX_MOD_PROFILE_NAME_LEN: usize = 64;
/// Basis-points denominator (`100.00%`).
pub const BPS_DENOMINATOR: u16 = 10_000;

/// Parsed strict `MAJOR.MINOR.PATCH` semantic version triple.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct SemVer {
    /// Major version component.
    pub major: u16,
    /// Minor version component.
    pub minor: u16,
    /// Patch version component.
    pub patch: u16,
}

impl SemVer {
    /// Returns this version as a `(major, minor, patch)` tuple.
    pub const fn as_tuple(self) -> (u16, u16, u16) {
        (self.major, self.minor, self.patch)
    }
}

/// Strictly parses an exact ASCII `MAJOR.MINOR.PATCH` version string.
///
/// Rejects empty fields, non-digit bytes (including pre-release suffixes),
/// leading `+`, and `u16` overflow so release gating fails closed.
pub fn parse_semver(raw: &str) -> Option<SemVer> {
    let trimmed = raw.trim();
    let mut parts = trimmed.split('.');
    let major = parse_u16_digits(parts.next()?)?;
    let minor = parse_u16_digits(parts.next()?)?;
    let patch = parse_u16_digits(parts.next()?)?;
    if parts.next().is_some() {
        return None;
    }
    Some(SemVer {
        major,
        minor,
        patch,
    })
}

fn parse_u16_digits(part: &str) -> Option<u16> {
    if part.is_empty() || !part.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    part.parse::<u16>().ok()
}

/// Returns `true` when `found >= required` lexicographically.
pub const fn version_at_least(
    found_major: u16,
    found_minor: u16,
    found_patch: u16,
    req_major: u16,
    req_minor: u16,
    req_patch: u16,
) -> bool {
    if found_major != req_major {
        return found_major > req_major;
    }
    if found_minor != req_minor {
        return found_minor > req_minor;
    }
    found_patch >= req_patch
}

/// Normalizes an absolute POSIX path into non-empty components.
///
/// Rejects relative paths, NUL bytes, and `..` traversal components.
fn normalized_abs_components(path: &str) -> Option<Vec<&str>> {
    if !is_valid_abs_path(path) {
        return None;
    }
    let comps: Vec<&str> = path
        .split('/')
        .filter(|c| !c.is_empty() && *c != ".")
        .collect();
    Some(comps)
}

/// Returns `true` if two valid absolute POSIX paths overlap (equal or ancestor/descendant).
///
/// Component-based comparison avoids false positives such as `/games/title`
/// vs `/games/title-saves`. Invalid paths fail closed by returning `true`.
pub fn paths_overlap(a: &str, b: &str) -> bool {
    let (Some(ca), Some(cb)) = (normalized_abs_components(a), normalized_abs_components(b)) else {
        return true;
    };
    let min_len = ca.len().min(cb.len());
    ca[..min_len] == cb[..min_len]
}

/// Returns `true` when `socket` is a valid Wayland socket name (e.g. `wayland-0`).
///
/// Rejects empty strings, path separators, traversal, whitespace, and control bytes.
pub fn is_valid_wayland_display(socket: &str) -> bool {
    if socket.is_empty() || socket.len() > 128 {
        return false;
    }
    if socket == "." || socket == ".." {
        return false;
    }
    socket
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
}

/// Returns `true` when `display` matches a minimal X11 display token (e.g. `:0`, `:1.0`).
pub fn is_valid_x11_display(display: &str) -> bool {
    let Some(rest) = display.strip_prefix(':') else {
        return false;
    };
    if rest.is_empty() || rest.len() > 16 {
        return false;
    }
    let mut parts = rest.split('.');
    let Some(num) = parts.next() else {
        return false;
    };
    if num.is_empty() || !num.bytes().all(|b| b.is_ascii_digit()) {
        return false;
    }
    if let Some(screen) = parts.next()
        && (screen.is_empty() || !screen.bytes().all(|b| b.is_ascii_digit()))
    {
        return false;
    }
    parts.next().is_none()
}

// ============================================================================
// 1. VODKA 0.9.2 GUI Launch Contract
// ============================================================================

/// Pure-safe input snapshot for [`evaluate_vodka_gui_launch`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VodkaGuiLaunchInput {
    /// Detected VODKA launcher version string (must be `>= 0.9.2`).
    pub vodka_version: String,
    /// Absolute path to the read-only game installation directory.
    pub game_dir: String,
    /// Requested mount mode for `game_dir` (must be [`MountMode::ReadOnly`]).
    pub game_dir_mode: MountMode,
    /// Absolute path to the writable user save directory.
    pub save_dir: String,
    /// Absolute path to the active mod-profile directory.
    pub profile_dir: String,
    /// Additional sandbox bind mounts to validate.
    pub extra_mounts: Vec<(String, MountMode)>,
    /// Optional `WAYLAND_DISPLAY` socket name.
    pub wayland_display: Option<String>,
    /// Optional `DISPLAY` X11 token.
    pub x11_display: Option<String>,
    /// `/dev/ntsync` device node availability.
    pub has_ntsync: bool,
    /// Bubblewrap invoked with `--unshare-all`.
    pub bwrap_unshare_all: bool,
    /// Bubblewrap invoked with `--die-with-parent`.
    pub bwrap_die_with_parent: bool,
    /// Bubblewrap invoked with `--new-session`.
    pub bwrap_new_session: bool,
    /// Sandbox applies `PR_SET_NO_NEW_PRIVS` / blocks privilege escalation.
    pub no_new_privs: bool,
}

/// Specific VODKA GUI launch contract rejection reason.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GuiLaunchFailure {
    /// VODKA version string missing, malformed, or older than `0.9.2`.
    UnsupportedVodkaVersion,
    /// Mount policy rejected `game_dir`, `save_dir`, `profile_dir`, or an extra mount.
    MountPolicyRejected,
    /// `save_dir` or `profile_dir` overlaps `game_dir` or each other.
    DirectoryOverlap,
    /// Neither a valid Wayland nor X11 display endpoint is available.
    MissingDisplayEndpoint,
    /// `/dev/ntsync` is required and unavailable.
    MissingNtsync,
    /// Bubblewrap sandbox isolation flags are incomplete.
    IncompleteSandboxFlags,
    /// `no_new_privs` confinement was not enforced.
    PrivilegeEscalationAllowed,
}

/// Outcome returned by [`evaluate_vodka_gui_launch`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GuiLaunchReport {
    /// `true` only when every mandatory launch gate passed.
    pub ok: bool,
    /// All mandatory failures detected.
    pub failures: Vec<GuiLaunchFailure>,
}

/// Zero-allocation bitmask helper for [`evaluate_vodka_gui_launch`].
#[allow(clippy::too_many_arguments)]
pub const fn evaluate_gui_launch_mask(
    version_major: u16,
    version_minor: u16,
    version_patch: u16,
    mount_policy_ok: bool,
    dirs_disjoint: bool,
    display_ok: bool,
    has_ntsync: bool,
    bwrap_unshare_all: bool,
    bwrap_die_with_parent: bool,
    bwrap_new_session: bool,
    no_new_privs: bool,
) -> u16 {
    let mut mask = 0u16;
    if !version_at_least(
        version_major,
        version_minor,
        version_patch,
        VODKA_MIN_MAJOR,
        VODKA_MIN_MINOR,
        VODKA_MIN_PATCH,
    ) {
        mask |= 1 << 0;
    }
    if !mount_policy_ok {
        mask |= 1 << 1;
    }
    if !dirs_disjoint {
        mask |= 1 << 2;
    }
    if !display_ok {
        mask |= 1 << 3;
    }
    if !has_ntsync {
        mask |= 1 << 4;
    }
    if !(bwrap_unshare_all && bwrap_die_with_parent && bwrap_new_session) {
        mask |= 1 << 5;
    }
    if !no_new_privs {
        mask |= 1 << 6;
    }
    mask
}

/// Validates a VODKA `0.9.2` GUI launch contract fail-closed.
pub fn evaluate_vodka_gui_launch(input: &VodkaGuiLaunchInput) -> GuiLaunchReport {
    let (maj, min, pat) = parse_semver(&input.vodka_version)
        .map(SemVer::as_tuple)
        .unwrap_or((0, 0, 0));

    let borrowed: Vec<(&str, MountMode)> = input
        .extra_mounts
        .iter()
        .map(|(p, m)| (p.as_str(), *m))
        .collect();
    let mount_policy_ok = validate_mount_policy(&input.game_dir, input.game_dir_mode, &borrowed)
        .is_ok()
        && is_valid_abs_path(&input.save_dir)
        && !is_sensitive_host_path(&input.save_dir)
        && is_valid_abs_path(&input.profile_dir)
        && !is_sensitive_host_path(&input.profile_dir);

    let dirs_disjoint = !paths_overlap(&input.game_dir, &input.save_dir)
        && !paths_overlap(&input.game_dir, &input.profile_dir)
        && !paths_overlap(&input.save_dir, &input.profile_dir);

    let wayland_ok = input
        .wayland_display
        .as_deref()
        .is_some_and(is_valid_wayland_display);
    let x11_ok = input
        .x11_display
        .as_deref()
        .is_some_and(is_valid_x11_display);
    let display_ok = wayland_ok || x11_ok;

    let mask = evaluate_gui_launch_mask(
        maj,
        min,
        pat,
        mount_policy_ok,
        dirs_disjoint,
        display_ok,
        input.has_ntsync,
        input.bwrap_unshare_all,
        input.bwrap_die_with_parent,
        input.bwrap_new_session,
        input.no_new_privs,
    );

    const MAP: &[(u16, GuiLaunchFailure)] = &[
        (1 << 0, GuiLaunchFailure::UnsupportedVodkaVersion),
        (1 << 1, GuiLaunchFailure::MountPolicyRejected),
        (1 << 2, GuiLaunchFailure::DirectoryOverlap),
        (1 << 3, GuiLaunchFailure::MissingDisplayEndpoint),
        (1 << 4, GuiLaunchFailure::MissingNtsync),
        (1 << 5, GuiLaunchFailure::IncompleteSandboxFlags),
        (1 << 6, GuiLaunchFailure::PrivilegeEscalationAllowed),
    ];
    let mut failures = Vec::new();
    for &(bit, reason) in MAP {
        if (mask & bit) != 0 {
            failures.push(reason);
        }
    }
    GuiLaunchReport {
        ok: mask == 0,
        failures,
    }
}

// ============================================================================
// 2. SDL3 3.4.20 Runtime / Wayland Verification
// ============================================================================

/// Parsed `SDL_VIDEODRIVER` backend preference token.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SdlVideoBackend {
    /// Native Wayland backend (`wayland`).
    Wayland,
    /// X11 / XWayland backend (`x11`).
    X11,
    /// Headless offscreen backend (`offscreen`).
    Offscreen,
    /// Any unrecognized video backend token.
    Unknown,
}

/// Pure-safe input snapshot for [`evaluate_sdl3_runtime`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Sdl3RuntimeInput {
    /// Detected SDL3 runtime version string (must be `>= 3.4.20`).
    pub sdl_version: String,
    /// Raw `SDL_VIDEODRIVER` comma-separated fallback list (e.g. `"wayland,x11"`).
    pub video_driver_env: String,
    /// Optional `WAYLAND_DISPLAY` socket name.
    pub wayland_display: Option<String>,
    /// Optional `XDG_RUNTIME_DIR` absolute path.
    pub xdg_runtime_dir: Option<String>,
    /// Vulkan Wayland WSI (`VK_KHR_wayland_surface`) availability.
    pub has_vulkan_wsi_wayland: bool,
    /// `uaccess` permission on controller `hidraw` / `/dev/uinput` devices.
    pub has_hidraw_uaccess: bool,
    /// Enforce `wayland` as the primary (first) `SDL_VIDEODRIVER` entry.
    pub require_wayland_primary: bool,
}

/// Specific SDL3 runtime verification failure reason.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Sdl3Failure {
    /// SDL3 version string missing, malformed, or older than `3.4.20`.
    UnsupportedSdl3Version,
    /// `SDL_VIDEODRIVER` is empty or does not prefer `wayland` when required.
    WaylandNotPrimary,
    /// `WAYLAND_DISPLAY` is missing or contains invalid characters.
    InvalidWaylandDisplay,
    /// `XDG_RUNTIME_DIR` is missing, relative, or points to a sensitive path.
    InvalidXdgRuntimeDir,
    /// Vulkan Wayland WSI extension is unavailable.
    MissingVulkanWsiWayland,
    /// Unprivileged controller `hidraw` / `uinput` access is unavailable.
    MissingHidrawUaccess,
}

/// Outcome returned by [`evaluate_sdl3_runtime`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Sdl3Report {
    /// `true` only when every mandatory SDL3 runtime gate passed.
    pub ok: bool,
    /// Primary backend parsed from `SDL_VIDEODRIVER`.
    pub active_backend: SdlVideoBackend,
    /// All mandatory failures detected.
    pub failures: Vec<Sdl3Failure>,
}

/// Parses a comma-separated `SDL_VIDEODRIVER` preference list.
pub fn parse_sdl_video_driver_list(env: &str) -> Vec<SdlVideoBackend> {
    env.split(',')
        .map(str::trim)
        .filter(|tok| !tok.is_empty())
        .map(|tok| match tok.to_ascii_lowercase().as_str() {
            "wayland" => SdlVideoBackend::Wayland,
            "x11" => SdlVideoBackend::X11,
            "offscreen" => SdlVideoBackend::Offscreen,
            _ => SdlVideoBackend::Unknown,
        })
        .collect()
}

/// Zero-allocation bitmask helper for [`evaluate_sdl3_runtime`].
#[allow(clippy::too_many_arguments)]
pub const fn evaluate_sdl3_mask(
    sdl_major: u16,
    sdl_minor: u16,
    sdl_patch: u16,
    wayland_primary_ok: bool,
    wayland_display_ok: bool,
    xdg_runtime_ok: bool,
    has_vulkan_wsi_wayland: bool,
    has_hidraw_uaccess: bool,
) -> u8 {
    let mut mask = 0u8;
    if !version_at_least(
        sdl_major,
        sdl_minor,
        sdl_patch,
        SDL3_MIN_MAJOR,
        SDL3_MIN_MINOR,
        SDL3_MIN_PATCH,
    ) {
        mask |= 1 << 0;
    }
    if !wayland_primary_ok {
        mask |= 1 << 1;
    }
    if !wayland_display_ok {
        mask |= 1 << 2;
    }
    if !xdg_runtime_ok {
        mask |= 1 << 3;
    }
    if !has_vulkan_wsi_wayland {
        mask |= 1 << 4;
    }
    if !has_hidraw_uaccess {
        mask |= 1 << 5;
    }
    mask
}

/// Evaluates SDL3 `3.4.20` runtime and Wayland readiness fail-closed.
pub fn evaluate_sdl3_runtime(input: &Sdl3RuntimeInput) -> Sdl3Report {
    let (maj, min, pat) = parse_semver(&input.sdl_version)
        .map(SemVer::as_tuple)
        .unwrap_or((0, 0, 0));
    let backends = parse_sdl_video_driver_list(&input.video_driver_env);
    let active_backend = backends
        .first()
        .copied()
        .unwrap_or(SdlVideoBackend::Unknown);

    let wayland_primary_ok = if input.require_wayland_primary {
        active_backend == SdlVideoBackend::Wayland
    } else {
        !backends.is_empty() && active_backend != SdlVideoBackend::Unknown
    };
    let wayland_display_ok = input
        .wayland_display
        .as_deref()
        .is_some_and(is_valid_wayland_display);
    let xdg_runtime_ok = input
        .xdg_runtime_dir
        .as_deref()
        .is_some_and(|dir| is_valid_abs_path(dir) && !is_sensitive_host_path(dir));

    let mask = evaluate_sdl3_mask(
        maj,
        min,
        pat,
        wayland_primary_ok,
        wayland_display_ok,
        xdg_runtime_ok,
        input.has_vulkan_wsi_wayland,
        input.has_hidraw_uaccess,
    );

    const MAP: &[(u8, Sdl3Failure)] = &[
        (1 << 0, Sdl3Failure::UnsupportedSdl3Version),
        (1 << 1, Sdl3Failure::WaylandNotPrimary),
        (1 << 2, Sdl3Failure::InvalidWaylandDisplay),
        (1 << 3, Sdl3Failure::InvalidXdgRuntimeDir),
        (1 << 4, Sdl3Failure::MissingVulkanWsiWayland),
        (1 << 5, Sdl3Failure::MissingHidrawUaccess),
    ];
    let mut failures = Vec::new();
    for &(bit, reason) in MAP {
        if (mask & bit) != 0 {
            failures.push(reason);
        }
    }
    Sdl3Report {
        ok: mask == 0,
        active_backend,
        failures,
    }
}

// ============================================================================
// 3. Frame-Pacing Jitter Budget Validator (integer-only, deterministic)
// ============================================================================

/// Frame-pacing budget thresholds expressed in microseconds and basis points.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FrameBudget {
    /// Target frame interval in microseconds (e.g. `16_667` for 60 FPS).
    pub target_frame_us: u64,
    /// Maximum allowed p99 frame time in microseconds.
    pub max_p99_us: u64,
    /// Maximum allowed consecutive frame-to-frame jitter in microseconds.
    pub max_jitter_us: u64,
    /// Maximum allowed single-frame spike in microseconds.
    pub max_spike_us: u64,
    /// Maximum allowed dropped-frame ratio in basis points (`100` = `1.00%`).
    pub max_dropped_ratio_bps: u16,
}

impl FrameBudget {
    /// Default 60 FPS frame-pacing budget (`16.67 ms` target, `18.5 ms` p99, `4.0 ms` jitter).
    pub const fn fps_60() -> Self {
        Self {
            target_frame_us: 16_667,
            max_p99_us: 18_500,
            max_jitter_us: 4_000,
            max_spike_us: 33_334,
            max_dropped_ratio_bps: 100,
        }
    }

    /// Default 120 FPS frame-pacing budget (`8.33 ms` target, `9.5 ms` p99, `2.0 ms` jitter).
    pub const fn fps_120() -> Self {
        Self {
            target_frame_us: 8_333,
            max_p99_us: 9_500,
            max_jitter_us: 2_000,
            max_spike_us: 16_667,
            max_dropped_ratio_bps: 50,
        }
    }

    /// Default 144 FPS frame-pacing budget (`6.94 ms` target, `8.0 ms` p99, `1.5 ms` jitter).
    pub const fn fps_144() -> Self {
        Self {
            target_frame_us: 6_944,
            max_p99_us: 8_000,
            max_jitter_us: 1_500,
            max_spike_us: 13_889,
            max_dropped_ratio_bps: 50,
        }
    }

    /// Returns `true` when the budget thresholds are self-consistent.
    pub const fn is_valid(&self) -> bool {
        self.target_frame_us > 0
            && self.max_p99_us >= self.target_frame_us
            && self.max_spike_us >= self.max_p99_us
            && self.max_dropped_ratio_bps <= BPS_DENOMINATOR
    }
}

/// Summary statistics computed from a sequence of frame times.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FramePacingStats {
    /// Total number of frames evaluated.
    pub sample_count: usize,
    /// Median (p50) frame time in microseconds.
    pub p50_us: u64,
    /// 95th percentile frame time in microseconds.
    pub p95_us: u64,
    /// 99th percentile frame time in microseconds.
    pub p99_us: u64,
    /// Worst single frame time in microseconds.
    pub max_us: u64,
    /// Maximum absolute delta between adjacent frames in microseconds.
    pub max_consecutive_jitter_us: u64,
    /// Count of frames strictly exceeding `budget.max_p99_us`.
    pub dropped_frames: usize,
    /// Dropped-frame ratio rounded down to basis points (`0..=10_000`).
    pub dropped_ratio_bps: u16,
}

/// Specific frame-pacing jitter budget violation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FramePacingFailure {
    /// Sample slice was empty.
    EmptySamples,
    /// Budget thresholds were inconsistent or out of range.
    InvalidBudget,
    /// One or more frame times were zero microseconds.
    ZeroFrameTime,
    /// p99 frame time exceeded `budget.max_p99_us`.
    P99Exceeded,
    /// Consecutive jitter exceeded `budget.max_jitter_us`.
    JitterExceeded,
    /// Single-frame spike exceeded `budget.max_spike_us`.
    SpikeExceeded,
    /// Dropped-frame ratio exceeded `budget.max_dropped_ratio_bps`.
    DroppedRatioExceeded,
}

/// Outcome returned by [`evaluate_frame_pacing`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FramePacingReport {
    /// `true` only when every frame-pacing budget constraint passed.
    pub ok: bool,
    /// Computed summary statistics when input was non-empty and budget valid.
    pub stats: Option<FramePacingStats>,
    /// All budget violations encountered.
    pub failures: Vec<FramePacingFailure>,
}

/// Computes the nearest-rank percentile on a non-empty sorted slice.
fn percentile_sorted(sorted: &[u64], pct: u8) -> u64 {
    let n = sorted.len() as u128;
    let rank = (n * u128::from(pct)).div_ceil(100);
    let idx = rank.saturating_sub(1).min(n.saturating_sub(1)) as usize;
    sorted[idx]
}

/// Zero-allocation budget check helper used by [`evaluate_frame_pacing`].
#[allow(clippy::too_many_arguments)]
pub const fn evaluate_frame_pacing_summary(
    p99_us: u64,
    max_jitter_us: u64,
    max_us: u64,
    dropped_ratio_bps: u16,
    budget_p99_us: u64,
    budget_jitter_us: u64,
    budget_spike_us: u64,
    budget_dropped_bps: u16,
) -> u8 {
    let mut mask = 0u8;
    if p99_us > budget_p99_us {
        mask |= 1 << 0;
    }
    if max_jitter_us > budget_jitter_us {
        mask |= 1 << 1;
    }
    if max_us > budget_spike_us {
        mask |= 1 << 2;
    }
    if dropped_ratio_bps > budget_dropped_bps {
        mask |= 1 << 3;
    }
    mask
}

/// Validates a sequence of frame times (microseconds) against `budget`.
pub fn evaluate_frame_pacing(samples_us: &[u64], budget: &FrameBudget) -> FramePacingReport {
    if !budget.is_valid() {
        return FramePacingReport {
            ok: false,
            stats: None,
            failures: vec![FramePacingFailure::InvalidBudget],
        };
    }
    if samples_us.is_empty() {
        return FramePacingReport {
            ok: false,
            stats: None,
            failures: vec![FramePacingFailure::EmptySamples],
        };
    }

    let mut failures = Vec::new();
    let mut has_zero = false;
    let mut max_jitter = 0u64;
    let mut dropped_frames = 0usize;

    for (idx, &ft) in samples_us.iter().enumerate() {
        if ft == 0 {
            has_zero = true;
        }
        if ft > budget.max_p99_us {
            dropped_frames += 1;
        }
        if idx > 0 {
            let delta = ft.abs_diff(samples_us[idx - 1]);
            if delta > max_jitter {
                max_jitter = delta;
            }
        }
    }
    if has_zero {
        failures.push(FramePacingFailure::ZeroFrameTime);
    }

    let mut sorted = samples_us.to_vec();
    sorted.sort_unstable();
    let p50_us = percentile_sorted(&sorted, 50);
    let p95_us = percentile_sorted(&sorted, 95);
    let p99_us = percentile_sorted(&sorted, 99);
    let max_us = *sorted.last().unwrap_or(&0);
    let dropped_ratio_bps = ((dropped_frames as u128).saturating_mul(u128::from(BPS_DENOMINATOR))
        / (samples_us.len() as u128))
        .min(u128::from(BPS_DENOMINATOR)) as u16;

    let mask = evaluate_frame_pacing_summary(
        p99_us,
        max_jitter,
        max_us,
        dropped_ratio_bps,
        budget.max_p99_us,
        budget.max_jitter_us,
        budget.max_spike_us,
        budget.max_dropped_ratio_bps,
    );
    const MAP: &[(u8, FramePacingFailure)] = &[
        (1 << 0, FramePacingFailure::P99Exceeded),
        (1 << 1, FramePacingFailure::JitterExceeded),
        (1 << 2, FramePacingFailure::SpikeExceeded),
        (1 << 3, FramePacingFailure::DroppedRatioExceeded),
    ];
    for &(bit, reason) in MAP {
        if (mask & bit) != 0 {
            failures.push(reason);
        }
    }

    FramePacingReport {
        ok: failures.is_empty(),
        stats: Some(FramePacingStats {
            sample_count: samples_us.len(),
            p50_us,
            p95_us,
            p99_us,
            max_us,
            max_consecutive_jitter_us: max_jitter,
            dropped_frames,
            dropped_ratio_bps,
        }),
        failures,
    }
}

// ============================================================================
// 4. Mod-Profile Integrity, Isolation, and Atomic Switch Latch
// ============================================================================

/// Single integrity-pinned file inside a mod profile.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ModProfileEntry {
    /// Relative POSIX path inside the profile overlay directory.
    pub rel_path: String,
    /// Expected FIPS 180-4 SHA-256 digest.
    pub expected_sha256: [u8; 32],
}

/// Self-contained mod profile descriptor validated before overlay mount.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ModProfile {
    /// Profile identifier (`[A-Za-z0-9._-]+`, non-empty, `<= 64` bytes).
    pub name: String,
    /// Absolute path to this profile's isolated mod directory.
    pub profile_dir: String,
    /// Absolute path to the read-only base game directory.
    pub game_dir: String,
    /// Absolute path to the user save directory.
    pub save_dir: String,
    /// Overlay must be mounted read-only so mods cannot mutate base assets.
    pub read_only_overlay: bool,
    /// Integrity-pinned mod files inside `profile_dir`.
    pub entries: Vec<ModProfileEntry>,
}

/// Mod-profile validation and isolation rejection reasons.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ModProfileFailure {
    /// Profile name is empty, too long, or contains forbidden characters.
    InvalidProfileName,
    /// A directory or entry path is invalid or attempts traversal.
    InvalidPath,
    /// A directory targets a sensitive host path.
    SensitiveHostPath,
    /// Profile directory overlaps `game_dir` or `save_dir`.
    DirectoryOverlap,
    /// Mod overlay requested writable access.
    OverlayWritable,
    /// Profile declared zero entries.
    EmptyProfile,
    /// Profile exceeded [`MAX_MOD_FILES_PER_PROFILE`].
    TooManyEntries,
    /// Profile listed the same relative entry path twice.
    DuplicateEntryPath,
    /// An expected mod file was missing from the verification set.
    MissingEntry,
    /// A mod file digest failed constant-time SHA-256 verification.
    DigestMismatch,
    /// Two active profiles share a name or overlap directories.
    CrossProfileConflict,
}

/// Validates a mod profile name against path injection and shell metacharacters.
pub fn is_valid_profile_name(name: &str) -> bool {
    if name.is_empty() || name.len() > MAX_MOD_PROFILE_NAME_LEN {
        return false;
    }
    if name.starts_with('.') || name.starts_with('-') || name.contains("..") {
        return false;
    }
    name.bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
}

/// Validates a single mod profile's metadata, isolation, and entry paths.
pub fn validate_mod_profile(profile: &ModProfile) -> Result<(), ModProfileFailure> {
    if !is_valid_profile_name(&profile.name) {
        return Err(ModProfileFailure::InvalidProfileName);
    }
    for dir in [&profile.profile_dir, &profile.game_dir, &profile.save_dir] {
        if !is_valid_abs_path(dir) {
            return Err(ModProfileFailure::InvalidPath);
        }
        if is_sensitive_host_path(dir) {
            return Err(ModProfileFailure::SensitiveHostPath);
        }
    }
    if paths_overlap(&profile.profile_dir, &profile.game_dir)
        || paths_overlap(&profile.profile_dir, &profile.save_dir)
        || paths_overlap(&profile.game_dir, &profile.save_dir)
    {
        return Err(ModProfileFailure::DirectoryOverlap);
    }
    if !profile.read_only_overlay {
        return Err(ModProfileFailure::OverlayWritable);
    }
    if profile.entries.is_empty() {
        return Err(ModProfileFailure::EmptyProfile);
    }
    if profile.entries.len() > MAX_MOD_FILES_PER_PROFILE {
        return Err(ModProfileFailure::TooManyEntries);
    }
    let mut seen = BTreeSet::new();
    for entry in &profile.entries {
        if !is_safe_manifest_path(&entry.rel_path) {
            return Err(ModProfileFailure::InvalidPath);
        }
        if !seen.insert(entry.rel_path.as_str()) {
            return Err(ModProfileFailure::DuplicateEntryPath);
        }
    }
    Ok(())
}

/// Validates every profile and guarantees pairwise isolation across active profiles.
pub fn validate_mod_profile_isolation(profiles: &[ModProfile]) -> Result<(), ModProfileFailure> {
    let mut seen_names = BTreeSet::new();
    for (i, p) in profiles.iter().enumerate() {
        validate_mod_profile(p)?;
        if !seen_names.insert(p.name.as_str()) {
            return Err(ModProfileFailure::CrossProfileConflict);
        }
        for q in &profiles[i + 1..] {
            if paths_overlap(&p.profile_dir, &q.profile_dir)
                || paths_overlap(&p.profile_dir, &q.save_dir)
                || paths_overlap(&p.profile_dir, &q.game_dir)
                || paths_overlap(&q.profile_dir, &p.save_dir)
                || paths_overlap(&q.profile_dir, &p.game_dir)
            {
                return Err(ModProfileFailure::CrossProfileConflict);
            }
        }
    }
    Ok(())
}

/// Verifies in-memory mod file payloads against a validated [`ModProfile`].
pub fn verify_mod_profile_digests(
    profile: &ModProfile,
    files: &[(&str, &[u8])],
) -> Result<(), ModProfileFailure> {
    validate_mod_profile(profile)?;
    for entry in &profile.entries {
        let Some(&(_, payload)) = files.iter().find(|&&(path, _)| path == entry.rel_path) else {
            return Err(ModProfileFailure::MissingEntry);
        };
        if verify_sha256_bytes(&entry.expected_sha256, payload).is_err() {
            return Err(ModProfileFailure::DigestMismatch);
        }
    }
    Ok(())
}

/// Errors returned by [`AtomicProfileSwitchLatch::switch_profile`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProfileSwitchError {
    /// Requested slot is already active.
    Unchanged,
    /// Monotonic generation counter reached `u32::MAX`.
    GenerationExhausted,
}

/// Packs `(generation, active_slot)` into a single atomic `u64`.
pub const fn pack_latch(generation: u32, active_slot: u32) -> u64 {
    ((generation as u64) << 32) | (active_slot as u64)
}

/// Unpacks a packed latch word back into `(generation, active_slot)`.
pub const fn unpack_latch(word: u64) -> (u32, u32) {
    ((word >> 32) as u32, word as u32)
}

/// Lock-free monotonic active mod-profile latch backed by a single `AtomicU64`.
///
/// The high 32 bits carry a strictly increasing switch generation; the low 32
/// bits identify the active validated profile slot.
pub struct AtomicProfileSwitchLatch {
    state: AtomicU64,
}

impl AtomicProfileSwitchLatch {
    /// Creates a new latch initialized to generation `0` and `initial_slot`.
    pub fn new(initial_slot: u32) -> Self {
        Self {
            state: AtomicU64::new(pack_latch(0, initial_slot)),
        }
    }

    /// Reads the current `(generation, active_slot)` snapshot with `Acquire` ordering.
    pub fn current(&self) -> (u32, u32) {
        unpack_latch(self.state.load(Ordering::Acquire))
    }

    /// Atomically transitions to `next_slot` via CAS, advancing generation by 1.
    pub fn switch_profile(&self, next_slot: u32) -> Result<(u32, u32), ProfileSwitchError> {
        let mut cur = self.state.load(Ordering::Acquire);
        loop {
            let (gen_id, cur_slot) = unpack_latch(cur);
            if cur_slot == next_slot {
                return Err(ProfileSwitchError::Unchanged);
            }
            let Some(next_gen) = gen_id.checked_add(1) else {
                return Err(ProfileSwitchError::GenerationExhausted);
            };
            let next = pack_latch(next_gen, next_slot);
            match self
                .state
                .compare_exchange(cur, next, Ordering::AcqRel, Ordering::Acquire)
            {
                Ok(_) => return Ok((next_gen, next_slot)),
                Err(observed) => cur = observed,
            }
        }
    }
}

#[cfg(all(test, not(loom)))]
mod tests {
    use super::*;
    use crate::sha256_bytes;

    fn sample_gui_input() -> VodkaGuiLaunchInput {
        VodkaGuiLaunchInput {
            vodka_version: "0.9.2".to_owned(),
            game_dir: "/games/title".to_owned(),
            game_dir_mode: MountMode::ReadOnly,
            save_dir: "/games/title-saves".to_owned(),
            profile_dir: "/profiles/default".to_owned(),
            extra_mounts: vec![("/usr".to_owned(), MountMode::ReadOnly)],
            wayland_display: Some("wayland-0".to_owned()),
            x11_display: Some(":0".to_owned()),
            has_ntsync: true,
            bwrap_unshare_all: true,
            bwrap_die_with_parent: true,
            bwrap_new_session: true,
            no_new_privs: true,
        }
    }

    #[test]
    fn vodka_gui_launch_accepts_092_and_rejects_regressions() {
        let ok = evaluate_vodka_gui_launch(&sample_gui_input());
        assert!(ok.ok, "unexpected failures: {:?}", ok.failures);

        let mut old = sample_gui_input();
        old.vodka_version = "0.9.1".to_owned();
        assert!(
            evaluate_vodka_gui_launch(&old)
                .failures
                .contains(&GuiLaunchFailure::UnsupportedVodkaVersion)
        );

        let mut pre = sample_gui_input();
        pre.vodka_version = "0.9.2-rc1".to_owned();
        assert!(
            evaluate_vodka_gui_launch(&pre)
                .failures
                .contains(&GuiLaunchFailure::UnsupportedVodkaVersion)
        );

        let mut overlap = sample_gui_input();
        overlap.save_dir = "/games/title/saves".to_owned();
        assert!(
            evaluate_vodka_gui_launch(&overlap)
                .failures
                .contains(&GuiLaunchFailure::DirectoryOverlap)
        );

        let mut rw = sample_gui_input();
        rw.game_dir_mode = MountMode::ReadWrite;
        assert!(
            evaluate_vodka_gui_launch(&rw)
                .failures
                .contains(&GuiLaunchFailure::MountPolicyRejected)
        );

        let mut bad_disp = sample_gui_input();
        bad_disp.wayland_display = Some("../wayland-0".to_owned());
        bad_disp.x11_display = Some("bad".to_owned());
        assert!(
            evaluate_vodka_gui_launch(&bad_disp)
                .failures
                .contains(&GuiLaunchFailure::MissingDisplayEndpoint)
        );

        let mut no_bwrap = sample_gui_input();
        no_bwrap.bwrap_new_session = false;
        no_bwrap.no_new_privs = false;
        let rep = evaluate_vodka_gui_launch(&no_bwrap);
        assert!(
            rep.failures
                .contains(&GuiLaunchFailure::IncompleteSandboxFlags)
        );
        assert!(
            rep.failures
                .contains(&GuiLaunchFailure::PrivilegeEscalationAllowed)
        );
    }

    #[test]
    fn sdl3_runtime_verifies_3420_and_wayland_first() {
        let good = Sdl3RuntimeInput {
            sdl_version: "3.4.20".to_owned(),
            video_driver_env: "wayland,x11".to_owned(),
            wayland_display: Some("wayland-1".to_owned()),
            xdg_runtime_dir: Some("/run/user/1000".to_owned()),
            has_vulkan_wsi_wayland: true,
            has_hidraw_uaccess: true,
            require_wayland_primary: true,
        };
        assert!(evaluate_sdl3_runtime(&good).ok);
        assert_eq!(
            evaluate_sdl3_runtime(&good).active_backend,
            SdlVideoBackend::Wayland
        );

        let mut old = good.clone();
        old.sdl_version = "3.4.19".to_owned();
        assert!(
            evaluate_sdl3_runtime(&old)
                .failures
                .contains(&Sdl3Failure::UnsupportedSdl3Version)
        );

        let mut x11_first = good.clone();
        x11_first.video_driver_env = "x11,wayland".to_owned();
        assert!(
            evaluate_sdl3_runtime(&x11_first)
                .failures
                .contains(&Sdl3Failure::WaylandNotPrimary)
        );

        let mut bad_xdg = good.clone();
        bad_xdg.xdg_runtime_dir = Some("/root/run".to_owned());
        assert!(
            evaluate_sdl3_runtime(&bad_xdg)
                .failures
                .contains(&Sdl3Failure::InvalidXdgRuntimeDir)
        );
    }

    #[test]
    fn frame_pacing_validates_60fps_budget_and_flags_spikes() {
        let smooth: Vec<u64> = (0..100)
            .map(|i| if i % 2 == 0 { 16_500 } else { 16_800 })
            .collect();
        let rep = evaluate_frame_pacing(&smooth, &FrameBudget::fps_60());
        assert!(rep.ok, "unexpected failures: {:?}", rep.failures);
        let st = rep.stats.unwrap();
        assert_eq!(st.max_consecutive_jitter_us, 300);
        assert_eq!(st.dropped_frames, 0);

        let mut spiky = smooth.clone();
        spiky[40] = 42_000;
        spiky[41] = 42_000;
        let bad = evaluate_frame_pacing(&spiky, &FrameBudget::fps_60());
        assert!(!bad.ok);
        assert!(bad.failures.contains(&FramePacingFailure::P99Exceeded));
        assert!(bad.failures.contains(&FramePacingFailure::JitterExceeded));
        assert!(bad.failures.contains(&FramePacingFailure::SpikeExceeded));
        assert!(
            bad.failures
                .contains(&FramePacingFailure::DroppedRatioExceeded)
        );

        assert_eq!(
            evaluate_frame_pacing(&[], &FrameBudget::fps_60()).failures,
            vec![FramePacingFailure::EmptySamples]
        );
    }

    #[test]
    fn mod_profile_integrity_and_pairwise_isolation() {
        let digest = sha256_bytes(b"mod-payload-a");
        let p1 = ModProfile {
            name: "alpha".to_owned(),
            profile_dir: "/profiles/alpha".to_owned(),
            game_dir: "/games/title".to_owned(),
            save_dir: "/saves/alpha".to_owned(),
            read_only_overlay: true,
            entries: vec![ModProfileEntry {
                rel_path: "mods/a.pak".to_owned(),
                expected_sha256: digest,
            }],
        };
        let p2 = ModProfile {
            name: "alpha2".to_owned(),
            profile_dir: "/profiles/alpha2".to_owned(),
            game_dir: "/games/title".to_owned(),
            save_dir: "/saves/alpha2".to_owned(),
            read_only_overlay: true,
            entries: vec![ModProfileEntry {
                rel_path: "mods/b.pak".to_owned(),
                expected_sha256: digest,
            }],
        };
        // Component-aware overlap check permits sibling prefixes like alpha vs alpha2.
        assert_eq!(validate_mod_profile_isolation(&[p1.clone(), p2]), Ok(()));
        assert_eq!(
            verify_mod_profile_digests(&p1, &[("mods/a.pak", b"mod-payload-a")]),
            Ok(())
        );
        assert_eq!(
            verify_mod_profile_digests(&p1, &[("mods/a.pak", b"tampered")]),
            Err(ModProfileFailure::DigestMismatch)
        );
        assert_eq!(
            verify_mod_profile_digests(&p1, &[]),
            Err(ModProfileFailure::MissingEntry)
        );

        let mut nested = p1.clone();
        nested.name = "nested".to_owned();
        nested.profile_dir = "/profiles/alpha/sub".to_owned();
        assert_eq!(
            validate_mod_profile_isolation(&[p1.clone(), nested]),
            Err(ModProfileFailure::CrossProfileConflict)
        );

        let mut writable = p1;
        writable.read_only_overlay = false;
        assert_eq!(
            validate_mod_profile(&writable),
            Err(ModProfileFailure::OverlayWritable)
        );
    }

    #[test]
    fn atomic_profile_switch_latch_monotonic() {
        let latch = AtomicProfileSwitchLatch::new(0);
        assert_eq!(latch.current(), (0, 0));
        assert_eq!(latch.switch_profile(0), Err(ProfileSwitchError::Unchanged));
        assert_eq!(latch.switch_profile(2), Ok((1, 2)));
        assert_eq!(latch.switch_profile(5), Ok((2, 5)));
        assert_eq!(latch.current(), (2, 5));
    }
}
