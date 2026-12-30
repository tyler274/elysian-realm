//! Turnkey sandbox profile definitions, isolation validators, warm cache layout,
//! and DX latency budget evaluators for Elysian Realm (`DAB-1194`).
//!
//! Includes the primary `elysian-fields` profile (Bevy `0.20.1` + AccessKit,
//! `hsr_by_brando`, and Voicebox) with deterministic headless Lavapipe default
//! and opt-in isolated render-node / Vulkan Venus acceleration, plus profiles
//! for all core ElyOS repositories.

/// Root relative directory for shared sandbox caches.
pub const SANDBOX_CACHE_ROOT: &str = "agents/elysian/cache";
/// Bevy asset and pipeline cache directory.
pub const BEVY_CACHE_SUBDIR: &str = "agents/elysian/cache/bevy";
/// GPU shader cache directory.
pub const SHADER_CACHE_SUBDIR: &str = "agents/elysian/cache/shaders";
/// SPIR-V lowering cache directory.
pub const SPIRV_CACHE_SUBDIR: &str = "agents/elysian/cache/spirv";
/// Shared Cargo target / registry cache directory.
pub const CARGO_CACHE_SUBDIR: &str = "agents/elysian/cache/cargo";
/// Shared Nix evaluation / store cache directory.
pub const NIX_CACHE_SUBDIR: &str = "agents/elysian/cache/nix";

/// Minimum allowed vCPU quota per sandbox profile.
pub const MIN_SANDBOX_VCPUS: u16 = 1;
/// Maximum allowed vCPU quota per sandbox profile.
pub const MAX_SANDBOX_VCPUS: u16 = 64;
/// Minimum allowed memory quota per sandbox profile in MiB.
pub const MIN_SANDBOX_MEMORY_MIB: u32 = 256;
/// Maximum allowed memory quota per sandbox profile in MiB.
pub const MAX_SANDBOX_MEMORY_MIB: u32 = 131_072;

/// Target sandbox spawn latency in milliseconds (`< 1000 ms`).
pub const SPAWN_TARGET_MS: u32 = 1_000;
/// Target sandbox rollback latency in milliseconds (`< 200 ms`).
pub const ROLLBACK_TARGET_MS: u32 = 200;

/// Number of canonical sandbox profiles shipped in [`CANONICAL_SANDBOX_PROFILES`].
pub const CANONICAL_SANDBOX_PROFILE_COUNT: usize = 9;

/// GPU acceleration mode exposed inside a sandbox.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GpuAccessMode {
    /// Deterministic headless Mesa Lavapipe software Vulkan (default).
    HeadlessLavapipe,
    /// Opt-in isolated `/dev/dri/renderD*` node (no primary card node).
    RenderNodeOptIn,
    /// Opt-in virtualized Vulkan Venus device (no host display socket).
    VulkanVenusOptIn,
    /// Primary DRM card node (`/dev/dri/card*`), denied unless explicitly allowed.
    PrimaryCardExplicit,
}

impl GpuAccessMode {
    /// Short lowercase identifier suitable for CLI flags and JSON output.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::HeadlessLavapipe => "lavapipe",
            Self::RenderNodeOptIn => "render-node",
            Self::VulkanVenusOptIn => "venus",
            Self::PrimaryCardExplicit => "primary-card",
        }
    }

    /// True when this mode requires a primary DRM card node.
    pub const fn requires_primary_card(self) -> bool {
        matches!(self, Self::PrimaryCardExplicit)
    }

    /// True when this mode runs with deterministic headless software Vulkan.
    pub const fn is_headless_default(self) -> bool {
        matches!(self, Self::HeadlessLavapipe)
    }
}

/// Host socket and privileged device exposure policy (all denied by default).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HostSocketPolicy {
    /// Whether host X11 display sockets may be mounted (must stay `false`).
    pub allow_x11_socket: bool,
    /// Whether host Wayland display sockets may be mounted (must stay `false`).
    pub allow_wayland_socket: bool,
    /// Whether a primary DRM card node (`/dev/dri/card*`) may be exposed.
    pub allow_primary_card: bool,
    /// Whether host `nix-daemon` socket may be mounted (must stay `false`).
    pub allow_nix_daemon: bool,
}

impl HostSocketPolicy {
    /// Strict isolated default denying X11, Wayland, primary card, and `nix-daemon`.
    pub const fn isolated() -> Self {
        Self {
            allow_x11_socket: false,
            allow_wayland_socket: false,
            allow_primary_card: false,
            allow_nix_daemon: false,
        }
    }
}

/// Warm cache layout rooted under `agents/elysian/cache`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SandboxCacheLayout<'a> {
    /// Root cache directory (`agents/elysian/cache`).
    pub root: &'a str,
    /// Bevy asset / pipeline cache subdirectory.
    pub bevy: &'a str,
    /// Shader cache subdirectory.
    pub shaders: &'a str,
    /// SPIR-V lowering cache subdirectory.
    pub spirv: &'a str,
    /// Cargo cache subdirectory.
    pub cargo: &'a str,
    /// Nix cache subdirectory.
    pub nix: &'a str,
}

impl SandboxCacheLayout<'static> {
    /// Canonical warm cache layout under `agents/elysian/cache`.
    pub const fn canonical() -> Self {
        Self {
            root: SANDBOX_CACHE_ROOT,
            bevy: BEVY_CACHE_SUBDIR,
            shaders: SHADER_CACHE_SUBDIR,
            spirv: SPIRV_CACHE_SUBDIR,
            cargo: CARGO_CACHE_SUBDIR,
            nix: NIX_CACHE_SUBDIR,
        }
    }
}

/// DX latency budget tracking spawn and rollback targets.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DxLatencyBudget {
    /// Target spawn latency upper bound in milliseconds.
    pub spawn_target_ms: u32,
    /// Target rollback latency upper bound in milliseconds.
    pub rollback_target_ms: u32,
    /// Optional measured spawn latency in milliseconds.
    pub measured_spawn_ms: Option<u32>,
    /// Optional measured rollback latency in milliseconds.
    pub measured_rollback_ms: Option<u32>,
}

/// Evaluation status for a single latency metric.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BudgetStatus {
    /// Measured strictly below the target latency bound.
    Pass,
    /// Measured at or above the target latency bound.
    Fail,
    /// No measurement supplied yet.
    Unmeasured,
}

/// Combined outcome returned by [`evaluate_dx_budget`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DxBudgetReport {
    /// Spawn target status.
    pub spawn: BudgetStatus,
    /// Rollback target status.
    pub rollback: BudgetStatus,
}

/// Evaluate spawn and rollback latency measurements strictly (`measured < target`).
pub const fn evaluate_dx_budget(budget: DxLatencyBudget) -> DxBudgetReport {
    let spawn = match budget.measured_spawn_ms {
        None => BudgetStatus::Unmeasured,
        Some(ms) if budget.spawn_target_ms > 0 && ms < budget.spawn_target_ms => BudgetStatus::Pass,
        Some(_) => BudgetStatus::Fail,
    };
    let rollback = match budget.measured_rollback_ms {
        None => BudgetStatus::Unmeasured,
        Some(ms) if budget.rollback_target_ms > 0 && ms < budget.rollback_target_ms => {
            BudgetStatus::Pass
        }
        Some(_) => BudgetStatus::Fail,
    };
    DxBudgetReport { spawn, rollback }
}

/// Fail-closed validation error for sandbox profiles.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SandboxProfileError {
    /// Profile identifier is empty or contains disallowed characters.
    InvalidProfileId,
    /// Repository label is empty or malformed.
    InvalidRepo,
    /// Host X11 or Wayland display socket exposure is forbidden.
    HostDisplaySocketLeak,
    /// Host `nix-daemon` socket exposure is forbidden.
    HostNixDaemonLeak,
    /// Primary DRM card access denied without explicit opt-in.
    PrimaryCardDenied,
    /// GPU opt-in requested on a profile that does not allow render-node/Venus.
    GpuOptInDisallowed,
    /// Cache path escapes `agents/elysian/cache` or contains unsafe characters.
    InvalidCachePath,
    /// vCPU or memory quota falls outside allowed bounds.
    InvalidQuota,
    /// Component list must be non-empty.
    EmptyComponents,
}

/// Complete declarative sandbox profile for one repository or stack workload.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SandboxProfile<'a> {
    /// Stable CLI profile identifier (`--profile <id>`).
    pub id: &'a str,
    /// Short human-readable summary.
    pub description: &'a str,
    /// Primary repository name (`owner/repo`).
    pub repo: &'a str,
    /// Default GPU access mode (headless Lavapipe for determinism).
    pub gpu_mode: GpuAccessMode,
    /// Host socket and privileged device policy.
    pub sockets: HostSocketPolicy,
    /// Virtual CPU quota.
    pub vcpus: u16,
    /// Memory quota in MiB.
    pub memory_mib: u32,
    /// Warm shared cache layout under `agents/elysian/cache`.
    pub caches: SandboxCacheLayout<'a>,
    /// Key workspace components included in this profile.
    pub components: &'a [&'a str],
    /// DX spawn and rollback latency target budget.
    pub dx_budget: DxLatencyBudget,
    /// Whether callers may opt into isolated render-node or Vulkan Venus GPU mode.
    pub supports_render_node_opt_in: bool,
}

/// Validate a profile ID (`[a-z0-9-]`, length `1..=64`, no leading/trailing `-`).
pub fn is_valid_profile_id(id: &str) -> bool {
    let bytes = id.as_bytes();
    if bytes.is_empty() || bytes.len() > 64 {
        return false;
    }
    if bytes[0] == b'-' || bytes[bytes.len() - 1] == b'-' {
        return false;
    }
    let mut i = 0;
    while i < bytes.len() {
        let b = bytes[i];
        if !(b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-') {
            return false;
        }
        i += 1;
    }
    true
}

/// Validate a repository slug (`owner/name`, non-empty safe ASCII segments).
///
/// Rejects `.`, `..`, leading/trailing dots, consecutive `..`, extra `/`,
/// backslashes, NUL/control bytes, whitespace, and shell metacharacters.
pub fn is_valid_repo(repo: &str) -> bool {
    let Some((owner, name)) = repo.split_once('/') else {
        return false;
    };
    if owner.is_empty() || name.is_empty() || name.contains('/') {
        return false;
    }
    let check_seg = |seg: &str| {
        let bytes = seg.as_bytes();
        !bytes.is_empty()
            && bytes.len() <= 100
            && bytes[0] != b'.'
            && bytes[bytes.len() - 1] != b'.'
            && !seg.contains("..")
            && bytes
                .iter()
                .all(|&b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_' || b == b'.')
    };
    check_seg(owner) && check_seg(name)
}

/// Validate a relative cache path rooted at `expected_prefix`.
///
/// Rejects empty paths, absolute paths, traversal segments (`.` or `..`),
/// case-insensitive `.zfs` segments, backslashes, control characters,
/// whitespace, and shell metacharacters.
pub fn is_safe_rel_cache_path(path: &str, expected_prefix: &str) -> bool {
    let bytes = path.as_bytes();
    if bytes.is_empty() || bytes.len() > 256 || bytes[0] == b'/' || bytes[bytes.len() - 1] == b'/' {
        return false;
    }
    let prefix_bytes = expected_prefix.as_bytes();
    if bytes.len() < prefix_bytes.len() {
        return false;
    }
    let mut p = 0;
    while p < prefix_bytes.len() {
        if bytes[p] != prefix_bytes[p] {
            return false;
        }
        p += 1;
    }
    if bytes.len() > prefix_bytes.len() && bytes[prefix_bytes.len()] != b'/' {
        return false;
    }

    let mut seg_start = 0;
    let mut i = 0;
    while i <= bytes.len() {
        if i == bytes.len() || bytes[i] == b'/' {
            let seg = &bytes[seg_start..i];
            if seg.is_empty() || seg == b"." || seg == b".." || seg.eq_ignore_ascii_case(b".zfs") {
                return false;
            }
            seg_start = i + 1;
        } else {
            let b = bytes[i];
            if b <= 0x20
                || b == 0x7f
                || matches!(
                    b,
                    b'\\'
                        | b';'
                        | b'|'
                        | b'&'
                        | b'$'
                        | b'`'
                        | b'<'
                        | b'>'
                        | b'('
                        | b')'
                        | b'\''
                        | b'"'
                )
            {
                return false;
            }
        }
        i += 1;
    }
    true
}

/// Validate a [`SandboxCacheLayout`] against `agents/elysian/cache`.
pub fn validate_cache_layout(caches: &SandboxCacheLayout<'_>) -> Result<(), SandboxProfileError> {
    if !is_safe_rel_cache_path(caches.root, SANDBOX_CACHE_ROOT)
        || !is_safe_rel_cache_path(caches.bevy, SANDBOX_CACHE_ROOT)
        || !is_safe_rel_cache_path(caches.shaders, SANDBOX_CACHE_ROOT)
        || !is_safe_rel_cache_path(caches.spirv, SANDBOX_CACHE_ROOT)
        || !is_safe_rel_cache_path(caches.cargo, SANDBOX_CACHE_ROOT)
        || !is_safe_rel_cache_path(caches.nix, SANDBOX_CACHE_ROOT)
    {
        return Err(SandboxProfileError::InvalidCachePath);
    }
    Ok(())
}

/// Validate socket isolation, GPU mode opt-in, and resource quotas fail-closed.
pub const fn validate_sandbox_policy(
    sockets: HostSocketPolicy,
    gpu_mode: GpuAccessMode,
    supports_render_node_opt_in: bool,
    vcpus: u16,
    memory_mib: u32,
) -> Result<(), SandboxProfileError> {
    if sockets.allow_x11_socket || sockets.allow_wayland_socket {
        return Err(SandboxProfileError::HostDisplaySocketLeak);
    }
    if sockets.allow_nix_daemon {
        return Err(SandboxProfileError::HostNixDaemonLeak);
    }
    if gpu_mode.requires_primary_card() && !sockets.allow_primary_card {
        return Err(SandboxProfileError::PrimaryCardDenied);
    }
    if matches!(
        gpu_mode,
        GpuAccessMode::RenderNodeOptIn | GpuAccessMode::VulkanVenusOptIn
    ) && !supports_render_node_opt_in
    {
        return Err(SandboxProfileError::GpuOptInDisallowed);
    }
    if vcpus < MIN_SANDBOX_VCPUS
        || vcpus > MAX_SANDBOX_VCPUS
        || memory_mib < MIN_SANDBOX_MEMORY_MIB
        || memory_mib > MAX_SANDBOX_MEMORY_MIB
    {
        return Err(SandboxProfileError::InvalidQuota);
    }
    Ok(())
}

/// Validate a sandbox profile fail-closed against all isolation and quota rules.
pub fn validate_sandbox_profile(profile: &SandboxProfile<'_>) -> Result<(), SandboxProfileError> {
    if !is_valid_profile_id(profile.id) {
        return Err(SandboxProfileError::InvalidProfileId);
    }
    if !is_valid_repo(profile.repo) {
        return Err(SandboxProfileError::InvalidRepo);
    }
    validate_sandbox_policy(
        profile.sockets,
        profile.gpu_mode,
        profile.supports_render_node_opt_in,
        profile.vcpus,
        profile.memory_mib,
    )?;
    if profile.components.is_empty() {
        return Err(SandboxProfileError::EmptyComponents);
    }
    validate_cache_layout(&profile.caches)
}

/// Resolve an opt-in GPU mode request against a base [`SandboxProfile`].
///
/// Denies primary DRM card nodes unless explicitly permitted on `base`, and
/// denies isolated render-node / Vulkan Venus opt-in on profiles that do not
/// declare `supports_render_node_opt_in`.
pub const fn resolve_gpu_mode(
    base: &SandboxProfile<'_>,
    requested: GpuAccessMode,
) -> Result<GpuAccessMode, SandboxProfileError> {
    match requested {
        GpuAccessMode::HeadlessLavapipe => Ok(GpuAccessMode::HeadlessLavapipe),
        GpuAccessMode::RenderNodeOptIn | GpuAccessMode::VulkanVenusOptIn => {
            if base.supports_render_node_opt_in {
                Ok(requested)
            } else {
                Err(SandboxProfileError::GpuOptInDisallowed)
            }
        }
        GpuAccessMode::PrimaryCardExplicit => {
            if base.sockets.allow_primary_card {
                Ok(GpuAccessMode::PrimaryCardExplicit)
            } else {
                Err(SandboxProfileError::PrimaryCardDenied)
            }
        }
    }
}

const DEFAULT_BUDGET: DxLatencyBudget = DxLatencyBudget {
    spawn_target_ms: SPAWN_TARGET_MS,
    rollback_target_ms: ROLLBACK_TARGET_MS,
    measured_spawn_ms: None,
    measured_rollback_ms: None,
};

const ELYSIAN_FIELDS_COMPONENTS: &[&str] = &[
    "ElysianFields (Bevy 0.20.1 + AccessKit)",
    "hsr-catalog-*",
    "hsr-compiler",
    "hsr-render",
    "hsr-audio-mcp",
    "Voicebox",
];
const ELYSIA_KERNEL_COMPONENTS: &[&str] = &["elysia-kernel", "sched", "vfs", "zfs", "zswap", "bpf"];
const PHILIA_UEFI_COMPONENTS: &[&str] = &["philia093-boot", "bls", "eficore", "zfs", "ovmf-swtpm"];
const ELYLD_ELYMALLOC_COMPONENTS: &[&str] = &["elyld", "libelyld", "elymalloc", "vma-core"];
const ELYSIAN_REALM_COMPONENTS: &[&str] = &["elysian-cuda-vk", "elygit", "elysian-hw-profiles"];
const IRONTOMB_COMPONENTS: &[&str] = &["irontomb-core", "irontomb-store", "irontomb-service"];
const VOICEBOX_COMPONENTS: &[&str] = &["calibre-voicebox", "audio-pipeline", "tts-harness"];
const STUDIO_COMPONENTS: &[&str] = &["elysian-ui", "elysian-gpu", "elysian-slicer", "elysian-cli"];
const WEBSITE_COMPONENTS: &[&str] = &["ui", "web", "elysian-book-route", "wasm-hydrate"];

/// Canonical turnkey sandbox profiles for Elysian Fields and all core ElyOS repos.
pub const CANONICAL_SANDBOX_PROFILES: [SandboxProfile<'static>; CANONICAL_SANDBOX_PROFILE_COUNT] = [
    SandboxProfile {
        id: "elysian-fields",
        description: "Turnkey Bevy 0.20.1 + AccessKit, hsr_by_brando, and Voicebox sandbox",
        repo: "tyler274/ElysianFields",
        gpu_mode: GpuAccessMode::HeadlessLavapipe,
        sockets: HostSocketPolicy::isolated(),
        vcpus: 8,
        memory_mib: 16_384,
        caches: SandboxCacheLayout::canonical(),
        components: ELYSIAN_FIELDS_COMPONENTS,
        dx_budget: DEFAULT_BUDGET,
        supports_render_node_opt_in: true,
    },
    SandboxProfile {
        id: "elysia-kernel",
        description: "Elysia Rust kernel build, formal proof, and Firecracker/QEMU harness",
        repo: "tyler274/Elysia",
        gpu_mode: GpuAccessMode::HeadlessLavapipe,
        sockets: HostSocketPolicy::isolated(),
        vcpus: 8,
        memory_mib: 16_384,
        caches: SandboxCacheLayout::canonical(),
        components: ELYSIA_KERNEL_COMPONENTS,
        dx_budget: DEFAULT_BUDGET,
        supports_render_node_opt_in: false,
    },
    SandboxProfile {
        id: "philia093-uefi",
        description: "PhiLia093 UEFI bootloader dual-arch build and headless OVMF + swtpm",
        repo: "tyler274/PhiLia093",
        gpu_mode: GpuAccessMode::HeadlessLavapipe,
        sockets: HostSocketPolicy::isolated(),
        vcpus: 4,
        memory_mib: 8_192,
        caches: SandboxCacheLayout::canonical(),
        components: PHILIA_UEFI_COMPONENTS,
        dx_budget: DEFAULT_BUDGET,
        supports_render_node_opt_in: false,
    },
    SandboxProfile {
        id: "elyld-elymalloc",
        description: "ElyLD linker and ElyMalloc allocator test, Miri, Loom, and Kani sandbox",
        repo: "tyler274/ElyLD",
        gpu_mode: GpuAccessMode::HeadlessLavapipe,
        sockets: HostSocketPolicy::isolated(),
        vcpus: 8,
        memory_mib: 16_384,
        caches: SandboxCacheLayout::canonical(),
        components: ELYLD_ELYMALLOC_COMPONENTS,
        dx_budget: DEFAULT_BUDGET,
        supports_render_node_opt_in: false,
    },
    SandboxProfile {
        id: "elysian-realm",
        description: "Elysian Realm crates, CUDA-over-Vulkan compute, and Nix integration tests",
        repo: "tyler274/elysian-realm",
        gpu_mode: GpuAccessMode::HeadlessLavapipe,
        sockets: HostSocketPolicy::isolated(),
        vcpus: 8,
        memory_mib: 16_384,
        caches: SandboxCacheLayout::canonical(),
        components: ELYSIAN_REALM_COMPONENTS,
        dx_budget: DEFAULT_BUDGET,
        supports_render_node_opt_in: true,
    },
    SandboxProfile {
        id: "irontomb",
        description: "Irontomb forge core, SQLite store, and shadow parity audit sandbox",
        repo: "tyler274/irontomb",
        gpu_mode: GpuAccessMode::HeadlessLavapipe,
        sockets: HostSocketPolicy::isolated(),
        vcpus: 4,
        memory_mib: 8_192,
        caches: SandboxCacheLayout::canonical(),
        components: IRONTOMB_COMPONENTS,
        dx_budget: DEFAULT_BUDGET,
        supports_render_node_opt_in: false,
    },
    SandboxProfile {
        id: "calibre-voicebox",
        description: "Calibre Voicebox TTS and audio pipeline sandbox",
        repo: "tyler274/calibre-voicebox",
        gpu_mode: GpuAccessMode::HeadlessLavapipe,
        sockets: HostSocketPolicy::isolated(),
        vcpus: 4,
        memory_mib: 8_192,
        caches: SandboxCacheLayout::canonical(),
        components: VOICEBOX_COMPONENTS,
        dx_budget: DEFAULT_BUDGET,
        supports_render_node_opt_in: true,
    },
    SandboxProfile {
        id: "elysian-studio",
        description: "Elysian Studio slicer and headless Vulkan Lavapipe UI parity sandbox",
        repo: "tyler274/elysian-studio",
        gpu_mode: GpuAccessMode::HeadlessLavapipe,
        sockets: HostSocketPolicy::isolated(),
        vcpus: 8,
        memory_mib: 16_384,
        caches: SandboxCacheLayout::canonical(),
        components: STUDIO_COMPONENTS,
        dx_budget: DEFAULT_BUDGET,
        supports_render_node_opt_in: true,
    },
    SandboxProfile {
        id: "dabney-moe-website",
        description: "DabneyMoeWebsite Leptos SSR/hydrate and WASM build sandbox",
        repo: "tyler274/DabneyMoeWebsite",
        gpu_mode: GpuAccessMode::HeadlessLavapipe,
        sockets: HostSocketPolicy::isolated(),
        vcpus: 4,
        memory_mib: 8_192,
        caches: SandboxCacheLayout::canonical(),
        components: WEBSITE_COMPONENTS,
        dx_budget: DEFAULT_BUDGET,
        supports_render_node_opt_in: false,
    },
];

/// Look up a canonical sandbox profile by exact identifier.
pub fn find_sandbox_profile(id: &str) -> Option<&'static SandboxProfile<'static>> {
    CANONICAL_SANDBOX_PROFILES.iter().find(|p| p.id == id)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn all_canonical_profiles_validate_with_isolated_defaults() {
        assert_eq!(
            CANONICAL_SANDBOX_PROFILES.len(),
            CANONICAL_SANDBOX_PROFILE_COUNT
        );
        for profile in &CANONICAL_SANDBOX_PROFILES {
            assert_eq!(validate_sandbox_profile(profile), Ok(()));
            assert!(profile.gpu_mode.is_headless_default());
            assert!(!profile.sockets.allow_x11_socket);
            assert!(!profile.sockets.allow_wayland_socket);
            assert!(!profile.sockets.allow_primary_card);
            assert!(!profile.sockets.allow_nix_daemon);
        }
    }

    #[test]
    fn elysian_fields_includes_required_components_and_gpu_opt_in() {
        let fields = find_sandbox_profile("elysian-fields").expect("elysian-fields profile");
        assert!(
            fields
                .components
                .contains(&"ElysianFields (Bevy 0.20.1 + AccessKit)")
        );
        assert!(fields.components.contains(&"hsr-catalog-*"));
        assert!(fields.components.contains(&"hsr-compiler"));
        assert!(fields.components.contains(&"hsr-render"));
        assert!(fields.components.contains(&"hsr-audio-mcp"));
        assert!(fields.components.contains(&"Voicebox"));
        assert_eq!(
            resolve_gpu_mode(fields, GpuAccessMode::RenderNodeOptIn),
            Ok(GpuAccessMode::RenderNodeOptIn)
        );
        assert_eq!(
            resolve_gpu_mode(fields, GpuAccessMode::VulkanVenusOptIn),
            Ok(GpuAccessMode::VulkanVenusOptIn)
        );
        assert_eq!(
            resolve_gpu_mode(fields, GpuAccessMode::PrimaryCardExplicit),
            Err(SandboxProfileError::PrimaryCardDenied)
        );
    }

    #[test]
    fn rejects_display_nix_daemon_and_cache_escapes() {
        let base = *find_sandbox_profile("elysia-kernel").expect("elysia-kernel");
        let mut x11 = base;
        x11.sockets.allow_x11_socket = true;
        assert_eq!(
            validate_sandbox_profile(&x11),
            Err(SandboxProfileError::HostDisplaySocketLeak)
        );

        let mut wl = base;
        wl.sockets.allow_wayland_socket = true;
        assert_eq!(
            validate_sandbox_profile(&wl),
            Err(SandboxProfileError::HostDisplaySocketLeak)
        );

        let mut daemon = base;
        daemon.sockets.allow_nix_daemon = true;
        assert_eq!(
            validate_sandbox_profile(&daemon),
            Err(SandboxProfileError::HostNixDaemonLeak)
        );

        let mut bad_cache = base;
        bad_cache.caches.shaders = "agents/elysian/cache/../escape";
        assert_eq!(
            validate_sandbox_profile(&bad_cache),
            Err(SandboxProfileError::InvalidCachePath)
        );

        assert!(!is_valid_repo("/leading"));
        assert!(!is_valid_repo("trailing/"));
        assert!(!is_valid_repo("a/b/c"));
        assert!(!is_valid_repo("../.."));
        assert!(!is_valid_repo("./foo"));
        assert!(!is_valid_repo("foo/.."));
        assert!(!is_valid_repo("foo/.hidden"));
        assert!(!is_valid_repo("foo/bar..baz"));
        assert!(!is_valid_repo("a\\b"));
        assert!(!is_valid_repo("a/b\0c"));
        assert!(!is_valid_repo("a/b;id"));
        assert!(is_valid_repo("tyler274/elysian-realm"));
        assert!(is_valid_repo("tyler274/repo.v2"));
        assert!(!is_safe_rel_cache_path(
            "agents/elysian/cache/.zfs/snapshot",
            SANDBOX_CACHE_ROOT
        ));
        assert!(!is_safe_rel_cache_path(
            "agents/elysian/cache/.ZFS/x",
            SANDBOX_CACHE_ROOT
        ));
        assert!(!is_safe_rel_cache_path(
            "agents/elysian/cache/.Zfs",
            SANDBOX_CACHE_ROOT
        ));
        assert!(!is_safe_rel_cache_path(
            "/agents/elysian/cache",
            SANDBOX_CACHE_ROOT
        ));
        assert!(!is_safe_rel_cache_path(
            "agents/elysian/cache_evil",
            SANDBOX_CACHE_ROOT
        ));
        assert!(!is_safe_rel_cache_path(
            "agents/elysian/cache/a;id",
            SANDBOX_CACHE_ROOT
        ));
        assert_eq!(
            resolve_gpu_mode(&base, GpuAccessMode::RenderNodeOptIn),
            Err(SandboxProfileError::GpuOptInDisallowed)
        );
    }

    #[test]
    fn dx_latency_budget_evaluates_strict_bounds() {
        let report = evaluate_dx_budget(DxLatencyBudget {
            spawn_target_ms: SPAWN_TARGET_MS,
            rollback_target_ms: ROLLBACK_TARGET_MS,
            measured_spawn_ms: Some(999),
            measured_rollback_ms: Some(200),
        });
        assert_eq!(report.spawn, BudgetStatus::Pass);
        assert_eq!(report.rollback, BudgetStatus::Fail);

        let unknown = evaluate_dx_budget(DEFAULT_BUDGET);
        assert_eq!(unknown.spawn, BudgetStatus::Unmeasured);
        assert_eq!(unknown.rollback, BudgetStatus::Unmeasured);
    }
}
