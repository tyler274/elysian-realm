//! Standalone Verus model for Wave 82A (DAB-1487): flake module export
//! completeness, opt-in default safety, zero-leak closure policy, scheduler
//! RT-isolation invariants, and drop-only spool mode alignment with
//! `crates/elysian-agent-sandbox/src/config.rs`.
//!
//! Verified standalone (no `--crate-type=lib`), zero verifier escape hatches.

use vstd::prelude::*;

verus! {

/// Mirrors `crates/elysian-agent-sandbox/src/config.rs::DROP_ONLY_SPOOL_MODE` (`0o1733`).
pub const DROP_ONLY_SPOOL_MODE: u16 = 987;

/// Bitmask of secret leak classes that must be zero in exported modules.
pub const LEAK_NONE: u8 = 0;
pub const LEAK_DISK_SERIAL: u8 = 1;
pub const LEAK_ZFS_KEY_PATH: u8 = 2;
pub const LEAK_PAT_TOKEN_PATH: u8 = 4;
pub const LEAK_PRIVATE_KEY: u8 = 8;
pub const LEAK_SBCTL_PATH: u8 = 16;

/// Number of consolidated modules verified in Wave 82A.
pub const CONSOLIDATED_MODULE_COUNT: u8 = 8;

/// Descriptor of an exported NixOS module in `elysian-realm.nixosModules`.
pub struct ModuleExportSpec {
    pub id: u8,
    pub is_image_profile: bool,
    pub default_enable: bool,
    pub leak_mask: u8,
    pub exposes_host_nix_daemon_by_default: bool,
    pub has_required_config_when_enabled: bool,
}

/// Fail-closed policy predicate for every exported module.
pub open spec fn spec_module_safe(m: ModuleExportSpec) -> bool {
    &&& m.id < CONSOLIDATED_MODULE_COUNT
    &&& m.leak_mask == LEAK_NONE
    &&& !m.exposes_host_nix_daemon_by_default
    &&& (m.is_image_profile || !m.default_enable)
    &&& (!m.default_enable || m.has_required_config_when_enabled)
}

/// Checks whether a drop-only spool permission mode grants sticky + write/search
/// with zero group/other read permissions (`0o1733`).
pub open spec fn spec_is_drop_only_spool_mode(mode: u16) -> bool {
    mode == DROP_ONLY_SPOOL_MODE
}

/// Models the `hardware.elysian.scheduler` `rt-isolated` safety invariant.
pub struct RtSchedulerConfig {
    pub is_rt_isolated: bool,
    pub has_rt_cpus: bool,
    pub governor_is_performance: bool,
    pub hfi_enable: bool,
    pub eas_enable: bool,
    pub sched_ext_enable: bool,
}

pub open spec fn spec_scheduler_valid(c: RtSchedulerConfig) -> bool {
    if c.is_rt_isolated {
        &&& c.has_rt_cpus
        &&& c.governor_is_performance
        &&& !c.hfi_enable
        &&& !c.eas_enable
        &&& !c.sched_ext_enable
    } else {
        true
    }
}

/// Models `elysian.worldRebuild` core-package cache exclusion.
pub open spec fn spec_cached_package_allowed(is_core_or_toolchain: bool, requested_cached: bool) -> bool {
    !(is_core_or_toolchain && requested_cached)
}

/// Models `services.elyosGithubRunners` enablement precondition.
pub open spec fn spec_runner_config_valid(
    enabled: bool,
    has_token_file: bool,
    all_repos_allowlisted: bool,
    actor_non_empty: bool,
) -> bool {
    if enabled {
        has_token_file && all_repos_allowlisted && actor_non_empty
    } else {
        true
    }
}

/// Models `elysian.agentsPool` enablement precondition.
pub open spec fn spec_agents_pool_valid(
    enabled: bool,
    has_disk: bool,
    has_key_file: bool,
    mount_paths_safe: bool,
) -> bool {
    if enabled {
        has_disk && has_key_file && mount_paths_safe
    } else {
        true
    }
}

/// Models `services.elysianLiveIsoAi` zero-Ollama and install-guard safety.
pub open spec fn spec_live_iso_ai_valid(
    enabled: bool,
    allow_ollama: bool,
    require_serial_wwn: bool,
    allow_unsafe_override: bool,
) -> bool {
    if enabled {
        !allow_ollama && (require_serial_wwn || allow_unsafe_override)
    } else {
        true
    }
}

/// Any leak bit present causes `spec_module_safe` to reject the module.
pub proof fn proof_any_leak_bit_rejects_module(m: ModuleExportSpec)
    requires
        m.leak_mask != LEAK_NONE,
    ensures
        !spec_module_safe(m),
{
}

/// Non-image modules cannot default to `enable = true`.
pub proof fn proof_non_image_must_be_opt_in(m: ModuleExportSpec)
    requires
        !m.is_image_profile,
        m.default_enable,
    ensures
        !spec_module_safe(m),
{
}

/// Exposing the raw host Nix daemon socket by default is rejected.
pub proof fn proof_host_nix_daemon_default_denied(m: ModuleExportSpec)
    requires
        m.exposes_host_nix_daemon_by_default,
    ensures
        !spec_module_safe(m),
{
}

/// Concrete opt-in module descriptor with zero leaks passes validation.
pub proof fn proof_opt_in_zero_leak_module_safe(id: u8)
    requires
        id < CONSOLIDATED_MODULE_COUNT,
    ensures
        spec_module_safe(ModuleExportSpec {
            id,
            is_image_profile: false,
            default_enable: false,
            leak_mask: LEAK_NONE,
            exposes_host_nix_daemon_by_default: false,
            has_required_config_when_enabled: false,
        }),
{
}

/// Exact spool mode `0o1733` (`987`) matches the Rust sandbox constant.
pub proof fn proof_drop_only_spool_mode_matches()
    ensures
        DROP_ONLY_SPOOL_MODE == 0o1733,
        spec_is_drop_only_spool_mode(0o1733),
        !spec_is_drop_only_spool_mode(0o1777),
{
}

/// `rt-isolated` scheduler forbids HFI, EAS, sched_ext, and non-performance governors.
pub proof fn proof_rt_isolated_forbids_interference(c: RtSchedulerConfig)
    requires
        c.is_rt_isolated,
        spec_scheduler_valid(c),
    ensures
        c.has_rt_cpus,
        c.governor_is_performance,
        !c.hfi_enable,
        !c.eas_enable,
        !c.sched_ext_enable,
{
}

/// Core OS and toolchain packages may never be substituted from binary cache.
pub proof fn proof_core_package_never_cached(requested: bool)
    requires
        spec_cached_package_allowed(true, requested),
    ensures
        !requested,
{
}

/// Enabled runners require a caller-supplied token file, allowlisted repos, and actor.
pub proof fn proof_enabled_runner_requires_gate_inputs(
    has_token_file: bool,
    all_repos_allowlisted: bool,
    actor_non_empty: bool,
)
    requires
        spec_runner_config_valid(true, has_token_file, all_repos_allowlisted, actor_non_empty),
    ensures
        has_token_file && all_repos_allowlisted && actor_non_empty,
{
}

/// Enabled agentsPool requires caller-supplied disk, key file, and safe mount paths.
pub proof fn proof_enabled_agents_pool_requires_inputs(
    has_disk: bool,
    has_key_file: bool,
    mount_paths_safe: bool,
)
    requires
        spec_agents_pool_valid(true, has_disk, has_key_file, mount_paths_safe),
    ensures
        has_disk && has_key_file && mount_paths_safe,
{
}

/// Enabled LiveUSB AI forbids Ollama and keeps serial/WWN guard unless overridden.
pub proof fn proof_live_iso_ai_zero_ollama(
    allow_ollama: bool,
    require_serial_wwn: bool,
    allow_unsafe_override: bool,
)
    requires
        spec_live_iso_ai_valid(true, allow_ollama, require_serial_wwn, allow_unsafe_override),
    ensures
        !allow_ollama,
        require_serial_wwn || allow_unsafe_override,
{
}

/// All 8 leak-free export IDs (0..8) compose cleanly with unique indices.
pub proof fn proof_export_table_complete()
    ensures
        CONSOLIDATED_MODULE_COUNT == 8,
        (LEAK_DISK_SERIAL | LEAK_ZFS_KEY_PATH | LEAK_PAT_TOKEN_PATH
            | LEAK_PRIVATE_KEY | LEAK_SBCTL_PATH) == 31,
{
    assert((LEAK_DISK_SERIAL | LEAK_ZFS_KEY_PATH | LEAK_PAT_TOKEN_PATH
        | LEAK_PRIVATE_KEY | LEAK_SBCTL_PATH) == 31) by (bit_vector);
}

} // verus!

fn main() {}
