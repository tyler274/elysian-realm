// Unbounded Verus invariants for `crates/elysian-hw-profiles/src/sandbox_profiles.rs` (`DAB-1194`).

use vstd::prelude::*;

verus! {

pub const MIN_SANDBOX_VCPUS: u16 = 1;
pub const MAX_SANDBOX_VCPUS: u16 = 64;
pub const MIN_SANDBOX_MEMORY_MIB: u32 = 256;
pub const MAX_SANDBOX_MEMORY_MIB: u32 = 131_072;
pub const SPAWN_TARGET_MS: u32 = 1_000;
pub const ROLLBACK_TARGET_MS: u32 = 200;
pub const CANONICAL_SANDBOX_PROFILE_COUNT: usize = 9;

#[derive(PartialEq, Eq, Structural)]
pub enum GpuAccessMode {
    HeadlessLavapipe,
    RenderNodeOptIn,
    VulkanVenusOptIn,
    PrimaryCardExplicit,
}

#[derive(PartialEq, Eq, Structural)]
pub enum BudgetStatus {
    Pass,
    Fail,
    Unmeasured,
}

pub open spec fn spec_profile_isolated(
    allow_x11: bool,
    allow_wayland: bool,
    allow_primary: bool,
    allow_nix_daemon: bool,
    supports_render_node_opt_in: bool,
    gpu_mode: GpuAccessMode,
    vcpus: u16,
    memory_mib: u32,
) -> bool {
    !allow_x11
        && !allow_wayland
        && !allow_nix_daemon
        && (gpu_mode != GpuAccessMode::PrimaryCardExplicit || allow_primary)
        && ((gpu_mode != GpuAccessMode::RenderNodeOptIn
            && gpu_mode != GpuAccessMode::VulkanVenusOptIn)
            || supports_render_node_opt_in)
        && vcpus >= MIN_SANDBOX_VCPUS
        && vcpus <= MAX_SANDBOX_VCPUS
        && memory_mib >= MIN_SANDBOX_MEMORY_MIB
        && memory_mib <= MAX_SANDBOX_MEMORY_MIB
}

pub fn validate_sandbox_profile(
    allow_x11: bool,
    allow_wayland: bool,
    allow_primary: bool,
    allow_nix_daemon: bool,
    supports_render_node_opt_in: bool,
    gpu_mode: GpuAccessMode,
    vcpus: u16,
    memory_mib: u32,
) -> (ok: bool)
    ensures
        ok == spec_profile_isolated(
            allow_x11,
            allow_wayland,
            allow_primary,
            allow_nix_daemon,
            supports_render_node_opt_in,
            gpu_mode,
            vcpus,
            memory_mib,
        ),
{
    if allow_x11 || allow_wayland || allow_nix_daemon {
        return false;
    }
    if gpu_mode == GpuAccessMode::PrimaryCardExplicit && !allow_primary {
        return false;
    }
    if (gpu_mode == GpuAccessMode::RenderNodeOptIn
        || gpu_mode == GpuAccessMode::VulkanVenusOptIn)
        && !supports_render_node_opt_in
    {
        return false;
    }
    vcpus >= MIN_SANDBOX_VCPUS
        && vcpus <= MAX_SANDBOX_VCPUS
        && memory_mib >= MIN_SANDBOX_MEMORY_MIB
        && memory_mib <= MAX_SANDBOX_MEMORY_MIB
}

pub fn resolve_gpu_mode(
    supports_render_node_opt_in: bool,
    allow_primary: bool,
    requested: GpuAccessMode,
) -> (allowed: bool)
    ensures
        requested == GpuAccessMode::HeadlessLavapipe ==> allowed,
        requested == GpuAccessMode::PrimaryCardExplicit ==> (allowed == allow_primary),
        (requested == GpuAccessMode::RenderNodeOptIn
            || requested == GpuAccessMode::VulkanVenusOptIn)
            ==> (allowed == supports_render_node_opt_in),
{
    match requested {
        GpuAccessMode::HeadlessLavapipe => true,
        GpuAccessMode::RenderNodeOptIn | GpuAccessMode::VulkanVenusOptIn => {
            supports_render_node_opt_in
        }
        GpuAccessMode::PrimaryCardExplicit => allow_primary,
    }
}

pub fn evaluate_dx_budget(
    spawn_target_ms: u32,
    measured_spawn_ms: Option<u32>,
    rollback_target_ms: u32,
    measured_rollback_ms: Option<u32>,
) -> (res: (BudgetStatus, BudgetStatus))
    ensures
        match measured_spawn_ms {
            None => res.0 == BudgetStatus::Unmeasured,
            Some(ms) => res.0 == if spawn_target_ms > 0 && ms < spawn_target_ms {
                BudgetStatus::Pass
            } else {
                BudgetStatus::Fail
            },
        },
        match measured_rollback_ms {
            None => res.1 == BudgetStatus::Unmeasured,
            Some(ms) => res.1 == if rollback_target_ms > 0 && ms < rollback_target_ms {
                BudgetStatus::Pass
            } else {
                BudgetStatus::Fail
            },
        },
{
    let s = match measured_spawn_ms {
        None => BudgetStatus::Unmeasured,
        Some(ms) => if spawn_target_ms > 0 && ms < spawn_target_ms {
            BudgetStatus::Pass
        } else {
            BudgetStatus::Fail
        },
    };
    let r = match measured_rollback_ms {
        None => BudgetStatus::Unmeasured,
        Some(ms) => if rollback_target_ms > 0 && ms < rollback_target_ms {
            BudgetStatus::Pass
        } else {
            BudgetStatus::Fail
        },
    };
    (s, r)
}

pub fn theorem_elysian_fields_default_is_valid()
    ensures
        spec_profile_isolated(false, false, false, false, true, GpuAccessMode::HeadlessLavapipe, 8, 16_384),
        !spec_profile_isolated(true, false, false, false, true, GpuAccessMode::HeadlessLavapipe, 8, 16_384),
        !spec_profile_isolated(false, true, false, false, true, GpuAccessMode::HeadlessLavapipe, 8, 16_384),
        !spec_profile_isolated(false, false, false, true, true, GpuAccessMode::HeadlessLavapipe, 8, 16_384),
        !spec_profile_isolated(false, false, false, false, true, GpuAccessMode::PrimaryCardExplicit, 8, 16_384),
        CANONICAL_SANDBOX_PROFILE_COUNT == 9,
{
}

pub fn theorem_gpu_opt_in_preserves_display_isolation()
    ensures
        forall|opt_in: bool, mode: GpuAccessMode, vcpus: u16, mem: u32|
            spec_profile_isolated(false, false, false, false, opt_in, mode, vcpus, mem)
            ==> mode != GpuAccessMode::PrimaryCardExplicit,
{
}

pub fn theorem_dx_budget_boundary_strict()
    ensures
        SPAWN_TARGET_MS == 1_000,
        ROLLBACK_TARGET_MS == 200,
{
    let r1 = evaluate_dx_budget(SPAWN_TARGET_MS, Some(999), ROLLBACK_TARGET_MS, Some(199));
    assert(r1.0 == BudgetStatus::Pass && r1.1 == BudgetStatus::Pass);
    let r2 = evaluate_dx_budget(SPAWN_TARGET_MS, Some(1_000), ROLLBACK_TARGET_MS, Some(200));
    assert(r2.0 == BudgetStatus::Fail && r2.1 == BudgetStatus::Fail);
}

fn main() {}

} // verus!
