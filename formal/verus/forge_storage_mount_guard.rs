// Standalone Verus invariants for Wave 81 Track 81B (DAB-1482, M29.2):
// Forge storage mount guard, ZFS dataset containment, ReadWritePaths secret
// isolation, and shadow_mode outbound write blocking.
// Verify directly without --crate-type=lib. Zero escapes.

use vstd::prelude::*;

verus! {

pub enum PoolKind {
    Agents,
    Rpool,
    Unmounted,
}

pub enum PathRole {
    Repos,
    IrontombDb,
    CiWork,
    MirrorState,
    Secrets,
}

pub open spec fn is_agents_path(under_agents: bool) -> bool {
    under_agents
}

pub open spec fn mount_guard_allows(under_agents: bool, source_pool: PoolKind, has_traversal: bool) -> bool {
    if has_traversal {
        false
    } else if under_agents {
        matches!(source_pool, PoolKind::Agents)
    } else {
        !matches!(source_pool, PoolKind::Unmounted)
    }
}

pub open spec fn zfs_dataset_policy_ok(under_agents: bool, pool_is_agents: bool, dataset_under_agents: bool, has_traversal: bool) -> bool {
    if has_traversal {
        false
    } else if under_agents {
        pool_is_agents && dataset_under_agents
    } else {
        true
    }
}

pub open spec fn rw_path_allowed(role: PathRole) -> bool {
    match role {
        PathRole::Secrets => false,
        _ => true,
    }
}

pub open spec fn outbound_write_allowed(shadow_mode: bool, allowlisted_target: bool) -> bool {
    !shadow_mode && allowlisted_target
}

pub open spec fn snapshot_on_push_active(zfs_enabled: bool, snapshot_opt: bool) -> bool {
    zfs_enabled && snapshot_opt
}

pub proof fn proof_traversal_always_rejected(under_agents: bool, source_pool: PoolKind)
    ensures
        !mount_guard_allows(under_agents, source_pool, true),
{
}

pub proof fn proof_agents_path_rejects_rpool_fallback()
    ensures
        !mount_guard_allows(true, PoolKind::Rpool, false),
{
}

pub proof fn proof_agents_path_rejects_unmounted()
    ensures
        !mount_guard_allows(true, PoolKind::Unmounted, false),
{
}

pub proof fn proof_agents_path_accepts_agents_pool()
    ensures
        mount_guard_allows(true, PoolKind::Agents, false),
{
}

pub proof fn proof_non_agents_path_rejects_unmounted()
    ensures
        !mount_guard_allows(false, PoolKind::Unmounted, false),
{
}

pub proof fn proof_zfs_dataset_must_match_agents_pool(pool_is_agents: bool, ds_under_agents: bool)
    requires
        !pool_is_agents || !ds_under_agents,
    ensures
        !zfs_dataset_policy_ok(true, pool_is_agents, ds_under_agents, false),
{
}

pub proof fn proof_zfs_dataset_rejects_traversal(under_agents: bool, pool_is_agents: bool, ds_under_agents: bool)
    ensures
        !zfs_dataset_policy_ok(under_agents, pool_is_agents, ds_under_agents, true),
{
}

pub proof fn proof_secrets_never_in_rw_paths()
    ensures
        !rw_path_allowed(PathRole::Secrets),
{
}

pub proof fn proof_service_dirs_permitted_in_rw_paths()
    ensures
        rw_path_allowed(PathRole::Repos),
        rw_path_allowed(PathRole::IrontombDb),
        rw_path_allowed(PathRole::CiWork),
        rw_path_allowed(PathRole::MirrorState),
{
}

pub proof fn proof_shadow_mode_hard_blocks_outbound_writes(allowlisted: bool)
    ensures
        !outbound_write_allowed(true, allowlisted),
{
}

pub proof fn proof_unlisted_target_always_blocked(shadow_mode: bool)
    ensures
        !outbound_write_allowed(shadow_mode, false),
{
}

pub proof fn proof_snapshot_on_push_requires_zfs_enabled(snapshot_opt: bool)
    ensures
        !snapshot_on_push_active(false, snapshot_opt),
{
}

} // verus!

fn main() {}
