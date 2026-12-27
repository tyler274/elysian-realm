// Standalone Verus specification for Wave 101 Track 101C (DAB-1844, M45.1).
// Models pure-Elysia L1/L2 dogfood loop policy, rollback FSM, Wayland UX
// bounds, shadow workflow authority boundaries, and absorbing latch.

#[allow(unused_imports)]
use vstd::prelude::*;

verus! {

pub spec const DOGFOOD_MIN_MEMORY_MIB: u64 = 4096;
pub spec const DOGFOOD_MAX_VCPUS: u64 = 16;
pub spec const DOGFOOD_MAX_BOOT_TIMEOUT_SECS: u64 = 300;
pub spec const DOGFOOD_MAX_BUILD_TIMEOUT_SECS: u64 = 3600;
pub spec const DOGFOOD_MAX_TRIALS: u64 = 64;
pub spec const DOGFOOD_UX_REQUIRED_COUNT: u64 = 7;
pub spec const DOGFOOD_HIDPI_MIN_SCALE_PCT: u64 = 100;
pub spec const DOGFOOD_HIDPI_MAX_SCALE_PCT: u64 = 400;
pub spec const DOGFOOD_VRR_MIN_PERIOD_NS: u64 = 1000000;
pub spec const DOGFOOD_VRR_MAX_PERIOD_NS: u64 = 41666667;
pub spec const DOGFOOD_HDR10_MAX_NITS: u64 = 10000;
pub spec const DOGFOOD_FAULT_BIT: u64 = 1;
pub spec const DOGFOOD_EPOCH_SHIFT: u64 = 1;
pub spec const DOGFOOD_MAX_EPOCH: u64 = 9223372036854775807;

pub open spec fn trial_config_ok(
    mem_mib: u64,
    vcpus: u64,
    pure_elysia: bool,
    cow_rollback: bool,
    host_rw: bool,
) -> bool {
    mem_mib >= DOGFOOD_MIN_MEMORY_MIB
        && vcpus >= 1 && vcpus <= DOGFOOD_MAX_VCPUS
        && pure_elysia && cow_rollback && !host_rw
}

pub open spec fn transition_ok(from: u8, to: u8) -> bool {
    if to == 7u8 {
        true
    } else {
        (from == 0u8 && to == 1u8)
            || (from == 1u8 && to == 2u8)
            || (from == 2u8 && to == 3u8)
            || (from == 3u8 && to == 4u8)
            || (from == 4u8 && to == 5u8)
            || (from == 7u8 && to == 5u8)
            || (from == 5u8 && to == 6u8)
    }
}

pub open spec fn shadow_authority_ok(linear_auth: bool, gh_git_auth: bool, smoke_ok: bool) -> bool {
    linear_auth && gh_git_auth && smoke_ok
}

pub proof fn lemma_dogfood_requires_pure_elysia_and_rollback(
    mem_mib: u64,
    vcpus: u64,
    pure_elysia: bool,
    cow_rollback: bool,
    host_rw: bool,
)
    requires
        trial_config_ok(mem_mib, vcpus, pure_elysia, cow_rollback, host_rw),
    ensures
        pure_elysia && cow_rollback && !host_rw,
        mem_mib >= 4096,
        vcpus >= 1 && vcpus <= 16,
{
}

pub proof fn lemma_dogfood_complete_requires_rollback(from: u8)
    ensures
        transition_ok(from, 6u8) == (from == 5u8),
{
}

pub proof fn lemma_dogfood_shadow_preserves_authority(
    linear_auth: bool,
    gh_git_auth: bool,
    smoke_ok: bool,
)
    requires
        shadow_authority_ok(linear_auth, gh_git_auth, smoke_ok),
    ensures
        linear_auth && gh_git_auth,
{
}

pub proof fn lemma_dogfood_latch_fault_absorbing(raw: u64)
    ensures
        ((raw | DOGFOOD_FAULT_BIT) & DOGFOOD_FAULT_BIT) != 0,
        (raw | DOGFOOD_FAULT_BIT) >> DOGFOOD_EPOCH_SHIFT == raw >> DOGFOOD_EPOCH_SHIFT,
{
    assert(((raw | 1u64) & 1u64) == 1u64) by (bit_vector);
    assert((raw | 1u64) >> 1u64 == raw >> 1u64) by (bit_vector);
}

pub proof fn lemma_dogfood_bounds_consistent()
    ensures
        DOGFOOD_MAX_BOOT_TIMEOUT_SECS == 300,
        DOGFOOD_MAX_BUILD_TIMEOUT_SECS == 3600,
        DOGFOOD_MAX_TRIALS == 64,
        DOGFOOD_UX_REQUIRED_COUNT == 7,
        DOGFOOD_HIDPI_MIN_SCALE_PCT < DOGFOOD_HIDPI_MAX_SCALE_PCT,
        DOGFOOD_VRR_MIN_PERIOD_NS < DOGFOOD_VRR_MAX_PERIOD_NS,
        DOGFOOD_HDR10_MAX_NITS == 10000,
        DOGFOOD_MAX_EPOCH == 9223372036854775807,
{
}

} // verus!

fn main() {}
