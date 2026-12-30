use vstd::prelude::*;

verus! {

spec const VODKA_MIN_MAJOR: u16 = 0;
spec const VODKA_MIN_MINOR: u16 = 9;
spec const VODKA_MIN_PATCH: u16 = 2;

spec const SDL3_MIN_MAJOR: u16 = 3;
spec const SDL3_MIN_MINOR: u16 = 4;
spec const SDL3_MIN_PATCH: u16 = 20;

spec const BPS_DENOMINATOR: u16 = 10000;

spec fn version_at_least_spec(
    found_major: u16,
    found_minor: u16,
    found_patch: u16,
    req_major: u16,
    req_minor: u16,
    req_patch: u16,
) -> bool {
    if found_major != req_major {
        found_major > req_major
    } else if found_minor != req_minor {
        found_minor > req_minor
    } else {
        found_patch >= req_patch
    }
}

fn version_at_least(
    found_major: u16,
    found_minor: u16,
    found_patch: u16,
    req_major: u16,
    req_minor: u16,
    req_patch: u16,
) -> (res: bool)
    ensures
        res == version_at_least_spec(
            found_major,
            found_minor,
            found_patch,
            req_major,
            req_minor,
            req_patch,
        ),
{
    if found_major != req_major {
        found_major > req_major
    } else if found_minor != req_minor {
        found_minor > req_minor
    } else {
        found_patch >= req_patch
    }
}

proof fn lemma_bitor_zero_u16(a: u16, b: u16)
    ensures
        ((a | b) == 0) <==> (a == 0 && b == 0),
{
    assert(((a | b) == 0) <==> (a == 0 && b == 0)) by (bit_vector);
}

proof fn lemma_bitor_zero_u8(a: u8, b: u8)
    ensures
        ((a | b) == 0) <==> (a == 0 && b == 0),
{
    assert(((a | b) == 0) <==> (a == 0 && b == 0)) by (bit_vector);
}

fn evaluate_gui_launch_mask(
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
) -> (mask: u16)
    ensures
        (mask == 0) <==> (
            version_at_least_spec(
                version_major,
                version_minor,
                version_patch,
                VODKA_MIN_MAJOR,
                VODKA_MIN_MINOR,
                VODKA_MIN_PATCH,
            )
            && mount_policy_ok
            && dirs_disjoint
            && display_ok
            && has_ntsync
            && bwrap_unshare_all
            && bwrap_die_with_parent
            && bwrap_new_session
            && no_new_privs
        ),
{
    let mut mask: u16 = 0;
    if !version_at_least(
        version_major,
        version_minor,
        version_patch,
        0,
        9,
        2,
    ) {
        let prev = mask;
        mask = mask | 1u16;
        proof { lemma_bitor_zero_u16(prev, 1u16); }
    }
    if !mount_policy_ok {
        let prev = mask;
        mask = mask | 2u16;
        proof { lemma_bitor_zero_u16(prev, 2u16); }
    }
    if !dirs_disjoint {
        let prev = mask;
        mask = mask | 4u16;
        proof { lemma_bitor_zero_u16(prev, 4u16); }
    }
    if !display_ok {
        let prev = mask;
        mask = mask | 8u16;
        proof { lemma_bitor_zero_u16(prev, 8u16); }
    }
    if !has_ntsync {
        let prev = mask;
        mask = mask | 16u16;
        proof { lemma_bitor_zero_u16(prev, 16u16); }
    }
    if !(bwrap_unshare_all && bwrap_die_with_parent && bwrap_new_session) {
        let prev = mask;
        mask = mask | 32u16;
        proof { lemma_bitor_zero_u16(prev, 32u16); }
    }
    if !no_new_privs {
        let prev = mask;
        mask = mask | 64u16;
        proof { lemma_bitor_zero_u16(prev, 64u16); }
    }
    mask
}

fn evaluate_sdl3_mask(
    sdl_major: u16,
    sdl_minor: u16,
    sdl_patch: u16,
    wayland_primary_ok: bool,
    wayland_display_ok: bool,
    xdg_runtime_ok: bool,
    has_vulkan_wsi_wayland: bool,
    has_hidraw_uaccess: bool,
) -> (mask: u8)
    ensures
        (mask == 0) <==> (
            version_at_least_spec(
                sdl_major,
                sdl_minor,
                sdl_patch,
                SDL3_MIN_MAJOR,
                SDL3_MIN_MINOR,
                SDL3_MIN_PATCH,
            )
            && wayland_primary_ok
            && wayland_display_ok
            && xdg_runtime_ok
            && has_vulkan_wsi_wayland
            && has_hidraw_uaccess
        ),
{
    let mut mask: u8 = 0;
    if !version_at_least(sdl_major, sdl_minor, sdl_patch, 3, 4, 20) {
        let prev = mask;
        mask = mask | 1u8;
        proof { lemma_bitor_zero_u8(prev, 1u8); }
    }
    if !wayland_primary_ok {
        let prev = mask;
        mask = mask | 2u8;
        proof { lemma_bitor_zero_u8(prev, 2u8); }
    }
    if !wayland_display_ok {
        let prev = mask;
        mask = mask | 4u8;
        proof { lemma_bitor_zero_u8(prev, 4u8); }
    }
    if !xdg_runtime_ok {
        let prev = mask;
        mask = mask | 8u8;
        proof { lemma_bitor_zero_u8(prev, 8u8); }
    }
    if !has_vulkan_wsi_wayland {
        let prev = mask;
        mask = mask | 16u8;
        proof { lemma_bitor_zero_u8(prev, 16u8); }
    }
    if !has_hidraw_uaccess {
        let prev = mask;
        mask = mask | 32u8;
        proof { lemma_bitor_zero_u8(prev, 32u8); }
    }
    mask
}

fn evaluate_frame_pacing_summary(
    p99_us: u64,
    max_jitter_us: u64,
    max_us: u64,
    dropped_ratio_bps: u16,
    budget_p99_us: u64,
    budget_jitter_us: u64,
    budget_spike_us: u64,
    budget_dropped_bps: u16,
) -> (mask: u8)
    ensures
        (mask == 0) <==> (
            p99_us <= budget_p99_us
            && max_jitter_us <= budget_jitter_us
            && max_us <= budget_spike_us
            && dropped_ratio_bps <= budget_dropped_bps
        ),
{
    let mut mask: u8 = 0;
    if p99_us > budget_p99_us {
        let prev = mask;
        mask = mask | 1u8;
        proof { lemma_bitor_zero_u8(prev, 1u8); }
    }
    if max_jitter_us > budget_jitter_us {
        let prev = mask;
        mask = mask | 2u8;
        proof { lemma_bitor_zero_u8(prev, 2u8); }
    }
    if max_us > budget_spike_us {
        let prev = mask;
        mask = mask | 4u8;
        proof { lemma_bitor_zero_u8(prev, 4u8); }
    }
    if dropped_ratio_bps > budget_dropped_bps {
        let prev = mask;
        mask = mask | 8u8;
        proof { lemma_bitor_zero_u8(prev, 8u8); }
    }
    mask
}

fn pack_latch(generation: u32, active_slot: u32) -> (word: u64)
    ensures
        #[verifier::truncate] ((word >> 32) as u32) == generation,
        #[verifier::truncate] (word as u32) == active_slot,
{
    let word = ((generation as u64) << 32) | (active_slot as u64);
    assert(#[verifier::truncate] (((((generation as u64) << 32) | (active_slot as u64)) >> 32) as u32) == generation) by (bit_vector);
    assert(#[verifier::truncate] ((((generation as u64) << 32) | (active_slot as u64)) as u32) == active_slot) by (bit_vector);
    word
}

proof fn lemma_version_at_least_reflexive(maj: u16, min: u16, pat: u16)
    ensures
        version_at_least_spec(maj, min, pat, maj, min, pat),
{
}

proof fn lemma_version_at_least_transitive(
    a_maj: u16,
    a_min: u16,
    a_pat: u16,
    b_maj: u16,
    b_min: u16,
    b_pat: u16,
    c_maj: u16,
    c_min: u16,
    c_pat: u16,
)
    requires
        version_at_least_spec(a_maj, a_min, a_pat, b_maj, b_min, b_pat),
        version_at_least_spec(b_maj, b_min, b_pat, c_maj, c_min, c_pat),
    ensures
        version_at_least_spec(a_maj, a_min, a_pat, c_maj, c_min, c_pat),
{
}

proof fn lemma_non_vacuity_and_bps_bound()
    ensures
        version_at_least_spec(0, 9, 2, VODKA_MIN_MAJOR, VODKA_MIN_MINOR, VODKA_MIN_PATCH),
        !version_at_least_spec(0, 9, 1, VODKA_MIN_MAJOR, VODKA_MIN_MINOR, VODKA_MIN_PATCH),
        version_at_least_spec(3, 4, 20, SDL3_MIN_MAJOR, SDL3_MIN_MINOR, SDL3_MIN_PATCH),
        !version_at_least_spec(3, 4, 19, SDL3_MIN_MAJOR, SDL3_MIN_MINOR, SDL3_MIN_PATCH),
        BPS_DENOMINATOR == 10000,
{
}

proof fn lemma_latch_switch_strictly_monotonic(gen_id: u32, cur_slot: u32, next_slot: u32)
    requires
        cur_slot != next_slot,
        gen_id < u32::MAX,
    ensures
        (gen_id + 1) as u32 > gen_id,
        (((gen_id + 1) as u64) << 32 | (next_slot as u64)) != ((gen_id as u64) << 32 | (cur_slot as u64)),
{
    assert((gen_id + 1) as u32 > gen_id);
    assert(
        (((gen_id + 1) as u64) << 32 | (next_slot as u64))
            != ((gen_id as u64) << 32 | (cur_slot as u64))
    ) by (bit_vector)
        requires
            gen_id < u32::MAX;
}

} // verus!

fn main() {}
