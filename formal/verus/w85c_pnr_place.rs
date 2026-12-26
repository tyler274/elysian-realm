// Standalone Verus formal model for `elysian-pnr-place` (`DAB-1441`, `M26.1`).
// Models overflow-safe bounds checks, rectangle overlap symmetry, slot conflict
// isolation, site-type equality, fixed-pin immutability, clock-region capacity,
// IEEE-754 non-finite exponent rejection, and absorbing GPU gate revocation.

use vstd::prelude::*;

verus! {

pub const MAX_GRID_DIM: u32 = 4096;
pub const MAX_IN_FLIGHT_JOBS: u64 = 64;
pub const GATE_REVOKED_BIT: u64 = 0x8000_0000_0000_0000u64;
pub const IN_FLIGHT_MASK: u64 = 0x0000_0000_FFFF_FFFFu64;

pub open spec fn in_bounds_spec(
    x: u32,
    y: u32,
    w: u32,
    h: u32,
    grid_w: u32,
    grid_h: u32,
) -> bool {
    w > 0 && h > 0
        && (x as int) + (w as int) <= (grid_w as int)
        && (y as int) + (h as int) <= (grid_h as int)
}

pub open spec fn rects_overlap_spec(
    ax: u32,
    ay: u32,
    aw: u32,
    ah: u32,
    bx: u32,
    by: u32,
    bw: u32,
    bh: u32,
) -> bool {
    if (ax as int) + (aw as int) > (u32::MAX as int)
        || (ay as int) + (ah as int) > (u32::MAX as int)
        || (bx as int) + (bw as int) > (u32::MAX as int)
        || (by as int) + (bh as int) > (u32::MAX as int)
    {
        true
    } else {
        (ax as int) < (bx as int) + (bw as int)
            && (bx as int) < (ax as int) + (aw as int)
            && (ay as int) < (by as int) + (bh as int)
            && (by as int) < (ay as int) + (ah as int)
    }
}

pub open spec fn slots_conflict_spec(
    ax: u32,
    ay: u32,
    aw: u32,
    ah: u32,
    a_slot: u16,
    bx: u32,
    by: u32,
    bw: u32,
    bh: u32,
    b_slot: u16,
) -> bool {
    if !rects_overlap_spec(ax, ay, aw, ah, bx, by, bw, bh) {
        false
    } else if aw == 1 && ah == 1 && bw == 1 && bh == 1 && ax == bx && ay == by {
        a_slot == b_slot
    } else {
        true
    }
}

pub open spec fn fixed_pin_preserved_spec(
    fixed: bool,
    fx: u32,
    fy: u32,
    fslot: u16,
    px: u32,
    py: u32,
    pslot: u16,
) -> bool {
    !fixed || (fx == px && fy == py && fslot == pslot)
}

pub open spec fn region_within_capacity_spec(used: u32, add: u32, cap: u32) -> bool {
    (used as int) + (add as int) <= (cap as int)
}

pub open spec fn site_kind_matches_spec(cell_kind: u8, site_kind: u8) -> bool {
    cell_kind == site_kind
}

pub open spec fn is_f32_non_finite_spec(bits: u32) -> bool {
    ((bits >> 23u32) & 0xFFu32) == 0xFFu32
}

pub open spec fn is_f32_neg_nonzero_spec(bits: u32) -> bool {
    let sign = bits >> 31u32;
    let exp = (bits >> 23u32) & 0xFFu32;
    let frac = bits & 0x007F_FFFFu32;
    sign == 1u32 && (exp != 0u32 || frac != 0u32)
}

pub open spec fn gpu_bits_accepted_spec(bits: u32) -> bool {
    !is_f32_non_finite_spec(bits) && !is_f32_neg_nonzero_spec(bits)
}

pub open spec fn can_dispatch_spec(state: u64) -> bool {
    (state & GATE_REVOKED_BIT) == 0u64 && (state & IN_FLIGHT_MASK) < MAX_IN_FLIGHT_JOBS
}

pub open spec fn can_reclaim_spec(state: u64) -> bool {
    (state & GATE_REVOKED_BIT) != 0u64 && (state & IN_FLIGHT_MASK) == 0u64
}

pub proof fn proof_in_bounds_prevents_u32_overflow(
    x: u32,
    y: u32,
    w: u32,
    h: u32,
    grid_w: u32,
    grid_h: u32,
)
    requires
        in_bounds_spec(x, y, w, h, grid_w, grid_h),
        grid_w <= MAX_GRID_DIM,
        grid_h <= MAX_GRID_DIM,
    ensures
        x + w <= MAX_GRID_DIM,
        y + h <= MAX_GRID_DIM,
        w >= 1,
        h >= 1,
{
}

pub proof fn proof_rects_overlap_symmetric(
    ax: u32,
    ay: u32,
    aw: u32,
    ah: u32,
    bx: u32,
    by: u32,
    bw: u32,
    bh: u32,
)
    ensures
        rects_overlap_spec(ax, ay, aw, ah, bx, by, bw, bh)
            == rects_overlap_spec(bx, by, bw, bh, ax, ay, aw, ah),
{
}

pub proof fn proof_slots_conflict_distinct_single_tile_allowed(
    x: u32,
    y: u32,
    s1: u16,
    s2: u16,
)
    requires
        x < MAX_GRID_DIM,
        y < MAX_GRID_DIM,
        s1 != s2,
    ensures
        !slots_conflict_spec(x, y, 1, 1, s1, x, y, 1, 1, s2),
{
}

pub proof fn proof_slots_conflict_same_slot_rejected(
    x: u32,
    y: u32,
    s: u16,
)
    requires
        x < MAX_GRID_DIM,
        y < MAX_GRID_DIM,
    ensures
        slots_conflict_spec(x, y, 1, 1, s, x, y, 1, 1, s),
{
}

pub proof fn proof_multi_tile_overlap_always_conflicts(
    x: u32,
    y: u32,
    w: u32,
    h: u32,
    s1: u16,
    s2: u16,
)
    requires
        x < MAX_GRID_DIM,
        y < MAX_GRID_DIM,
        w >= 2,
        w <= 64,
        h >= 1,
        h <= 64,
    ensures
        slots_conflict_spec(x, y, w, h, s1, x, y, 1, 1, s2),
{
}

pub proof fn proof_fixed_pin_move_rejected(
    fx: u32,
    fy: u32,
    fslot: u16,
    px: u32,
    py: u32,
    pslot: u16,
)
    requires
        fx != px || fy != py || fslot != pslot,
    ensures
        !fixed_pin_preserved_spec(true, fx, fy, fslot, px, py, pslot),
{
}

pub proof fn proof_region_capacity_rejects_overflow(used: u32, add: u32, cap: u32)
    requires
        used == u32::MAX,
        add >= 1,
    ensures
        !region_within_capacity_spec(used, add, cap),
{
}

pub proof fn proof_region_capacity_sound(used: u32, add: u32, cap: u32)
    requires
        region_within_capacity_spec(used, add, cap),
    ensures
        (used as int) + (add as int) <= (cap as int),
{
}

pub proof fn proof_site_kind_exact(ck: u8, sk: u8)
    ensures
        site_kind_matches_spec(ck, sk) <==> (ck == sk),
{
}

pub proof fn proof_nan_inf_always_rejected(bits: u32)
    requires
        ((bits >> 23u32) & 0xFFu32) == 0xFFu32,
    ensures
        !gpu_bits_accepted_spec(bits),
{
}

pub proof fn proof_neg_nonzero_always_rejected(bits: u32)
    requires
        (bits >> 31u32) == 1u32,
        (((bits >> 23u32) & 0xFFu32) != 0u32) || ((bits & 0x007F_FFFFu32) != 0u32),
    ensures
        !gpu_bits_accepted_spec(bits),
{
}

pub proof fn proof_revoke_is_absorbing(state: u64)
    ensures
        ((state | GATE_REVOKED_BIT) & GATE_REVOKED_BIT) != 0u64,
        !can_dispatch_spec(state | GATE_REVOKED_BIT),
{
    assert(((state | 0x8000_0000_0000_0000u64) & 0x8000_0000_0000_0000u64) != 0u64) by (bit_vector);
}

pub proof fn proof_active_dispatch_blocks_reclaim(state: u64)
    requires
        (state & IN_FLIGHT_MASK) != 0u64,
    ensures
        !can_reclaim_spec(state),
{
}

pub proof fn proof_revoked_quiescent_allows_reclaim()
    ensures
        can_reclaim_spec(GATE_REVOKED_BIT),
{
    assert((0x8000_0000_0000_0000u64 & 0x8000_0000_0000_0000u64) != 0u64) by (bit_vector);
    assert((0x8000_0000_0000_0000u64 & 0x0000_0000_FFFF_FFFFu64) == 0u64) by (bit_vector);
}

pub proof fn proof_dispatch_cap_blocks_begin(state: u64)
    requires
        (state & IN_FLIGHT_MASK) == MAX_IN_FLIGHT_JOBS,
    ensures
        !can_dispatch_spec(state),
{
}

} // verus!

fn main() {}
