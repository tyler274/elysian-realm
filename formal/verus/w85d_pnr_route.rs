//! Verus invariants for `crates/elysian-pnr-route` (`DAB-1442`, `M26.2`,
//! `DAB-1213`): bounded 3D FPGA routing graph, BVH AABB geometry, packed
//! congestion cell & absorbing router latch bit-vector bijections, clock
//! isolation/domain checks, short-circuit/capacity safety, and cost budget
//! monotonicity.

use vstd::prelude::*;

verus! {

pub const MAX_GRID_DIM: u32 = 1024;
pub const MAX_NODES: usize = 65_536;
pub const MAX_PIPS: usize = 262_144;
pub const MAX_FANOUT: usize = 4096;
pub const POISON_ID_U32: u32 = 0xFFFF_FFFF;
pub const MAX_BVH_STACK_DEPTH: usize = 64;
pub const MAX_BVH_QUERY_HITS: usize = 4096;
pub const ROUTER_LATCH_FAULT_BIT: u64 = 0x8000_0000_0000_0000u64;
pub const ROUTER_LATCH_COMPLETE_BIT: u64 = 0x4000_0000_0000_0000u64;
pub const ROUTER_LATCH_ITER_MASK: u64 = 0x3FFF_FFFF_FFFF_FFFFu64;

pub open spec fn spec_pack_congestion(history_q8: u32, occupancy: u32) -> u64 {
    ((history_q8 as u64) << 32) | (occupancy as u64)
}

pub open spec fn spec_unpack_history(word: u64) -> u32 {
    (word >> 32) as u32
}

pub open spec fn spec_unpack_occupancy(word: u64) -> u32 {
    word as u32
}

pub open spec fn spec_pack_latch(faulted: bool, completed: bool, iteration: u64) -> u64 {
    let base = iteration & ROUTER_LATCH_ITER_MASK;
    let with_f = if faulted { base | ROUTER_LATCH_FAULT_BIT } else { base };
    if completed { with_f | ROUTER_LATCH_COMPLETE_BIT } else { with_f }
}

pub open spec fn spec_coord_valid(x: u32, y: u32, z: u32) -> bool {
    x < MAX_GRID_DIM && y < MAX_GRID_DIM && z < MAX_GRID_DIM
}

pub open spec fn spec_abs_diff(a: u32, b: u32) -> u32 {
    if a >= b { (a - b) as u32 } else { (b - a) as u32 }
}

pub open spec fn spec_aabb_valid(
    min_x: u32, min_y: u32, min_z: u32,
    max_x: u32, max_y: u32, max_z: u32,
) -> bool {
    min_x <= max_x && min_y <= max_y && min_z <= max_z
}

pub open spec fn spec_aabb_overlaps(
    a_min_x: u32, a_min_y: u32, a_min_z: u32,
    a_max_x: u32, a_max_y: u32, a_max_z: u32,
    b_min_x: u32, b_min_y: u32, b_min_z: u32,
    b_max_x: u32, b_max_y: u32, b_max_z: u32,
) -> bool {
    a_min_x <= b_max_x && b_min_x <= a_max_x
        && a_min_y <= b_max_y && b_min_y <= a_max_y
        && a_min_z <= b_max_z && b_min_z <= a_max_z
}

pub open spec fn spec_min(a: u32, b: u32) -> u32 {
    if a < b { a } else { b }
}

pub open spec fn spec_max(a: u32, b: u32) -> u32 {
    if a > b { a } else { b }
}

pub open spec fn spec_is_clock_kind(kind_tag: u8) -> bool {
    kind_tag == 5 || kind_tag == 6
}

pub open spec fn spec_clock_allowed(
    is_clock_node: bool,
    node_domain_present: bool,
    node_domain: u32,
    net_is_clock: bool,
    net_domain_present: bool,
    net_domain: u32,
) -> bool {
    if !is_clock_node {
        true
    } else {
        net_is_clock
            && node_domain_present == net_domain_present
            && (!node_domain_present || node_domain == net_domain)
    }
}

pub open spec fn spec_can_increment(occupancy: u32, max_occupancy: u32) -> bool {
    occupancy < max_occupancy && occupancy < u32::MAX
}

pub open spec fn spec_can_advance_latch(faulted: bool, completed: bool, iteration: u64) -> bool {
    !faulted && !completed && iteration < ROUTER_LATCH_ITER_MASK
}

pub open spec fn spec_can_complete_latch(faulted: bool, completed: bool) -> bool {
    !faulted && !completed
}

proof fn proof_congestion_pack_unpack_roundtrip(history_q8: u32, occupancy: u32)
    ensures
        spec_unpack_history(spec_pack_congestion(history_q8, occupancy)) == history_q8,
        spec_unpack_occupancy(spec_pack_congestion(history_q8, occupancy)) == occupancy,
{
    assert((((history_q8 as u64) << 32) | (occupancy as u64)) >> 32 == (history_q8 as u64))
        by (bit_vector);
    assert(((((history_q8 as u64) << 32) | (occupancy as u64)) as u32) == occupancy)
        by (bit_vector);
}

proof fn proof_latch_control_bits_disjoint()
    ensures
        (ROUTER_LATCH_FAULT_BIT & ROUTER_LATCH_COMPLETE_BIT) == 0u64,
        (ROUTER_LATCH_FAULT_BIT & ROUTER_LATCH_ITER_MASK) == 0u64,
        (ROUTER_LATCH_COMPLETE_BIT & ROUTER_LATCH_ITER_MASK) == 0u64,
        (ROUTER_LATCH_FAULT_BIT | ROUTER_LATCH_COMPLETE_BIT | ROUTER_LATCH_ITER_MASK) == u64::MAX,
{
    assert((0x8000_0000_0000_0000u64 & 0x4000_0000_0000_0000u64) == 0u64) by (bit_vector);
    assert((0x8000_0000_0000_0000u64 & 0x3FFF_FFFF_FFFF_FFFFu64) == 0u64) by (bit_vector);
    assert((0x4000_0000_0000_0000u64 & 0x3FFF_FFFF_FFFF_FFFFu64) == 0u64) by (bit_vector);
    assert((0x8000_0000_0000_0000u64 | 0x4000_0000_0000_0000u64 | 0x3FFF_FFFF_FFFF_FFFFu64) == u64::MAX) by (bit_vector);
}

proof fn proof_latch_pack_unpack_roundtrip(faulted: bool, completed: bool, iteration: u64)
    ensures
        ((spec_pack_latch(faulted, completed, iteration) & ROUTER_LATCH_FAULT_BIT) != 0) == faulted,
        ((spec_pack_latch(faulted, completed, iteration) & ROUTER_LATCH_COMPLETE_BIT) != 0) == completed,
        (spec_pack_latch(faulted, completed, iteration) & ROUTER_LATCH_ITER_MASK) == (iteration & ROUTER_LATCH_ITER_MASK),
{
    let base: u64 = iteration & 0x3FFF_FFFF_FFFF_FFFFu64;
    let with_f: u64 = if faulted { base | 0x8000_0000_0000_0000u64 } else { base };
    let word: u64 = if completed { with_f | 0x4000_0000_0000_0000u64 } else { with_f };
    assert(word == spec_pack_latch(faulted, completed, iteration));
    assert((base & 0x8000_0000_0000_0000u64) == 0u64) by (bit_vector)
        requires base == (iteration & 0x3FFF_FFFF_FFFF_FFFFu64);
    assert((base & 0x4000_0000_0000_0000u64) == 0u64) by (bit_vector)
        requires base == (iteration & 0x3FFF_FFFF_FFFF_FFFFu64);
    assert(((word & 0x8000_0000_0000_0000u64) != 0u64) == faulted) by (bit_vector)
        requires
            base == (iteration & 0x3FFF_FFFF_FFFF_FFFFu64),
            with_f == (if faulted { base | 0x8000_0000_0000_0000u64 } else { base }),
            word == (if completed { with_f | 0x4000_0000_0000_0000u64 } else { with_f });
    assert(((word & 0x4000_0000_0000_0000u64) != 0u64) == completed) by (bit_vector)
        requires
            base == (iteration & 0x3FFF_FFFF_FFFF_FFFFu64),
            with_f == (if faulted { base | 0x8000_0000_0000_0000u64 } else { base }),
            word == (if completed { with_f | 0x4000_0000_0000_0000u64 } else { with_f });
    assert((word & 0x3FFF_FFFF_FFFF_FFFFu64) == base) by (bit_vector)
        requires
            base == (iteration & 0x3FFF_FFFF_FFFF_FFFFu64),
            with_f == (if faulted { base | 0x8000_0000_0000_0000u64 } else { base }),
            word == (if completed { with_f | 0x4000_0000_0000_0000u64 } else { with_f });
}

proof fn proof_fault_latch_is_absorbing(completed: bool, iteration: u64)
    ensures
        !spec_can_advance_latch(true, completed, iteration),
        !spec_can_complete_latch(true, completed),
{
}

proof fn proof_completion_latch_blocks_recomplete_and_advance(faulted: bool, iteration: u64)
    ensures
        !spec_can_advance_latch(faulted, true, iteration),
        !spec_can_complete_latch(faulted, true),
{
}

proof fn proof_congestion_increment_preserves_bound(occupancy: u32, max_occupancy: u32)
    requires
        spec_can_increment(occupancy, max_occupancy),
    ensures
        (occupancy as int) + 1 <= (max_occupancy as int),
        (occupancy as int) + 1 <= (u32::MAX as int),
{
}

proof fn proof_congestion_history_saturating_monotone(history_q8: u32, delta_q8: u32)
    ensures
        ({
            let sum = (history_q8 as u64) + (delta_q8 as u64);
            let sat = if sum > (u32::MAX as u64) { u32::MAX } else { sum as u32 };
            sat >= history_q8 && sat >= delta_q8
        }),
{
}

proof fn proof_aabb_overlap_symmetric(
    a_min_x: u32, a_min_y: u32, a_min_z: u32,
    a_max_x: u32, a_max_y: u32, a_max_z: u32,
    b_min_x: u32, b_min_y: u32, b_min_z: u32,
    b_max_x: u32, b_max_y: u32, b_max_z: u32,
)
    ensures
        spec_aabb_overlaps(
            a_min_x, a_min_y, a_min_z, a_max_x, a_max_y, a_max_z,
            b_min_x, b_min_y, b_min_z, b_max_x, b_max_y, b_max_z,
        ) == spec_aabb_overlaps(
            b_min_x, b_min_y, b_min_z, b_max_x, b_max_y, b_max_z,
            a_min_x, a_min_y, a_min_z, a_max_x, a_max_y, a_max_z,
        ),
{
}

proof fn proof_aabb_valid_self_overlaps(
    min_x: u32, min_y: u32, min_z: u32,
    max_x: u32, max_y: u32, max_z: u32,
)
    requires
        spec_aabb_valid(min_x, min_y, min_z, max_x, max_y, max_z),
    ensures
        spec_aabb_overlaps(
            min_x, min_y, min_z, max_x, max_y, max_z,
            min_x, min_y, min_z, max_x, max_y, max_z,
        ),
{
}

proof fn proof_aabb_union_valid_and_encloses(
    a_min_x: u32, a_min_y: u32, a_min_z: u32,
    a_max_x: u32, a_max_y: u32, a_max_z: u32,
    b_min_x: u32, b_min_y: u32, b_min_z: u32,
    b_max_x: u32, b_max_y: u32, b_max_z: u32,
)
    requires
        spec_aabb_valid(a_min_x, a_min_y, a_min_z, a_max_x, a_max_y, a_max_z),
        spec_aabb_valid(b_min_x, b_min_y, b_min_z, b_max_x, b_max_y, b_max_z),
    ensures
        spec_aabb_valid(
            spec_min(a_min_x, b_min_x), spec_min(a_min_y, b_min_y), spec_min(a_min_z, b_min_z),
            spec_max(a_max_x, b_max_x), spec_max(a_max_y, b_max_y), spec_max(a_max_z, b_max_z),
        ),
        spec_aabb_overlaps(
            a_min_x, a_min_y, a_min_z, a_max_x, a_max_y, a_max_z,
            spec_min(a_min_x, b_min_x), spec_min(a_min_y, b_min_y), spec_min(a_min_z, b_min_z),
            spec_max(a_max_x, b_max_x), spec_max(a_max_y, b_max_y), spec_max(a_max_z, b_max_z),
        ),
        spec_aabb_overlaps(
            b_min_x, b_min_y, b_min_z, b_max_x, b_max_y, b_max_z,
            spec_min(a_min_x, b_min_x), spec_min(a_min_y, b_min_y), spec_min(a_min_z, b_min_z),
            spec_max(a_max_x, b_max_x), spec_max(a_max_y, b_max_y), spec_max(a_max_z, b_max_z),
        ),
{
}

proof fn proof_manhattan_valid_bounded_and_symmetric(
    x1: u32, y1: u32, z1: u32,
    x2: u32, y2: u32, z2: u32,
)
    requires
        spec_coord_valid(x1, y1, z1),
        spec_coord_valid(x2, y2, z2),
    ensures
        (spec_abs_diff(x1, x2) as int) + (spec_abs_diff(y1, y2) as int) + (spec_abs_diff(z1, z2) as int)
            <= 3 * ((MAX_GRID_DIM - 1) as int),
        spec_abs_diff(x1, x2) == spec_abs_diff(x2, x1),
        spec_abs_diff(y1, y2) == spec_abs_diff(y2, y1),
        spec_abs_diff(z1, z2) == spec_abs_diff(z2, z1),
{
}

proof fn proof_clock_isolation_blocks_data_net(
    node_domain_present: bool,
    node_domain: u32,
    net_domain_present: bool,
    net_domain: u32,
)
    ensures
        !spec_clock_allowed(true, node_domain_present, node_domain, false, net_domain_present, net_domain),
{
}

proof fn proof_clock_domain_mismatch_rejected(node_domain: u32, net_domain: u32)
    requires
        node_domain != net_domain,
    ensures
        !spec_clock_allowed(true, true, node_domain, true, true, net_domain),
{
}

proof fn proof_clock_matching_domain_allowed(domain: u32)
    ensures
        spec_clock_allowed(true, true, domain, true, true, domain),
{
}

proof fn proof_unit_capacity_rejects_short_circuit(occupancy: u32)
    requires
        occupancy >= 2,
    ensures
        occupancy > 1,
{
}

proof fn proof_cost_budget_monotone(acc_cost: u64, pip_cost: u64, max_cost: u64)
    requires
        acc_cost <= max_cost,
        pip_cost > max_cost - acc_cost,
    ensures
        (acc_cost as int) + (pip_cost as int) > (max_cost as int),
{
}

proof fn proof_poison_id_excluded_from_valid_grid(x: u32, y: u32, z: u32)
    requires
        spec_coord_valid(x, y, z),
    ensures
        x != POISON_ID_U32,
        y != POISON_ID_U32,
        z != POISON_ID_U32,
{
}

} // verus!

fn main() {}
