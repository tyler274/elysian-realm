// Wave 85 Track 85G-PT (DAB-1439..DAB-1444, DAB-1213): M25/M26 Purple-Team invariants.
// Mirrors pure scalar kernels in crates/elysian-pnr-sta-audit/src/.
// Verify standalone WITHOUT --crate-type=lib.

use vstd::prelude::*;

verus! {

pub spec const MAX_BMC_DEPTH: u32 = 4096;
pub spec const MAX_SOLVER_CLAUSES: u32 = 16777216;
pub spec const MAX_FORMAT_BYTES: usize = 16777216;
pub spec const MAX_NESTING_DEPTH: usize = 64;
pub spec const MAX_TOKENS: usize = 262144;
pub spec const MAX_SDF_DELAY_PS: u64 = 1000000000;

pub open spec fn is_placement_cell_valid_spec(
    x: u32,
    y: u32,
    width: u32,
    height: u32,
    die_width: u32,
    die_height: u32,
    required_site: u16,
    actual_site: u16,
    is_fixed: bool,
    fixed_x: u32,
    fixed_y: u32,
    clock_region_used: u32,
    max_clock_region_cells: u32,
) -> bool {
    width > 0
        && height > 0
        && required_site == actual_site
        && (!is_fixed || (x == fixed_x && y == fixed_y))
        && clock_region_used <= max_clock_region_cells
        && (x as int) + (width as int) <= (die_width as int)
        && (y as int) + (height as int) <= (die_height as int)
}

pub open spec fn is_route_segment_valid_spec(
    src_node: u32,
    dst_node: u32,
    bvh_node_idx: u32,
    bvh_node_count: u32,
    is_clock_net: bool,
    uses_clock_track: bool,
    drc_clean: bool,
) -> bool {
    src_node != dst_node
        && bvh_node_idx < bvh_node_count
        && drc_clean
        && (is_clock_net == uses_clock_track)
}

pub open spec fn is_dfx_frame_write_allowed_spec(
    rp_id: u32,
    caller_rp_id: u32,
    static_lock_engaged: bool,
    touches_static_frame: bool,
    has_matching_pploc: bool,
    base_frame: u64,
    frame_count: u64,
    target_frame: u64,
    write_len: u64,
) -> bool {
    static_lock_engaged
        && !touches_static_frame
        && frame_count > 0
        && write_len > 0
        && (rp_id == caller_rp_id || has_matching_pploc)
        && (base_frame as int) + (frame_count as int) <= (u64::MAX as int)
        && (target_frame as int) + (write_len as int) <= (u64::MAX as int)
        && target_frame >= base_frame
        && (target_frame as int) + (write_len as int) <= (base_frame as int) + (frame_count as int)
}

pub open spec fn is_bmc_and_miter_valid_spec(
    vars: u32,
    clauses: u32,
    bmc_depth: u32,
    spec_inputs: u32,
    impl_inputs: u32,
    spec_outputs: u32,
    impl_outputs: u32,
) -> bool {
    vars > 0
        && clauses > 0
        && clauses <= MAX_SOLVER_CLAUSES
        && bmc_depth > 0
        && bmc_depth <= MAX_BMC_DEPTH
        && spec_inputs == impl_inputs
        && spec_outputs == impl_outputs
        && spec_outputs > 0
}

proof fn lemma_placement_zero_dim_denied(
    x: u32, y: u32, dw: u32, dh: u32, rs: u16, as_: u16, fx: u32, fy: u32, u: u32, m: u32,
)
    ensures
        !is_placement_cell_valid_spec(x, y, 0, 1, dw, dh, rs, as_, false, fx, fy, u, m),
        !is_placement_cell_valid_spec(x, y, 1, 0, dw, dh, rs, as_, false, fx, fy, u, m),
{
}

proof fn lemma_placement_site_mismatch_denied(
    x: u32, y: u32, w: u32, h: u32, dw: u32, dh: u32, rs: u16, as_: u16,
    fixed: bool, fx: u32, fy: u32, u: u32, m: u32,
)
    requires
        rs != as_,
    ensures
        !is_placement_cell_valid_spec(x, y, w, h, dw, dh, rs, as_, fixed, fx, fy, u, m),
{
}

proof fn lemma_placement_fixed_pin_move_denied(
    x: u32, y: u32, w: u32, h: u32, dw: u32, dh: u32, rs: u16, fx: u32, fy: u32, u: u32, m: u32,
)
    requires
        x != fx || y != fy,
    ensures
        !is_placement_cell_valid_spec(x, y, w, h, dw, dh, rs, rs, true, fx, fy, u, m),
{
}

proof fn lemma_placement_clock_region_overflow_denied(
    x: u32, y: u32, w: u32, h: u32, dw: u32, dh: u32, rs: u16, fx: u32, fy: u32, u: u32, m: u32,
)
    requires
        u > m,
    ensures
        !is_placement_cell_valid_spec(x, y, w, h, dw, dh, rs, rs, false, fx, fy, u, m),
{
}

proof fn lemma_placement_oob_denied(
    x: u32, y: u32, w: u32, h: u32, dw: u32, dh: u32, rs: u16, fx: u32, fy: u32, u: u32, m: u32,
)
    requires
        (x as int) + (w as int) > (dw as int) || (y as int) + (h as int) > (dh as int),
    ensures
        !is_placement_cell_valid_spec(x, y, w, h, dw, dh, rs, rs, false, fx, fy, u, m),
{
}

proof fn lemma_placement_non_vacuity()
    ensures
        is_placement_cell_valid_spec(10, 20, 4, 2, 100, 100, 1, 1, true, 10, 20, 8, 16),
        !is_placement_cell_valid_spec(11, 20, 4, 2, 100, 100, 1, 1, true, 10, 20, 8, 16),
{
}

proof fn lemma_route_self_loop_denied(n: u32, idx: u32, cnt: u32, c: bool, d: bool)
    ensures
        !is_route_segment_valid_spec(n, n, idx, cnt, c, c, d),
{
}

proof fn lemma_route_bvh_oob_denied(s: u32, t: u32, idx: u32, cnt: u32, c: bool, d: bool)
    requires
        idx >= cnt,
    ensures
        !is_route_segment_valid_spec(s, t, idx, cnt, c, c, d),
{
}

proof fn lemma_route_clock_isolation_denied(s: u32, t: u32, idx: u32, cnt: u32, cn: bool, ct: bool, d: bool)
    requires
        cn != ct,
    ensures
        !is_route_segment_valid_spec(s, t, idx, cnt, cn, ct, d),
{
}

proof fn lemma_route_drc_dirty_denied(s: u32, t: u32, idx: u32, cnt: u32, c: bool)
    ensures
        !is_route_segment_valid_spec(s, t, idx, cnt, c, c, false),
{
}

proof fn lemma_route_non_vacuity()
    ensures
        is_route_segment_valid_spec(1, 2, 0, 8, false, false, true),
        !is_route_segment_valid_spec(1, 2, 0, 8, true, false, true),
{
}

proof fn lemma_dfx_unlocked_denied(
    rp: u32, caller: u32, ts: bool, p: bool, base: u64, cnt: u64, tgt: u64, wl: u64,
)
    ensures
        !is_dfx_frame_write_allowed_spec(rp, caller, false, ts, p, base, cnt, tgt, wl),
{
}

proof fn lemma_dfx_static_frame_denied(
    rp: u32, caller: u32, p: bool, base: u64, cnt: u64, tgt: u64, wl: u64,
)
    ensures
        !is_dfx_frame_write_allowed_spec(rp, caller, true, true, p, base, cnt, tgt, wl),
{
}

proof fn lemma_dfx_cross_rp_without_pploc_denied(
    rp: u32, caller: u32, base: u64, cnt: u64, tgt: u64, wl: u64,
)
    requires
        rp != caller,
    ensures
        !is_dfx_frame_write_allowed_spec(rp, caller, true, false, false, base, cnt, tgt, wl),
{
}

proof fn lemma_dfx_oob_or_overflow_denied(
    rp: u32, base: u64, cnt: u64, tgt: u64, wl: u64,
)
    requires
        cnt == 0
            || wl == 0
            || tgt < base
            || (tgt as int) + (wl as int) > (base as int) + (cnt as int)
            || (tgt as int) + (wl as int) > (u64::MAX as int),
    ensures
        !is_dfx_frame_write_allowed_spec(rp, rp, true, false, false, base, cnt, tgt, wl),
{
}

proof fn lemma_dfx_non_vacuity()
    ensures
        is_dfx_frame_write_allowed_spec(2, 2, true, false, false, 1000, 128, 1010, 16),
        is_dfx_frame_write_allowed_spec(2, 3, true, false, true, 1000, 128, 1010, 16),
        !is_dfx_frame_write_allowed_spec(2, 3, true, false, false, 1000, 128, 1010, 16),
{
}

proof fn lemma_solver_unbounded_depth_denied(v: u32, c: u32, d: u32, i: u32, o: u32)
    requires
        d == 0 || d > MAX_BMC_DEPTH,
    ensures
        !is_bmc_and_miter_valid_spec(v, c, d, i, i, o, o),
{
}

proof fn lemma_solver_unbounded_clauses_denied(v: u32, c: u32, d: u32, i: u32, o: u32)
    requires
        c == 0 || c > MAX_SOLVER_CLAUSES,
    ensures
        !is_bmc_and_miter_valid_spec(v, c, d, i, i, o, o),
{
}

proof fn lemma_solver_port_mismatch_denied(
    v: u32, c: u32, d: u32, si: u32, ii: u32, so: u32, io: u32,
)
    requires
        si != ii || so != io || so == 0,
    ensures
        !is_bmc_and_miter_valid_spec(v, c, d, si, ii, so, io),
{
}

proof fn lemma_solver_non_vacuity()
    ensures
        is_bmc_and_miter_valid_spec(64, 128, 16, 4, 4, 2, 2),
        !is_bmc_and_miter_valid_spec(64, 128, 16, 4, 3, 2, 2),
{
}

} // verus!

fn main() {}
