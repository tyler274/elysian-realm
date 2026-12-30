// SPDX-FileCopyrightText: Copyright 2026 Tyler Port
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Unbounded Verus SMT proofs for Wave 85 Track 85F (`DAB-1444`, `[M26.4]`):
//! - Rectangle and frame-span overlap symmetry and alignment closure
//! - Zero static-region frame corruption across arbitrary reconfiguration sequences
//! - Zero cross-RP frame corruption between disjoint reconfigurable partitions
//! - Inductive DFX state-machine decoupler invariant and fault containment
//! - PPLOC boundary edge membership implies perimeter membership
//! - Packed 64-bit atomic state encoding roundtrip injectivity
//!
//! Zero verifier escapes.

use vstd::prelude::*;

verus! {

pub const MAX_GRID_DIM: u32 = 4096;
pub const DEFAULT_FRAME_ALIGN: u32 = 8;
pub const MAX_FRAME_WORDS: u32 = 65536;
pub const MAX_DFX_EPOCH: u64 = 0x00FF_FFFF_FFFF_FFFFu64;

pub open spec fn rects_overlap_spec(
    ax0: int,
    ay0: int,
    ax1: int,
    ay1: int,
    bx0: int,
    by0: int,
    bx1: int,
    by1: int,
) -> bool {
    ax0 <= ax1 && ay0 <= ay1 && bx0 <= bx1 && by0 <= by1
        && ax0 <= bx1 && bx0 <= ax1 && ay0 <= by1 && by0 <= ay1
}

pub open spec fn spans_overlap_spec(a_base: int, a_len: int, b_base: int, b_len: int) -> bool {
    a_len > 0 && b_len > 0 && a_base < b_base + b_len && b_base < a_base + a_len
}

pub open spec fn frame_in_span(frame: int, base: int, len: int) -> bool {
    len > 0 && frame >= base && frame < base + len
}

pub open spec fn is_aligned_spec(base: int, len: int, align: int) -> bool {
    align > 0 && len > 0 && base >= 0 && (base % align == 0) && (len % align == 0)
}

pub open spec fn is_on_perimeter_spec(x0: int, y0: int, x1: int, y1: int, x: int, y: int) -> bool {
    x0 <= x1 && y0 <= y1 && x >= x0 && x <= x1 && y >= y0 && y <= y1
        && (x == x0 || x == x1 || y == y0 || y == y1)
}

pub open spec fn matches_edge_spec(
    x0: int,
    y0: int,
    x1: int,
    y1: int,
    x: int,
    y: int,
    edge: int,
) -> bool {
    x0 <= x1 && y0 <= y1 && x >= x0 && x <= x1 && y >= y0 && y <= y1
        && ((edge == 0 && y == y1)
            || (edge == 1 && y == y0)
            || (edge == 2 && x == x1)
            || (edge == 3 && x == x0))
}

pub open spec fn frame_write_allowed_spec(
    frame: int,
    rp_base: int,
    rp_len: int,
    decoupled: bool,
) -> bool {
    decoupled && frame_in_span(frame, rp_base, rp_len)
}

pub open spec fn dfx_phase_invariant(phase: int, decoupled: bool) -> bool {
    if phase == 0 {
        !decoupled
    } else if phase >= 1 && phase <= 4 {
        decoupled
    } else {
        false
    }
}

pub open spec fn dfx_transition_spec(
    from_phase: int,
    from_dec: bool,
    from_epoch: int,
    to_phase: int,
    to_dec: bool,
    to_epoch: int,
) -> bool {
    to_epoch >= 0 && to_epoch <= MAX_DFX_EPOCH as int
        && ((from_phase == 0 && to_phase == 1 && !from_dec && to_dec && to_epoch == from_epoch)
            || (from_phase == 1 && to_phase == 2 && from_dec && to_dec && to_epoch == from_epoch)
            || (from_phase == 2 && to_phase == 3 && from_dec && to_dec && to_epoch == from_epoch)
            || (from_phase == 3 && to_phase == 0 && from_dec && !to_dec
                && from_epoch < MAX_DFX_EPOCH as int && to_epoch == from_epoch + 1)
            || ((from_phase == 1 || from_phase == 2 || from_phase == 3)
                && to_phase == 4 && from_dec && to_dec && to_epoch == from_epoch)
            || (from_phase == 4 && to_phase == 1 && from_dec && to_dec && to_epoch == from_epoch))
}

pub proof fn proof_rect_overlap_symmetric(
    ax0: int,
    ay0: int,
    ax1: int,
    ay1: int,
    bx0: int,
    by0: int,
    bx1: int,
    by1: int,
)
    ensures
        rects_overlap_spec(ax0, ay0, ax1, ay1, bx0, by0, bx1, by1)
            == rects_overlap_spec(bx0, by0, bx1, by1, ax0, ay0, ax1, ay1),
{
}

pub proof fn proof_span_overlap_symmetric(a_base: int, a_len: int, b_base: int, b_len: int)
    ensures
        spans_overlap_spec(a_base, a_len, b_base, b_len)
            == spans_overlap_spec(b_base, b_len, a_base, a_len),
{
}

pub proof fn proof_disjoint_spans_no_common_frame(
    frame: int,
    a_base: int,
    a_len: int,
    b_base: int,
    b_len: int,
)
    requires
        !spans_overlap_spec(a_base, a_len, b_base, b_len),
    ensures
        !(frame_in_span(frame, a_base, a_len) && frame_in_span(frame, b_base, b_len)),
{
}

pub proof fn proof_static_frame_never_writable_by_rp(
    frame: int,
    static_base: int,
    static_len: int,
    rp_base: int,
    rp_len: int,
    decoupled: bool,
)
    requires
        !spans_overlap_spec(static_base, static_len, rp_base, rp_len),
        frame_in_span(frame, static_base, static_len),
    ensures
        !frame_write_allowed_spec(frame, rp_base, rp_len, decoupled),
{
    proof_disjoint_spans_no_common_frame(frame, static_base, static_len, rp_base, rp_len);
}

pub proof fn proof_cross_rp_frame_isolation(
    frame: int,
    rp_a_base: int,
    rp_a_len: int,
    rp_b_base: int,
    rp_b_len: int,
    decoupled: bool,
)
    requires
        !spans_overlap_spec(rp_a_base, rp_a_len, rp_b_base, rp_b_len),
        frame_in_span(frame, rp_b_base, rp_b_len),
    ensures
        !frame_write_allowed_spec(frame, rp_a_base, rp_a_len, decoupled),
{
    proof_disjoint_spans_no_common_frame(frame, rp_a_base, rp_a_len, rp_b_base, rp_b_len);
}

pub proof fn proof_undecoupled_blocks_all_writes(
    frame: int,
    rp_base: int,
    rp_len: int,
)
    ensures
        !frame_write_allowed_spec(frame, rp_base, rp_len, false),
{
}

pub open spec fn apply_writes_seq(
    mem: Map<int, int>,
    writes: Seq<(int, int)>,
    rp_base: int,
    rp_len: int,
    decoupled: bool,
) -> Map<int, int>
    decreases writes.len(),
{
    if writes.len() == 0 {
        mem
    } else {
        let rest = apply_writes_seq(mem, writes.drop_last(), rp_base, rp_len, decoupled);
        let pair = writes.last();
        let addr = pair.0;
        let val = pair.1;
        if frame_write_allowed_spec(addr, rp_base, rp_len, decoupled) {
            rest.insert(addr, val)
        } else {
            rest
        }
    }
}

pub proof fn proof_static_region_preserved_across_sequence(
    mem: Map<int, int>,
    writes: Seq<(int, int)>,
    static_base: int,
    static_len: int,
    rp_base: int,
    rp_len: int,
    decoupled: bool,
    static_addr: int,
)
    requires
        !spans_overlap_spec(static_base, static_len, rp_base, rp_len),
        frame_in_span(static_addr, static_base, static_len),
    ensures
        apply_writes_seq(mem, writes, rp_base, rp_len, decoupled).dom().contains(static_addr)
            == mem.dom().contains(static_addr),
        mem.dom().contains(static_addr)
            ==> apply_writes_seq(mem, writes, rp_base, rp_len, decoupled)[static_addr]
                == mem[static_addr],
    decreases writes.len(),
{
    if writes.len() > 0 {
        proof_static_region_preserved_across_sequence(
            mem,
            writes.drop_last(),
            static_base,
            static_len,
            rp_base,
            rp_len,
            decoupled,
            static_addr,
        );
        let addr = writes.last().0;
        if frame_write_allowed_spec(addr, rp_base, rp_len, decoupled) {
            proof_static_frame_never_writable_by_rp(
                static_addr,
                static_base,
                static_len,
                rp_base,
                rp_len,
                decoupled,
            );
            assert(addr != static_addr);
        }
    }
}

pub proof fn proof_aligned_span_end_aligned(base: int, len: int, align: int)
    requires
        is_aligned_spec(base, len, align),
    ensures
        (base + len) % align == 0,
{
    let q_base = base / align;
    let q_len = len / align;
    assert(base == q_base * align) by (nonlinear_arith)
        requires
            align > 0,
            base % align == 0,
            q_base == base / align,
    ;
    assert(len == q_len * align) by (nonlinear_arith)
        requires
            align > 0,
            len % align == 0,
            q_len == len / align,
    ;
    assert(base + len == (q_base + q_len) * align) by (nonlinear_arith)
        requires
            base == q_base * align,
            len == q_len * align,
    ;
    vstd::arithmetic::div_mod::lemma_mod_multiples_basic(q_base + q_len, align);
}

pub proof fn proof_dfx_transition_preserves_invariant(
    from_phase: int,
    from_dec: bool,
    from_epoch: int,
    to_phase: int,
    to_dec: bool,
    to_epoch: int,
)
    requires
        dfx_phase_invariant(from_phase, from_dec),
        dfx_transition_spec(from_phase, from_dec, from_epoch, to_phase, to_dec, to_epoch),
    ensures
        dfx_phase_invariant(to_phase, to_dec),
        to_epoch >= from_epoch,
{
}

pub proof fn proof_faulted_cannot_jump_to_active(from_dec: bool, from_epoch: int, to_dec: bool, to_epoch: int)
    ensures
        !dfx_transition_spec(4, from_dec, from_epoch, 0, to_dec, to_epoch),
{
}

pub proof fn proof_pploc_edge_implies_perimeter(
    x0: int,
    y0: int,
    x1: int,
    y1: int,
    x: int,
    y: int,
    edge: int,
)
    requires
        matches_edge_spec(x0, y0, x1, y1, x, y, edge),
    ensures
        is_on_perimeter_spec(x0, y0, x1, y1, x, y),
{
}

pub proof fn proof_packed_state_roundtrip(phase: u64, decoupled: bool, epoch: u64)
    requires
        phase <= 4u64,
        epoch <= MAX_DFX_EPOCH,
    ensures
        ({
            let dec: u64 = if decoupled { 16u64 } else { 0u64 };
            let word: u64 = (epoch << 8u64) | dec | phase;
            (word & 0x0Fu64) == phase
                && ((word & 0xE0u64) == 0u64)
                && (((word & 16u64) != 0u64) == decoupled)
                && ((word >> 8u64) == epoch)
        }),
{
    let dec: u64 = if decoupled { 16u64 } else { 0u64 };
    assert((dec | phase) < 32u64) by (bit_vector)
        requires
            phase <= 4u64,
            dec == 0u64 || dec == 16u64,
    ;
    assert({
        let word: u64 = (epoch << 8u64) | dec | phase;
        (word & 0x0Fu64) == phase
            && ((word & 0xE0u64) == 0u64)
            && (((word & 16u64) != 0u64) == decoupled)
            && ((word >> 8u64) == epoch)
    }) by (bit_vector)
        requires
            phase <= 4u64,
            epoch <= 0x00FF_FFFF_FFFF_FFFFu64,
            dec == (if decoupled { 16u64 } else { 0u64 }),
    ;
}

} // verus!

fn main() {}
