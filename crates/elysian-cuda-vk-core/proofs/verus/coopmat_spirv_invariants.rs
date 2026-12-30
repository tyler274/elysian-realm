//! Unbounded Verus invariants for `coopmat` and `coopmat_negot` (`DAB-803`).
//!
//! Zero `assume`, `admit`, `external_body`, or `unsafe`.

use vstd::prelude::*;

verus! {

pub mod coopmat_spirv_invariants {
    use vstd::prelude::*;

    pub const OP_TYPE_COOPERATIVE_MATRIX_KHR: u16 = 4456;
    pub const OP_COOPERATIVE_MATRIX_MUL_ADD_KHR: u16 = 4459;
    pub const COOP_MUL_ADD_OPERANDS_MASK: u32 = 0x1fu32;
    pub const MAX_COOP_TILE_DIM: u32 = 256;

    pub struct CoopPropSpec {
        pub m_size: u32,
        pub n_size: u32,
        pub k_size: u32,
        pub a_type: u8,
        pub b_type: u8,
        pub c_type: u8,
        pub result_type: u8,
        pub saturating_accumulation: bool,
        pub scope: u32,
    }

    pub struct CoopReqSpec {
        pub m_size: u32,
        pub n_size: u32,
        pub k_size: u32,
        pub a_type: u8,
        pub b_type: u8,
        pub c_type: u8,
        pub result_type: u8,
        pub require_saturating: bool,
        pub scope: u32,
    }

    pub open spec fn spv_header_spec(word_count: u16, opcode: u16) -> u32 {
        (((word_count as u32) << 16u32) | (opcode as u32))
    }

    pub open spec fn prop_matches_spec(prop: CoopPropSpec, req: CoopReqSpec) -> bool {
        req.m_size > 0
            && req.n_size > 0
            && req.k_size > 0
            && prop.m_size == req.m_size
            && prop.n_size == req.n_size
            && prop.k_size == req.k_size
            && prop.scope == req.scope
            && prop.a_type == req.a_type
            && prop.b_type == req.b_type
            && prop.c_type == req.c_type
            && prop.result_type == req.result_type
            && (!req.require_saturating || prop.saturating_accumulation)
    }

    pub open spec fn find_matching_prop(
        props: Seq<CoopPropSpec>,
        req: CoopReqSpec,
        start: nat,
    ) -> Option<nat>
        decreases props.len() - start,
    {
        if start >= props.len() {
            None
        } else if prop_matches_spec(props[start as int], req) {
            Some(start)
        } else {
            find_matching_prop(props, req, start + 1)
        }
    }

    pub open spec fn negotiate_spec(
        has_ext: bool,
        props: Seq<CoopPropSpec>,
        req: CoopReqSpec,
    ) -> Option<nat> {
        if !has_ext || props.len() == 0 {
            None
        } else {
            find_matching_prop(props, req, 0)
        }
    }

    pub proof fn lemma_spv_header_word_roundtrip(count: u16, opcode: u16)
        ensures
            (spv_header_spec(count, opcode) >> 16u32) == (count as u32),
            (spv_header_spec(count, opcode) & 0xffffu32) == (opcode as u32),
    {
        assert(((((count as u32) << 16u32) | (opcode as u32)) >> 16u32) == (count as u32))
            by (bit_vector);
        assert(((((count as u32) << 16u32) | (opcode as u32)) & 0xffffu32) == (opcode as u32))
            by (bit_vector);
    }

    pub proof fn lemma_mul_add_operand_mask_confined(mask: u32)
        requires
            (mask & !COOP_MUL_ADD_OPERANDS_MASK) == 0,
        ensures
            mask <= 0x1fu32,
    {
        assert(((mask & !0x1fu32) == 0) ==> mask <= 0x1fu32) by (bit_vector);
    }

    pub proof fn lemma_tile_mac_bounds_no_overflow(m: u32, n: u32, k: u32, scope: u32)
        requires
            m > 0 && m <= MAX_COOP_TILE_DIM,
            n > 0 && n <= MAX_COOP_TILE_DIM,
            k > 0 && k <= MAX_COOP_TILE_DIM,
            scope == 2 || scope == 3,
        ensures
            (m as u64) * (n as u64) >= 1,
            (m as u64) * (n as u64) <= 65536,
            (m as u64) * (k as u64) <= 65536,
            (k as u64) * (n as u64) <= 65536,
            (m as u64) * (n as u64) * (k as u64) <= 16777216,
            spv_header_spec(7u16, OP_TYPE_COOPERATIVE_MATRIX_KHR)
                != spv_header_spec(6u16, OP_COOPERATIVE_MATRIX_MUL_ADD_KHR),
            spv_header_spec(7u16, OP_TYPE_COOPERATIVE_MATRIX_KHR)
                != spv_header_spec(7u16, OP_COOPERATIVE_MATRIX_MUL_ADD_KHR),
    {
        assert((m as u64) * (n as u64) >= 1) by (nonlinear_arith)
            requires m >= 1, n >= 1;
        assert((m as u64) * (n as u64) <= 65536) by (nonlinear_arith)
            requires m <= 256, n <= 256;
        assert((m as u64) * (k as u64) <= 65536) by (nonlinear_arith)
            requires m <= 256, k <= 256;
        assert((k as u64) * (n as u64) <= 65536) by (nonlinear_arith)
            requires k <= 256, n <= 256;
        assert((m as u64) * (n as u64) * (k as u64) <= 16777216) by (nonlinear_arith)
            requires m <= 256, n <= 256, k <= 256;
        lemma_spv_header_word_roundtrip(7u16, OP_TYPE_COOPERATIVE_MATRIX_KHR);
        lemma_spv_header_word_roundtrip(6u16, OP_COOPERATIVE_MATRIX_MUL_ADD_KHR);
        lemma_spv_header_word_roundtrip(7u16, OP_COOPERATIVE_MATRIX_MUL_ADD_KHR);
    }

    pub proof fn lemma_find_matching_prop_sound(
        props: Seq<CoopPropSpec>,
        req: CoopReqSpec,
        start: nat,
    )
        ensures
            match find_matching_prop(props, req, start) {
                Some(idx) => {
                    start <= idx
                        && idx < props.len()
                        && prop_matches_spec(props[idx as int], req)
                        && forall|j: nat| start <= j && j < idx ==> !prop_matches_spec(#[trigger] props[j as int], req)
                },
                None => {
                    forall|j: nat| start <= j && j < props.len() ==> !prop_matches_spec(#[trigger] props[j as int], req)
                },
            },
        decreases props.len() - start,
    {
        if start >= props.len() {
        } else if prop_matches_spec(props[start as int], req) {
        } else {
            lemma_find_matching_prop_sound(props, req, start + 1);
        }
    }

    pub proof fn lemma_negotiate_sound_and_fail_closed(
        has_ext: bool,
        props: Seq<CoopPropSpec>,
        req: CoopReqSpec,
    )
        ensures
            (!has_ext || props.len() == 0) ==> negotiate_spec(has_ext, props, req) is None,
            match negotiate_spec(has_ext, props, req) {
                Some(idx) => {
                    has_ext
                        && idx < props.len()
                        && prop_matches_spec(props[idx as int], req)
                        && (!req.require_saturating || props[idx as int].saturating_accumulation)
                        && forall|j: nat| j < idx ==> !prop_matches_spec(#[trigger] props[j as int], req)
                },
                None => {
                    !has_ext || forall|j: nat| j < props.len() ==> !prop_matches_spec(#[trigger] props[j as int], req)
                },
            },
    {
        if !has_ext || props.len() == 0 {
        } else {
            lemma_find_matching_prop_sound(props, req, 0);
        }
    }
}

fn main() {}

} // verus!
