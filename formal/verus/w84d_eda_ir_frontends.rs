//! Standalone Verus invariants for `elysian-eda-ir`, `elysian-sv`, and `elysian-vhdl` (Wave 84 Track 84D, DAB-1437).

use vstd::prelude::*;

verus! {

pub const MAX_SOURCE_BYTES: usize = 4194304;
pub const MAX_TOKENS: usize = 262144;
pub const MAX_AST_DEPTH: usize = 64;
pub const MAX_EXPR_DEPTH: usize = 48;
pub const MAX_MODULES: usize = 256;
pub const MAX_PORTS_PER_MODULE: usize = 1024;
pub const MAX_SIGNALS_PER_MODULE: usize = 4096;
pub const MAX_CLOCK_DOMAINS: usize = 64;
pub const MAX_PROCESSES_PER_MODULE: usize = 1024;
pub const MAX_STMTS_PER_PROCESS: usize = 4096;
pub const MAX_EXPR_NODES: usize = 16384;
pub const MAX_BITVECTOR_WIDTH: u32 = 4096;
pub const MAX_IDENT_LEN: usize = 128;
pub const MAX_DIAGNOSTICS: usize = 256;

pub open spec fn valid_bitvector_width(w: u32) -> bool {
    w >= 1 && w <= MAX_BITVECTOR_WIDTH
}

pub open spec fn valid_slice(msb: u32, lsb: u32) -> bool {
    msb >= lsb && msb < MAX_BITVECTOR_WIDTH && (msb - lsb) < MAX_BITVECTOR_WIDTH
}

pub open spec fn valid_depth(depth: usize, max_depth: usize) -> bool {
    depth <= max_depth
}

pub open spec fn vector_width_spec(a: u32, b: u32) -> int {
    if a >= b {
        (a as int) - (b as int) + 1
    } else {
        (b as int) - (a as int) + 1
    }
}

pub open spec fn gate_can_alloc(poisoned: bool, used: u32, cap: u32) -> bool {
    !poisoned && used < cap && cap <= (MAX_MODULES as u32)
}

pub proof fn proof_valid_width_nonzero_and_bounded(w: u32)
    requires
        valid_bitvector_width(w),
    ensures
        w >= 1,
        w <= MAX_BITVECTOR_WIDTH,
{
}

pub proof fn proof_zero_width_rejected()
    ensures
        !valid_bitvector_width(0),
{
}

pub proof fn proof_oversized_width_rejected(w: u32)
    requires
        w > MAX_BITVECTOR_WIDTH,
    ensures
        !valid_bitvector_width(w),
{
}

pub proof fn proof_slice_ordering_and_width(msb: u32, lsb: u32)
    requires
        valid_slice(msb, lsb),
    ensures
        msb >= lsb,
        (msb as nat) - (lsb as nat) + 1 <= (MAX_BITVECTOR_WIDTH as nat),
{
}

pub proof fn proof_reversed_slice_rejected(msb: u32, lsb: u32)
    requires
        msb < lsb,
    ensures
        !valid_slice(msb, lsb),
{
}

pub proof fn proof_vector_width_symmetric(a: u32, b: u32)
    ensures
        vector_width_spec(a, b) == vector_width_spec(b, a),
        vector_width_spec(a, b) >= 1,
{
}

pub proof fn proof_depth_exceeded_rejected(depth: usize, max_depth: usize)
    requires
        depth > max_depth,
    ensures
        !valid_depth(depth, max_depth),
{
}

pub proof fn proof_ast_and_expr_depth_caps_ordered()
    ensures
        MAX_EXPR_DEPTH <= MAX_AST_DEPTH,
        MAX_MODULES <= 256,
        MAX_DIAGNOSTICS <= 256,
{
}

pub proof fn proof_gate_poison_blocks_alloc(used: u32, cap: u32)
    ensures
        !gate_can_alloc(true, used, cap),
{
}

pub proof fn proof_gate_full_blocks_alloc(used: u32, cap: u32)
    requires
        used >= cap,
    ensures
        !gate_can_alloc(false, used, cap),
{
}

pub proof fn proof_gate_alloc_stays_within_max_modules(used: u32, cap: u32)
    requires
        gate_can_alloc(false, used, cap),
    ensures
        (used as nat) + 1 <= (cap as nat),
        (cap as nat) <= (MAX_MODULES as nat),
{
}

} // verus!

fn main() {}
