//! Zero-assume Kani bounded model-checking harnesses for `elysian-antt-bridge`.

use crate::latch::{
    ANTT_ACTIVE_MASK, ANTT_EPOCH_MASK, ANTT_FAULT_BIT, pack_antt_latch, unpack_antt_latch,
};
use crate::lsp::is_valid_json_rpc_id;

#[kani::proof]
fn kani_antt_latch_roundtrip() {
    let faulted: bool = kani::any();
    let epoch_raw: u32 = kani::any();
    let active: u32 = kani::any();
    let epoch = epoch_raw & (ANTT_EPOCH_MASK as u32);
    let word = pack_antt_latch(faulted, epoch, active);
    let (f2, e2, a2) = unpack_antt_latch(word);
    kani::assert(f2 == faulted, "faulted bit mismatch");
    kani::assert(e2 == epoch, "epoch mismatch");
    kani::assert(a2 == active, "active mismatch");
}

#[kani::proof]
fn kani_antt_latch_fault_bit_disjoint() {
    kani::assert(
        (ANTT_FAULT_BIT & ANTT_ACTIVE_MASK) == 0,
        "fault overlaps active",
    );
    kani::assert(
        (ANTT_FAULT_BIT & (ANTT_EPOCH_MASK << 32)) == 0,
        "fault overlaps epoch",
    );
    kani::assert(
        (ANTT_ACTIVE_MASK & (ANTT_EPOCH_MASK << 32)) == 0,
        "active overlaps epoch",
    );
}

#[kani::proof]
#[kani::unwind(4)]
fn kani_json_rpc_id_rejects_empty_and_double_minus() {
    kani::assert(!is_valid_json_rpc_id(""), "empty ID accepted");
    kani::assert(!is_valid_json_rpc_id("-"), "bare minus accepted");
    kani::assert(!is_valid_json_rpc_id("--1"), "double minus accepted");
    kani::assert(is_valid_json_rpc_id("42"), "valid numeric ID rejected");
}
