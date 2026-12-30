//! Unbounded Verus formal invariants for Wave 70A (`DAB-608`, `M8.5`):
//! - `L0 -> L1 -> L2` capability intersection monotonicity & `MAX_NESTED_DEPTH = 2`
//! - `L0`/`L1`/`L2` half-open DMA isolation soundness
//! - Single-word packed `AtomicL2VcpuLatch` `(state: 0..=2, epoch: 3..=63)` roundtrip

use vstd::prelude::*;

verus! {

pub spec const MAX_NESTED_DEPTH: u8 = 2u8;
pub spec const STATE_MASK: u64 = 0x7u64;
pub spec const EPOCH_SHIFT: u64 = 3u64;
pub spec const MAX_EPOCH: u64 = 0x1FFF_FFFF_FFFF_FFFFu64;

pub open spec fn cap_subset(sub_bit: bool, parent_bit: bool) -> bool {
    !sub_bit || parent_bit
}

pub proof fn lemma_cap_intersection_is_subset(l0: bool, l1: bool)
    ensures
        cap_subset(l0 && l1, l0),
        cap_subset(l0 && l1, l1),
{
}

pub open spec fn ranges_overlap(s1: u64, e1: u64, s2: u64, e2: u64) -> bool {
    s1 < e2 && s2 < e1
}

pub open spec fn range_contained_in(s: u64, e: u64, ws: u64, we: u64) -> bool {
    s < e && ws < we && s >= ws && e <= we
}

pub proof fn lemma_contained_l2_dma_disjoint_from_l0_l1(
    l0s: u64,
    l0e: u64,
    l1s: u64,
    l1e: u64,
    l2s: u64,
    l2e: u64,
    ds: u64,
    de: u64,
)
    requires
        l0s < l0e,
        l1s < l1e,
        l2s < l2e,
        !ranges_overlap(l2s, l2e, l0s, l0e),
        !ranges_overlap(l2s, l2e, l1s, l1e),
        range_contained_in(ds, de, l2s, l2e),
    ensures
        !ranges_overlap(ds, de, l0s, l0e),
        !ranges_overlap(ds, de, l1s, l1e),
{
}

pub open spec fn pack_vcpu_word(state: u8, epoch: u64) -> u64 {
    ((epoch & MAX_EPOCH) << EPOCH_SHIFT) | ((state as u64) & STATE_MASK)
}

pub proof fn lemma_vcpu_word_roundtrip(state: u8, epoch: u64)
    requires
        state <= 4u8,
        epoch <= MAX_EPOCH,
    ensures
        (pack_vcpu_word(state, epoch) & STATE_MASK) == (state as u64),
        (pack_vcpu_word(state, epoch) >> EPOCH_SHIFT) == epoch,
{
    let s = state as u64;
    let w = ((epoch & 0x1FFF_FFFF_FFFF_FFFFu64) << 3u64) | (s & 0x7u64);
    assert(w == pack_vcpu_word(state, epoch));
    assert((w & 0x7u64) == s) by(bit_vector)
        requires
            s <= 4u64,
            epoch <= 0x1FFF_FFFF_FFFF_FFFFu64,
            w == (((epoch & 0x1FFF_FFFF_FFFF_FFFFu64) << 3u64) | (s & 0x7u64));
    assert((w >> 3u64) == epoch) by(bit_vector)
        requires
            s <= 4u64,
            epoch <= 0x1FFF_FFFF_FFFF_FFFFu64,
            w == (((epoch & 0x1FFF_FFFF_FFFF_FFFFu64) << 3u64) | (s & 0x7u64));
}

pub proof fn lemma_non_vacuous_witnesses()
    ensures
        range_contained_in(0x201_0000u64, 0x202_0000u64, 0x200_0000u64, 0x300_0000u64),
        !ranges_overlap(0x201_0000u64, 0x202_0000u64, 0x100_0000u64, 0x110_0000u64),
        !cap_subset(true, false),
{
}

fn main() {}

} // verus!
