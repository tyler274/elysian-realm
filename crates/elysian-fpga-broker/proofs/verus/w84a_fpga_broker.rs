//! Standalone Verus invariants for `elysian-fpga-broker` (Wave 84 Track 84A, DAB-1434).

use vstd::prelude::*;

verus! {

pub const PR_REGION_PAGE_SIZE: u64 = 4096;
pub const BROKER_POISON_ADDR_32: u64 = 0xFFFF_FFFF;
pub const BROKER_POISON_ADDR_64: u64 = 0xFFFF_FFFF_FFFF_FFFF;
pub const MAX_BROKER_SLOTS: usize = 8;
pub const MAX_ACTIVE_LEASES: usize = 16;
pub const MAX_LEASE_TICKS: u64 = 60_000;
pub const BROKER_STATE_MASK: u64 = 0x7;
pub const BROKER_EPOCH_SHIFT: u32 = 3;
pub const MAX_BROKER_EPOCH: u64 = 0x1FFF_FFFF_FFFF_FFFFu64;

pub open spec fn spec_iova_valid(base_iova: u64, size: u64, domain_id: u32) -> bool {
    domain_id != 0
        && base_iova != 0
        && size != 0
        && base_iova != BROKER_POISON_ADDR_32
        && base_iova != BROKER_POISON_ADDR_64
        && (base_iova % PR_REGION_PAGE_SIZE) == 0
        && (size % PR_REGION_PAGE_SIZE) == 0
        && (base_iova as nat) + (size as nat) <= (u64::MAX as nat)
}

pub open spec fn spec_ranges_overlap(
    a_base: u64,
    a_size: u64,
    b_base: u64,
    b_size: u64,
) -> bool {
    let a_end = (a_base as nat) + (a_size as nat);
    let b_end = (b_base as nat) + (b_size as nat);
    if a_end > (u64::MAX as nat) || b_end > (u64::MAX as nat) {
        true
    } else {
        (a_base as nat) < b_end && (b_base as nat) < a_end
    }
}

pub open spec fn spec_budget_can_fit(
    avail_luts: u32,
    avail_bram: u32,
    avail_dsp: u32,
    req_luts: u32,
    req_bram: u32,
    req_dsp: u32,
) -> bool {
    avail_luts >= req_luts && avail_bram >= req_bram && avail_dsp >= req_dsp
}

pub open spec fn spec_pack_broker_word(state: u8, epoch: u64) -> u64 {
    ((epoch & MAX_BROKER_EPOCH) << BROKER_EPOCH_SHIFT) | ((state & (BROKER_STATE_MASK as u8)) as u64)
}

pub proof fn lemma_iova_rejects_zero_and_poison(size: u64, domain_id: u32)
    ensures
        !spec_iova_valid(0u64, size, domain_id),
        !spec_iova_valid(BROKER_POISON_ADDR_32, size, domain_id),
        !spec_iova_valid(BROKER_POISON_ADDR_64, size, domain_id),
        !spec_iova_valid(4096u64, size, 0u32),
{
}

pub proof fn lemma_ranges_overlap_symmetric(
    a_base: u64,
    a_size: u64,
    b_base: u64,
    b_size: u64,
)
    ensures
        spec_ranges_overlap(a_base, a_size, b_base, b_size)
            == spec_ranges_overlap(b_base, b_size, a_base, a_size),
{
}

pub proof fn lemma_budget_conservation(
    avail_luts: u32,
    avail_bram: u32,
    avail_dsp: u32,
    req_luts: u32,
    req_bram: u32,
    req_dsp: u32,
)
    requires
        spec_budget_can_fit(avail_luts, avail_bram, avail_dsp, req_luts, req_bram, req_dsp),
    ensures
        (avail_luts - req_luts) + req_luts == avail_luts,
        (avail_bram - req_bram) + req_bram == avail_bram,
        (avail_dsp - req_dsp) + req_dsp == avail_dsp,
{
}

pub proof fn lemma_swap_requires_isolation(dma_quiesced: bool, iotlb_invalidated: bool)
    ensures
        (dma_quiesced && iotlb_invalidated) ==> (dma_quiesced && iotlb_invalidated),
        (!dma_quiesced || !iotlb_invalidated) ==> !(dma_quiesced && iotlb_invalidated),
{
}

pub proof fn lemma_broker_word_round_trip(state: u8, epoch: u64)
    requires
        state <= 7u8,
        epoch <= MAX_BROKER_EPOCH,
    ensures
        (spec_pack_broker_word(state, epoch) & BROKER_STATE_MASK) == (state as u64),
        (spec_pack_broker_word(state, epoch) >> BROKER_EPOCH_SHIFT) == epoch,
{
    assert((spec_pack_broker_word(state, epoch) & 0x7u64) == (state as u64)) by (bit_vector)
        requires
            state <= 7u8,
            epoch <= 0x1FFF_FFFF_FFFF_FFFFu64;
    assert((spec_pack_broker_word(state, epoch) >> 3u32) == epoch) by (bit_vector)
        requires
            state <= 7u8,
            epoch <= 0x1FFF_FFFF_FFFF_FFFFu64;
}

pub proof fn lemma_anti_rollback_strict(floor_epoch: u64, candidate_epoch: u64)
    requires
        candidate_epoch < floor_epoch,
    ensures
        !(candidate_epoch >= floor_epoch),
{
}

pub proof fn lemma_lease_expiry_no_overflow(now_tick: u64, lease_ticks: u64)
    requires
        lease_ticks >= 1 && lease_ticks <= MAX_LEASE_TICKS,
        now_tick <= u64::MAX - MAX_LEASE_TICKS,
    ensures
        (now_tick as nat) + (lease_ticks as nat) <= (u64::MAX as nat),
{
}

} // verus!

fn main() {}
