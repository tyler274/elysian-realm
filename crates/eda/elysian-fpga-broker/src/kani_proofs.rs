//! Bounded Kani/CBMC harnesses for `elysian-fpga-broker` (`0` `kani::assume`).

use crate::capability::FabricBudget;
use crate::iommu::{
    BROKER_POISON_ADDR_32, BROKER_POISON_ADDR_64, PR_REGION_PAGE_SIZE, ranges_overlap,
    validate_iova_range,
};
use crate::latch::{BrokerLatchState, MAX_BROKER_EPOCH, pack_broker_word, unpack_broker_word};

#[kani::proof]
fn proof_iova_range_rejects_poison_zero_unaligned_overflow() {
    let base: u64 = kani::any();
    let size: u64 = kani::any();
    let domain: u32 = kani::any();
    if validate_iova_range(base, size, domain) {
        assert!(domain != 0);
        assert!(base != 0 && size != 0);
        assert!(base != BROKER_POISON_ADDR_32 && base != BROKER_POISON_ADDR_64);
        assert!(base % PR_REGION_PAGE_SIZE == 0 && size % PR_REGION_PAGE_SIZE == 0);
        assert!(base.checked_add(size).is_some());
    }
}

#[kani::proof]
fn proof_ranges_overlap_symmetric() {
    let a_base: u64 = kani::any();
    let a_size: u64 = kani::any();
    let b_base: u64 = kani::any();
    let b_size: u64 = kani::any();
    assert!(
        ranges_overlap(a_base, a_size, b_base, b_size)
            == ranges_overlap(b_base, b_size, a_base, a_size)
    );
}

#[kani::proof]
fn proof_fabric_budget_sub_add_round_trip() {
    let avail = FabricBudget {
        luts: kani::any(),
        bram_tiles: kani::any(),
        dsp_slices: kani::any(),
    };
    let req = FabricBudget {
        luts: kani::any(),
        bram_tiles: kani::any(),
        dsp_slices: kani::any(),
    };
    if let Some(rem) = avail.checked_sub(&req) {
        assert!(avail.can_fit(&req));
        let restored = rem.checked_add(&req);
        assert!(restored == Some(avail));
    } else {
        assert!(!avail.can_fit(&req));
    }
}

#[kani::proof]
fn proof_broker_latch_word_round_trip() {
    let s_bits: u8 = kani::any::<u8>() & 0x3;
    let state = match s_bits {
        0 => BrokerLatchState::Free,
        1 => BrokerLatchState::Leased,
        2 => BrokerLatchState::Swapping,
        _ => BrokerLatchState::Faulted,
    };
    let epoch: u64 = kani::any::<u64>() & MAX_BROKER_EPOCH;
    let word = pack_broker_word(state, epoch);
    let (s2, e2) = unpack_broker_word(word);
    assert!(s2 == state);
    assert!(e2 == epoch);
}
