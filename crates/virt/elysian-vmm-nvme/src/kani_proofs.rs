//! Assume-free Kani bounded model-checking harnesses for `elysian-vmm-nvme`.

use crate::cmd::{Cqe, DsmRange, Sqe};
use crate::dma::{SglDescriptor, checked_sgl_total, validate_region};
use crate::lifecycle::{AtomicNvmeLifecycle, LifecycleSnapshot, LifecycleState};
use crate::regs::{
    BAR0_SIZE, MAX_IO_QUEUES, MAX_QUEUE_DEPTH, MIN_QUEUE_DEPTH, MMIO_POISON_32, MMIO_POISON_64,
    PAGE_SIZE, doorbell_offset, is_mmio_poison_32, is_mmio_poison_64, parse_doorbell_offset,
    validate_aqa, validate_queue_base,
};

#[kani::proof]
fn kani_validate_aqa_bounds() {
    let aqa: u32 = kani::any();
    if let Some((asqs, acqs)) = validate_aqa(aqa) {
        assert!(asqs >= MIN_QUEUE_DEPTH && asqs <= MAX_QUEUE_DEPTH);
        assert!(acqs >= MIN_QUEUE_DEPTH && acqs <= MAX_QUEUE_DEPTH);
        assert!(((aqa >> 12) & 0xF) == 0);
        assert!(((aqa >> 28) & 0xF) == 0);
    }
}

#[kani::proof]
fn kani_doorbell_roundtrip_and_reject() {
    let qid: u16 = kani::any();
    let is_cq: bool = kani::any();
    if let Some(off) = doorbell_offset(qid, is_cq) {
        assert!(qid <= MAX_IO_QUEUES);
        assert!(off + 4 <= BAR0_SIZE);
        let parsed = parse_doorbell_offset(off);
        assert_eq!(parsed, Some((qid, is_cq)));
    } else {
        assert!(qid > MAX_IO_QUEUES);
    }
}

#[kani::proof]
fn kani_validate_queue_base_no_overflow() {
    let addr: u64 = kani::any();
    let depth: u16 = kani::any();
    let guest_len: u64 = kani::any();
    if validate_queue_base(addr, depth, 64, guest_len) {
        assert!(addr != 0);
        assert!((addr & (PAGE_SIZE - 1)) == 0);
        assert!(depth >= MIN_QUEUE_DEPTH && depth <= MAX_QUEUE_DEPTH);
        let bytes = (depth as u64).checked_mul(64).unwrap();
        let end = addr.checked_add(bytes).unwrap();
        assert!(end <= guest_len);
    }
}

#[kani::proof]
fn kani_validate_region_and_dsm_bounds() {
    let addr: u64 = kani::any();
    let len_u16: u16 = kani::any();
    let guest_len: u64 = kani::any();
    if let Some(r) = validate_region(addr, len_u16 as usize, guest_len) {
        assert!(r.len > 0);
        let end = r.addr.checked_add(r.len as u64).unwrap();
        assert!(end <= guest_len);
    }

    let start_lba: u64 = kani::any();
    let length_blocks: u32 = kani::any();
    let cap: u64 = kani::any();
    let dsm = DsmRange {
        context_attrs: 0,
        length_blocks,
        start_lba,
    };
    if dsm.validate_bounds(cap) {
        let end = start_lba.checked_add(length_blocks as u64).unwrap();
        assert!(end <= cap);
    }
}

#[kani::proof]
fn kani_sgl_decode_encode_and_total_no_overflow() {
    let raw: [u8; 16] = kani::any();
    if let Ok(desc) = SglDescriptor::decode(&raw) {
        assert_eq!(desc.subtype, 0);
        let re = desc.encode();
        let desc2 = SglDescriptor::decode(&re).unwrap();
        assert_eq!(desc, desc2);
    }
    let a: u32 = kani::any();
    let b: u32 = kani::any();
    let total = checked_sgl_total(&[a, b]).unwrap();
    assert_eq!(total, (a as u64) + (b as u64));
}

#[kani::proof]
fn kani_sqe_cqe_roundtrip() {
    let raw_sqe: [u8; 64] = kani::any();
    let sqe = Sqe::decode(&raw_sqe);
    let re = sqe.encode();
    let sqe2 = Sqe::decode(&re);
    assert_eq!(sqe, sqe2);

    let raw_cqe: [u8; 16] = kani::any();
    let cqe = Cqe::decode(&raw_cqe);
    let re_cqe = cqe.encode();
    let cqe2 = Cqe::decode(&re_cqe);
    assert_eq!(cqe, cqe2);
}

#[kani::proof]
fn kani_lifecycle_detach_blocks_dma_and_poison_all_ones() {
    let lc = AtomicNvmeLifecycle::new();
    assert!(lc.enable().is_ok());
    let guard = lc.begin_dma().unwrap();
    assert!(lc.is_dma_write_permitted(&guard));
    let seen = lc.surprise_pull();
    assert_eq!(seen, 1);
    assert!(lc.is_detached());
    assert!(lc.is_poisoned());
    assert!(!lc.is_dma_write_permitted(&guard));
    assert!(lc.begin_dma().is_err());
    assert!(lc.enable().is_err());
    assert!(lc.clear_poison().is_err());
    assert!(is_mmio_poison_32(MMIO_POISON_32));
    assert!(is_mmio_poison_64(MMIO_POISON_64));
    lc.end_dma(guard);
    assert!(lc.try_drain());

    let word: u64 = kani::any();
    let snap = LifecycleSnapshot::from_word(word);
    if snap.detached {
        assert!(snap.poisoned);
        assert_eq!(snap.state, LifecycleState::Detached);
        assert!(!snap.dma_write_permitted(snap.epoch));
    }
}
