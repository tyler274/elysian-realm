//! Kani bounded model-checking proofs for `elynix-rattle` (unconditional, zero assumptions).

use crate::checker::{mounts_overlap, zfs_datasets_overlap};
use crate::latch::{
    RATTLE_ACTIVE_MASK, RATTLE_EPOCH_MASK, RATTLE_EPOCH_SHIFT, RATTLE_FAULT_BIT, pack_rattle_latch,
    unpack_rattle_latch,
};

#[kani::proof]
fn kani_rattle_latch_pack_unpack_roundtrip() {
    let active: bool = kani::any();
    let raw_epoch: u32 = kani::any();
    let faulted: bool = kani::any();
    let masked_epoch = raw_epoch & (RATTLE_EPOCH_MASK as u32);
    let word = pack_rattle_latch(active, masked_epoch, faulted);
    let (a, e, f) = unpack_rattle_latch(word);
    assert_eq!(a, active);
    assert_eq!(e, masked_epoch);
    assert_eq!(f, faulted);
    assert_eq!((word & RATTLE_ACTIVE_MASK) != 0, active);
    assert_eq!(
        (word >> RATTLE_EPOCH_SHIFT) & RATTLE_EPOCH_MASK,
        masked_epoch as u64
    );
}

#[kani::proof]
fn kani_rattle_latch_fault_bit_absorbing() {
    let word: u64 = kani::any();
    let faulted = word | RATTLE_FAULT_BIT;
    assert_eq!(faulted & RATTLE_FAULT_BIT, RATTLE_FAULT_BIT);
    assert!(unpack_rattle_latch(faulted).2);
}

#[kani::proof]
#[kani::unwind(12)]
fn kani_mount_and_zfs_overlap_boundaries() {
    let pick: u8 = kani::any();
    let (a, b, expected) = match pick & 3 {
        0 => ("/run", "/run/log", true),
        1 => ("/run", "/runlog", false),
        2 => ("tank/a", "tank/a/b", true),
        _ => ("tank/a", "tank/ab", false),
    };
    if a.starts_with('/') {
        assert_eq!(mounts_overlap(a, b), expected);
        assert_eq!(mounts_overlap(b, a), expected);
    } else {
        assert_eq!(zfs_datasets_overlap(a, b), expected);
        assert_eq!(zfs_datasets_overlap(b, a), expected);
    }
}
