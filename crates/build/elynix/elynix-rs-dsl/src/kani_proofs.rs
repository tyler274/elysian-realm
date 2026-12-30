//! Zero-`assume` Kani bounded model-checking proofs for `elynix-rs-dsl`.

use crate::drv::{MAX_DRV_ARGS, is_pci_allowed, validate_args_count};
use crate::latch::{DSL_EPOCH_MASK, pack_dsl_latch, unpack_dsl_latch};
use crate::typestate::{HasIfd, IfdState, ZeroIfd};

#[kani::proof]
fn kani_pci_allowlist_blocks_m28_6_controllers() {
    let vendor: u16 = kani::any();
    let device: u16 = kani::any();
    let ok = is_pci_allowed(vendor, device);
    if vendor == 0x144d && (device == 0xa80a || device == 0xa80c) {
        assert!(!ok);
    } else {
        assert!(ok);
    }
}

#[kani::proof]
fn kani_args_bound_enforced() {
    let count: usize = kani::any();
    if validate_args_count(count) {
        assert!(count <= MAX_DRV_ARGS);
    } else {
        assert!(count > MAX_DRV_ARGS);
    }
}

#[kani::proof]
fn kani_ifd_typestate_markers_sound() {
    assert!(ZeroIfd::IS_ZERO_IFD);
    assert!(!HasIfd::IS_ZERO_IFD);
}

#[kani::proof]
fn kani_dsl_latch_roundtrip_and_absorbing_fault() {
    let epoch: u32 = kani::any();
    let count: u32 = kani::any();
    let faulted: bool = kani::any();
    let word = pack_dsl_latch(epoch, count, faulted);
    let (e2, c2, f2) = unpack_dsl_latch(word);
    assert_eq!(e2, epoch & DSL_EPOCH_MASK);
    assert_eq!(c2, count);
    assert_eq!(f2, faulted);
    let (_, _, f3) = unpack_dsl_latch(pack_dsl_latch(epoch, count, true));
    assert!(f3);
}
