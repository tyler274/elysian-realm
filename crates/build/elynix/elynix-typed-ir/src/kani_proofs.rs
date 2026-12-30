//! Zero-`assume` Kani bounded model-checking proofs for `elynix-typed-ir`.

use crate::latch::{LOWERING_EPOCH_MASK, pack_lowering_latch, unpack_lowering_latch};
use crate::lowering::{is_caps_allowed, is_pci_denied};
use crate::types::{DENIED_PCI_SAMSUNG_A80A, DENIED_PCI_SAMSUNG_A80C, InputRef, LicenseTag};

#[kani::proof]
fn kani_pci_denylist_unconditional_blocks_samsung_nvme() {
    let vendor: u16 = kani::any();
    let device: u16 = kani::any();
    assert!(is_pci_denied(
        DENIED_PCI_SAMSUNG_A80A.0,
        DENIED_PCI_SAMSUNG_A80A.1,
        &[]
    ));
    assert!(is_pci_denied(
        DENIED_PCI_SAMSUNG_A80C.0,
        DENIED_PCI_SAMSUNG_A80C.1,
        &[]
    ));
    if (vendor == 0x144d && device == 0xa80a) || (vendor == 0x144d && device == 0xa80c) {
        assert!(is_pci_denied(vendor, device, &[]));
    }
}

#[kani::proof]
fn kani_caps_allowed_sound() {
    let requested: u64 = kani::any();
    let required: u64 = kani::any();
    let allowed: u64 = kani::any();
    if is_caps_allowed(requested, required, allowed) {
        assert_eq!(requested & !allowed, 0);
        assert_eq!(required & !requested, 0);
        assert_eq!(required & !allowed, 0);
    }
}

#[kani::proof]
fn kani_zero_ifd_and_license_tags() {
    assert!(LicenseTag::Mit.is_permissive());
    assert!(LicenseTag::Apache2.is_permissive());
    assert!(LicenseTag::MitOrApache2.is_permissive());
    assert!(!LicenseTag::Restricted.is_permissive());
    let ifd = InputRef::IfdForbidden {
        expr: String::new(),
    };
    assert!(!ifd.is_zero_ifd());
}

#[kani::proof]
fn kani_lowering_latch_roundtrip_and_absorbing_fault() {
    let epoch: u32 = kani::any();
    let count: u32 = kani::any();
    let faulted: bool = kani::any();
    let word = pack_lowering_latch(epoch, count, faulted);
    let (e2, c2, f2) = unpack_lowering_latch(word);
    assert_eq!(e2, epoch & LOWERING_EPOCH_MASK);
    assert_eq!(c2, count);
    assert_eq!(f2, faulted);
    let (_, _, f3) = unpack_lowering_latch(pack_lowering_latch(epoch, count, true));
    assert!(f3);
}
