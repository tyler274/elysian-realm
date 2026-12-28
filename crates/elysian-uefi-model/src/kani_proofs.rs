//! Unconstrained (assume-free) Kani harnesses for `elysian-uefi-model`.

use crate::latch::{UEFI_MAP_KEY_MASK, pack_uefi_latch, unpack_uefi_latch};
use crate::memory::{EFI_PAGE_SIZE, EfiMemoryType, MemoryDescriptor};

#[kani::proof]
fn kani_latch_pack_unpack_roundtrip() {
    let faulted: bool = kani::any();
    let exited: bool = kani::any();
    let raw_key: u64 = kani::any();
    let key = raw_key & UEFI_MAP_KEY_MASK;
    assert_eq!(
        unpack_uefi_latch(pack_uefi_latch(faulted, exited, key)),
        (faulted, exited, key)
    );
}

#[kani::proof]
fn kani_memory_overlap_symmetric() {
    let a = MemoryDescriptor {
        mem_type: EfiMemoryType::Conventional,
        phys_start: kani::any(),
        num_pages: kani::any(),
        attribute: 0,
    };
    let b = MemoryDescriptor {
        mem_type: EfiMemoryType::RuntimeServicesData,
        phys_start: kani::any(),
        num_pages: kani::any(),
        attribute: 0,
    };
    assert_eq!(a.overlaps(b), b.overlaps(a));
}

#[kani::proof]
fn kani_descriptor_well_formed_implies_non_overflowing_end() {
    let d = MemoryDescriptor {
        mem_type: EfiMemoryType::LoaderCode,
        phys_start: kani::any(),
        num_pages: kani::any(),
        attribute: 0,
    };
    if d.is_well_formed() {
        let end = d.phys_end().expect("well-formed end");
        assert!(end > d.phys_start);
        assert_eq!(d.phys_start % EFI_PAGE_SIZE, 0);
        assert_eq!(end % EFI_PAGE_SIZE, 0);
    }
}
