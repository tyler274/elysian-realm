//! Zero-`assume` Kani bounded model-checking proofs for `elysian-x86-model-oracle`.

use crate::latch::{
    X86_ORACLE_EPOCH_MASK, X86_ORACLE_FAULT_BIT, pack_oracle_latch, unpack_oracle_latch,
};
use crate::memory_bus::{
    MAX_PHYS_ADDR, MemoryType, PAGE_SIZE_4K, PciBar, PciDeviceId, effective_memory_type,
    validate_pci_bar,
};
use crate::svm_paging::{PageMapping, PageSize, validate_page_mapping};

#[kani::proof]
fn proof_effective_memtype_uc_dominates() {
    let raw_pat: u8 = kani::any();
    if let Ok(pat) = MemoryType::from_raw(raw_pat) {
        let eff = effective_memory_type(MemoryType::Uc, pat);
        assert_eq!(eff, Ok(MemoryType::Uc));
    } else {
        assert!(raw_pat == 2 || raw_pat == 3 || raw_pat > 7);
    }
}

#[kani::proof]
fn proof_pci_bar_bounds_and_denylist() {
    let vendor_id: u16 = kani::any();
    let device_id: u16 = kani::any();
    let base: u64 = kani::any();
    let size: u64 = kani::any();
    let is_64bit: bool = kani::any();
    let prefetchable: bool = kani::any();
    let is_mmio: bool = kani::any();

    let bar = PciBar {
        device: PciDeviceId {
            vendor_id,
            device_id,
        },
        base,
        size,
        is_64bit,
        prefetchable,
        is_mmio,
    };
    let res = validate_pci_bar(bar);
    if vendor_id == 0x144D && (device_id == 0xA80A || device_id == 0xA80C) {
        assert!(res.is_err());
    }
    if res.is_ok() {
        assert!(is_mmio);
        assert!(size >= PAGE_SIZE_4K);
        assert!(size.is_power_of_two());
        assert!(base % size == 0);
        let end = base.checked_add(size).unwrap();
        assert!(end - 1 <= MAX_PHYS_ADDR);
    }
}

#[kani::proof]
fn proof_page_mapping_wx_enforced() {
    let va: u64 = kani::any();
    let pa: u64 = kani::any();
    let sz_sel: u8 = kani::any();
    let la57: bool = kani::any();
    let writable: bool = kani::any();
    let executable: bool = kani::any();
    let size = match sz_sel % 3 {
        0 => PageSize::Size4K,
        1 => PageSize::Size2M,
        _ => PageSize::Size1G,
    };
    let mapping = PageMapping {
        va,
        pa,
        size,
        la57,
        writable,
        executable,
    };
    if validate_page_mapping(mapping).is_ok() {
        assert!(!(writable && executable));
        assert!(va % size.bytes() == 0);
        assert!(pa % size.bytes() == 0);
    }
}

#[kani::proof]
fn proof_latch_roundtrip_and_fault_bit() {
    let epoch: u32 = kani::any();
    let count: u32 = kani::any();
    let faulted: bool = kani::any();
    let packed = pack_oracle_latch(epoch, count, faulted);
    let (ue, uc, uf) = unpack_oracle_latch(packed);
    assert_eq!(ue, epoch & X86_ORACLE_EPOCH_MASK);
    assert_eq!(uc, count);
    assert_eq!(uf, faulted);
    if faulted {
        assert_ne!(packed & X86_ORACLE_FAULT_BIT, 0);
    }
}
