use super::*;

#[kani::proof]
fn kani_m40_gmmu_writable_requires_present() {
    let pa: u64 = kani::any();
    let sz: u64 = kani::any();
    let flags: u64 = kani::any();
    let s_base: u64 = kani::any();
    let s_sz: u64 = kani::any();
    let alloc: bool = kani::any();
    if check_gmmu_pte_strict(pa, sz, flags, s_base, s_sz, alloc).is_ok() {
        assert!(alloc);
        assert!((flags & !M40_GMMU_PTE_VALID_MASK) == 0);
        if (flags & M40_GMMU_PTE_WRITABLE) != 0 {
            assert!((flags & M40_GMMU_PTE_PRESENT) != 0);
        }
        assert!(pa >= s_base);
    }
}

#[kani::proof]
fn kani_m40_mdev_blocks_storage_and_non_display() {
    let vid: u16 = kani::any();
    let did: u16 = kani::any();
    let cls: u8 = kani::any();
    let rpool: bool = kani::any();
    let boot: bool = kani::any();
    let attached: bool = kani::any();
    let flr: bool = kani::any();
    let opt_in: bool = kani::any();
    let restore: bool = kani::any();
    if check_mdev_attach_strict(vid, did, cls, rpool, boot, attached, flr, opt_in, restore).is_ok()
    {
        assert!(!rpool && !boot && !attached && flr);
        assert!(cls != M40_PCI_CLASS_MASS_STORAGE);
        let is_audio = vid == M40_PCI_VENDOR_NVIDIA && did == M40_PCI_DEV_RTX4090_AUDIO;
        assert!(cls == M40_PCI_CLASS_DISPLAY || is_audio);
    }
}

#[kani::proof]
fn kani_m40_vram_disjoint_and_scrubbed_enforced() {
    let a_base: u64 = kani::any();
    let a_size: u64 = kani::any();
    let b_base: u64 = kani::any();
    let b_size: u64 = kani::any();
    let scrubbed: u64 = kani::any();
    let ready: bool = kani::any();
    if check_vram_disjoint_and_scrubbed(a_base, a_size, b_base, b_size, scrubbed, ready).is_ok() {
        assert!(a_base + a_size <= b_base || b_base + b_size <= a_base);
        if ready {
            assert!(scrubbed >= a_size);
        }
    }
}
