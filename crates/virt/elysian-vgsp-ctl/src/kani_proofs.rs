//! Bounded Kani model-checking harnesses (zero `kani::assume`).

use crate::latch::{
    AtomicVgspCtlLatch, CTL_ACTIVE_MASK, CTL_FAULT_BIT, CTL_FLR_DONE_BIT, CTL_RESTORE_ARMED_BIT,
};
use crate::policy::{
    AttachRequest, GMMU_PTE_PRESENT, GMMU_PTE_VALID_MASK, GMMU_PTE_WRITABLE, PCI_CLASS_DISPLAY,
    PCI_CLASS_STORAGE, PolicyError, SAMSUNG_980_PRO_DEVICE_ID, SAMSUNG_990_PRO_DEVICE_ID,
    SAMSUNG_VENDOR_ID, validate_gmmu_pte_flags, validate_mediated_gpu_attach,
};

#[kani::proof]
fn proof_gmmu_pte_rejects_writable_without_present() {
    let flags: u64 = kani::any();
    if validate_gmmu_pte_flags(flags).is_ok() {
        assert_eq!(flags & !GMMU_PTE_VALID_MASK, 0);
        assert!((flags & GMMU_PTE_WRITABLE) == 0 || (flags & GMMU_PTE_PRESENT) != 0);
    }
}

#[kani::proof]
fn proof_mediated_attach_requires_display_and_blocks_storage() {
    let base_class: u8 = kani::any();
    let opt_in: bool = kani::any();
    let restore: bool = kani::any();
    let grp: u32 = kani::any();
    let req = AttachRequest {
        vendor: 0x10de,
        device: 0x2684,
        base_class,
        iommu_group: grp,
        pool_name: None,
        mount_path: None,
        opt_in_mediated: opt_in,
        host_restore_armed: restore,
    };
    if validate_mediated_gpu_attach(&req).is_ok() {
        assert_eq!(base_class, PCI_CLASS_DISPLAY);
        assert_ne!(base_class, PCI_CLASS_STORAGE);
        assert!(grp != 0);
        assert!(opt_in && restore);
    }
}

#[kani::proof]
fn proof_host_nvme_always_denied_even_with_opt_in() {
    let dev = if kani::any::<bool>() {
        SAMSUNG_980_PRO_DEVICE_ID
    } else {
        SAMSUNG_990_PRO_DEVICE_ID
    };
    let req = AttachRequest {
        vendor: SAMSUNG_VENDOR_ID,
        device: dev,
        base_class: kani::any::<u8>(),
        iommu_group: kani::any::<u32>(),
        pool_name: None,
        mount_path: None,
        opt_in_mediated: kani::any::<bool>(),
        host_restore_armed: kani::any::<bool>(),
    };
    assert_eq!(
        validate_mediated_gpu_attach(&req),
        Err(PolicyError::DeniedHostStorage)
    );
}

#[kani::proof]
fn proof_latch_rebind_predicate_soundness() {
    let word: u64 = kani::any();
    let ok = AtomicVgspCtlLatch::can_rebind_word(word);
    assert_eq!(
        ok,
        (word & CTL_FAULT_BIT) == 0
            && (word & CTL_RESTORE_ARMED_BIT) != 0
            && (word & CTL_FLR_DONE_BIT) != 0
            && (word & CTL_ACTIVE_MASK) == 0
    );
}
