//! Bounded Kani model-checking harnesses (zero `kani::assume`).

use crate::denylist::{
    DenylistViolation, DeviceId, Hop, PassthroughCandidate, SAMSUNG_980_PRO_DEVICE_ID,
    SAMSUNG_990_PRO_DEVICE_ID, SAMSUNG_VENDOR_ID, validate_device_for_hop,
};
use crate::latch::{AtomicMultihopLatch, LATCH_FAULTED, LATCH_REVOKE_ALL_MASK};
use crate::restore::{HostRestoreTrap, RestoreState};
use crate::viommu::{
    IOVA_MAX_ADDR, IOVA_PAGE_SIZE, MMIO_POISON_32, MMIO_POISON_64, is_valid_iova_range,
};

#[kani::proof]
fn proof_host_nvme_denied_both_hops() {
    let hop = if kani::any::<bool>() {
        Hop::L0ToL1
    } else {
        Hop::L1ToL2
    };
    let dev = if kani::any::<bool>() {
        SAMSUNG_980_PRO_DEVICE_ID
    } else {
        SAMSUNG_990_PRO_DEVICE_ID
    };
    let cand = PassthroughCandidate {
        device: DeviceId::Pci {
            vendor: SAMSUNG_VENDOR_ID,
            device: dev,
        },
        iommu_group: kani::any::<u32>(),
        pool_name: None,
        mount_path: None,
        explicit_opt_in: kani::any::<bool>(),
    };
    assert_eq!(
        validate_device_for_hop(hop, &cand),
        Err(DenylistViolation::DeniedHostStoragePci)
    );
}

#[kani::proof]
fn proof_rpool_and_boot_denied_both_hops() {
    let hop = if kani::any::<bool>() {
        Hop::L0ToL1
    } else {
        Hop::L1ToL2
    };
    let opt_in = kani::any::<bool>();
    let grp = kani::any::<u32>();
    let rpool_cand = PassthroughCandidate {
        device: DeviceId::Pci {
            vendor: 0x0bda,
            device: 0x9210,
        },
        iommu_group: grp,
        pool_name: Some("rpool/data"),
        mount_path: None,
        explicit_opt_in: opt_in,
    };
    assert_eq!(
        validate_device_for_hop(hop, &rpool_cand),
        Err(DenylistViolation::ProtectedPool)
    );

    let boot_cand = PassthroughCandidate {
        device: DeviceId::Usb {
            vendor: 0x0bda,
            product: 0x9210,
        },
        iommu_group: grp,
        pool_name: None,
        mount_path: Some("/boot/efi"),
        explicit_opt_in: opt_in,
    };
    assert_eq!(
        validate_device_for_hop(hop, &boot_cand),
        Err(DenylistViolation::ProtectedBootMount)
    );
}

#[kani::proof]
fn proof_iova_validation_soundness() {
    let iova = kani::any::<u64>();
    let len = kani::any::<u64>();
    if let Ok(end) = is_valid_iova_range(iova, len) {
        assert!(len > 0);
        assert!(iova % IOVA_PAGE_SIZE == 0);
        assert!(len % IOVA_PAGE_SIZE == 0);
        assert!(iova != MMIO_POISON_64 && iova != MMIO_POISON_32 as u64);
        assert!(len != MMIO_POISON_64 && len != MMIO_POISON_32 as u64);
        assert!(end > iova);
        assert!(end <= IOVA_MAX_ADDR);
    }
}

#[kani::proof]
fn proof_restore_trap_poison_and_incomplete_revoke_fail_closed() {
    let mut trap = HostRestoreTrap::new();
    let cand = PassthroughCandidate {
        device: DeviceId::Pci {
            vendor: 0x10de,
            device: 0x2684,
        },
        iommu_group: 12,
        pool_name: None,
        mount_path: None,
        explicit_opt_in: true,
    };
    let _ = trap.bind_l0_to_l1(&cand);
    let _ = trap.bind_l1_to_l2(&cand);
    let _ = trap.begin_l2_revoke();
    let q2 = kani::any::<bool>();
    let i2 = kani::any::<bool>();
    if trap.complete_l2_revoke(q2, i2).is_ok() {
        assert!(q2 && i2);
    } else {
        assert_eq!(trap.state(), RestoreState::Faulted);
        assert!(!trap.can_restore_to_host());
    }
}

#[kani::proof]
fn proof_latch_restore_word_invariant() {
    let word = kani::any::<u64>();
    let allowed = AtomicMultihopLatch::can_restore_word(word);
    assert_eq!(
        allowed,
        (word & LATCH_FAULTED) == 0 && (word & LATCH_REVOKE_ALL_MASK) == LATCH_REVOKE_ALL_MASK
    );
}
