//! Bounded Kani formal verification harnesses for `elysian-cutover-gate`
//! (`DAB-1480`, `M28.6`). Zero `kani::assume` calls.

use crate::baseline::{BaselineCounts, check_baseline_non_regression};
use crate::latch::{MAX_EPOCH, RestoreLatchState, pack_restore_word, unpack_restore_word};
use crate::policy::{
    BusTransport, DENY_SAMSUNG_980_PRO_DEVICE, DENY_SAMSUNG_980_PRO_VENDOR,
    DENY_SAMSUNG_990_PRO_DEVICE, DENY_SAMSUNG_990_PRO_VENDOR, DeviceClass, OPTIN_RTX4090_DEVICE,
    OPTIN_RTX4090_VENDOR, PassthroughCandidate, PciBdf, PciId, PolicyError, StorageBackingRole,
    evaluate_host_storage_denylist, evaluate_passthrough_candidate, is_allowlisted_optin_id,
    is_denied_host_storage_id,
};

#[kani::proof]
fn kani_denylist_disjoint_from_allowlist() {
    let vendor: u16 = kani::any();
    let device: u16 = kani::any();
    let id = PciId::new(vendor, device);
    if is_denied_host_storage_id(id) {
        assert!(!is_allowlisted_optin_id(id));
    }
    assert!(!is_allowlisted_optin_id(PciId::new(
        DENY_SAMSUNG_980_PRO_VENDOR,
        DENY_SAMSUNG_980_PRO_DEVICE
    )));
    assert!(!is_allowlisted_optin_id(PciId::new(
        DENY_SAMSUNG_990_PRO_VENDOR,
        DENY_SAMSUNG_990_PRO_DEVICE
    )));
}

#[kani::proof]
fn kani_protected_backing_always_denied() {
    let vendor: u16 = kani::any();
    let device: u16 = kani::any();
    let role_sel: u8 = kani::any();
    let usb_blk: bool = kani::any();
    let role = match role_sel % 4 {
        0 => StorageBackingRole::Rpool,
        1 => StorageBackingRole::Agents,
        2 => StorageBackingRole::Boot,
        _ => StorageBackingRole::Recovery,
    };
    let res = evaluate_host_storage_denylist(
        PciId::new(vendor, device),
        role,
        DeviceClass::UsbStorageBridge,
        usb_blk,
        None,
        &[],
    );
    assert!(res.is_err());
}

#[kani::proof]
fn kani_gpu_vfio_requires_restore_trap() {
    let dom: u16 = kani::any();
    let bus: u8 = kani::any();
    let dev: u8 = kani::any::<u8>() & 0x1f;
    let func: u8 = kani::any::<u8>() & 0x07;
    let grp: u16 = kani::any();
    let opt_in: bool = kani::any();
    let bdf = match PciBdf::new(dom, bus, dev, func) {
        Ok(b) => b,
        Err(_) => unreachable!(),
    };
    let cand = PassthroughCandidate {
        id: PciId::new(OPTIN_RTX4090_VENDOR, OPTIN_RTX4090_DEVICE),
        bdf: Some(bdf),
        bus: BusTransport::Pcie,
        class: DeviceClass::DiscreteGpu,
        backing: StorageBackingRole::None,
        iommu_group: Some(grp),
        group_members_denied: false,
        opt_in_enabled: opt_in,
        usb_is_block_device: false,
        has_restore_trap: false,
        mmio_probe_u32: None,
        l0_host_range: None,
        l1_range: None,
        l2_range: None,
        l2_dma_mapping: None,
    };
    let res = evaluate_passthrough_candidate(&cand, &[]);
    if opt_in {
        assert_eq!(res, Err(PolicyError::MissingGpuRestoreTrap));
    } else {
        assert_eq!(res, Err(PolicyError::NotOptedIn));
    }
}

#[kani::proof]
fn kani_restore_latch_word_roundtrip() {
    let state_sel: u8 = kani::any();
    let state = match state_sel % 5 {
        0 => RestoreLatchState::Idle,
        1 => RestoreLatchState::Armed,
        2 => RestoreLatchState::Active,
        3 => RestoreLatchState::Restoring,
        _ => RestoreLatchState::Faulted,
    };
    let epoch_raw: u64 = kani::any();
    let epoch = epoch_raw & MAX_EPOCH;
    let packed = pack_restore_word(state, epoch);
    let (u_state, u_epoch) = unpack_restore_word(packed);
    assert_eq!(u_state, state);
    assert_eq!(u_epoch, epoch);
}

#[kani::proof]
fn kani_baseline_ratchet_monotonic_and_overflow_safe() {
    let b = BaselineCounts {
        passed_real_hw_passthrough: kani::any(),
        passed_emulated_stub: kani::any(),
        remaining_bare_metal_only: kani::any(),
    };
    let c = BaselineCounts {
        passed_real_hw_passthrough: kani::any(),
        passed_emulated_stub: kani::any(),
        remaining_bare_metal_only: kani::any(),
    };
    if check_baseline_non_regression(b, c).is_ok() {
        assert!(c.passed_real_hw_passthrough >= b.passed_real_hw_passthrough);
        assert!(c.passed_emulated_stub >= b.passed_emulated_stub);
        assert!(c.remaining_bare_metal_only <= b.remaining_bare_metal_only);
        assert!(b.checked_total().is_some());
        assert!(c.checked_total().is_some());
    }
}

#[kani::proof]
fn kani_pci_bdf_bounds_exact() {
    let dom: u16 = kani::any();
    let bus: u8 = kani::any();
    let dev: u8 = kani::any();
    let func: u8 = kani::any();
    let res = PciBdf::new(dom, bus, dev, func);
    assert_eq!(res.is_ok(), dev <= 31 && func <= 7);
}
