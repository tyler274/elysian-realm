//! Bounded Kani formal verification harnesses for `elysian-l1-zfs-provision`
//! (`DAB-1489`, `M30.3`). Zero `kani::assume` calls.

use crate::guard::{ProvisionError, validate_real_0bda_9210_target, validate_virtual_nvme_image};
use crate::layout::{
    L1_ASHIFT, MAX_ASHIFT, MAX_VIRTUAL_IMAGE_BYTES, MIN_VIRTUAL_IMAGE_BYTES, PROVISION_SENTINEL,
    SECTOR_4K_MASK, validate_pool_config,
};
use crate::state::{MAX_EPOCH, ProvisionPhase, pack_phase_word, unpack_phase_word};
use elysian_cutover_gate::{
    DENY_SAMSUNG_980_PRO_DEVICE, DENY_SAMSUNG_980_PRO_VENDOR, DENY_SAMSUNG_990_PRO_DEVICE,
    DENY_SAMSUNG_990_PRO_VENDOR, OPTIN_RTL9210_DEVICE, OPTIN_RTL9210_VENDOR, PciId,
    StorageBackingRole,
};

#[kani::proof]
fn kani_real_target_rejects_samsung_and_protected_roles() {
    let pick_990: bool = kani::any();
    let role_sel: u8 = kani::any();
    let (v, d) = if pick_990 {
        (DENY_SAMSUNG_990_PRO_VENDOR, DENY_SAMSUNG_990_PRO_DEVICE)
    } else {
        (DENY_SAMSUNG_980_PRO_VENDOR, DENY_SAMSUNG_980_PRO_DEVICE)
    };
    let role = match role_sel % 5 {
        0 => StorageBackingRole::None,
        1 => StorageBackingRole::Rpool,
        2 => StorageBackingRole::Agents,
        3 => StorageBackingRole::Boot,
        _ => StorageBackingRole::Recovery,
    };
    let res = validate_real_0bda_9210_target(
        PciId::new(v, d),
        None,
        role,
        true,
        true,
        &[],
        PROVISION_SENTINEL,
        false,
        false,
    );
    assert!(res.is_err());
}

#[kani::proof]
fn kani_real_target_requires_exact_0bda_9210_and_flags() {
    let v: u16 = kani::any();
    let d: u16 = kani::any();
    let is_member: bool = kani::any();
    let is_mounted: bool = kani::any();
    let res = validate_real_0bda_9210_target(
        PciId::new(v, d),
        None,
        StorageBackingRole::None,
        true,
        true,
        &[],
        PROVISION_SENTINEL,
        is_member,
        is_mounted,
    );
    if res.is_ok() {
        assert_eq!(v, OPTIN_RTL9210_VENDOR);
        assert_eq!(d, OPTIN_RTL9210_DEVICE);
        assert!(!is_member);
        assert!(!is_mounted);
    }
}

#[kani::proof]
fn kani_pool_config_rejects_host_pools_and_low_ashift() {
    let ashift: u8 = kani::any();
    let encrypted: bool = kani::any();
    assert!(!validate_pool_config("rpool", ashift, encrypted, "prompt"));
    assert!(!validate_pool_config("agents", ashift, encrypted, "prompt"));
    assert!(!validate_pool_config("bpool", ashift, encrypted, "prompt"));
    assert!(!validate_pool_config("boot", ashift, encrypted, "prompt"));
    if validate_pool_config("l1agents", ashift, encrypted, "prompt") {
        assert!(ashift >= L1_ASHIFT && ashift <= MAX_ASHIFT);
        assert!(encrypted);
    }
}

#[kani::proof]
fn kani_virtual_image_size_alignment_and_bounds() {
    let size: u64 = kani::any();
    let res = validate_virtual_nvme_image("/agents/elysian/vms/test.raw", size);
    if size < MIN_VIRTUAL_IMAGE_BYTES
        || size > MAX_VIRTUAL_IMAGE_BYTES
        || (size & SECTOR_4K_MASK) != 0
    {
        assert_eq!(res, Err(ProvisionError::InvalidVirtualImageSize));
    } else {
        assert_eq!(res, Ok(()));
    }
}

#[kani::proof]
fn kani_provision_latch_word_roundtrip() {
    let sel: u8 = kani::any();
    let phase = match sel % 5 {
        0 => ProvisionPhase::Idle,
        1 => ProvisionPhase::Validated,
        2 => ProvisionPhase::Provisioning,
        3 => ProvisionPhase::Ready,
        _ => ProvisionPhase::Aborted,
    };
    let epoch = kani::any::<u64>() & MAX_EPOCH;
    let word = pack_phase_word(phase, epoch);
    assert_eq!(unpack_phase_word(word), (phase, epoch));
}
