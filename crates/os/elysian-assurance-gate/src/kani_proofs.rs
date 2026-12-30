//! Zero-`kani::assume` CBMC proofs for `elysian-assurance-gate` (`DAB-414`, `DAB-659`).

use crate::cyrene::{
    CyreneFailure, CyreneWorkstationProfile, MMIO_POISON_32, PCI_VENDOR_POISON_16,
    check_cyrene_non_deferrable,
};
use crate::domains::{
    ALL_DOMAINS_MASK, REQUIRED_DOMAIN_COUNT, ReleaseGateDecision, classify_gate_decision,
};
use crate::latch::{MAX_EPOCH, pack_gate_latch, unpack_gate_latch};

#[kani::proof]
fn kani_classify_gate_pass_requires_all_11_domains_and_zero_blockers() {
    let seen_mask: u16 = kani::any();
    let duplicate_mask: u16 = kani::any();
    let unbound_proof_mask: u16 = kani::any();
    let passed_count: u8 = kani::any();
    let failed_count: u8 = kani::any();
    let blocked_count: u8 = kani::any();

    let decision = classify_gate_decision(
        seen_mask,
        duplicate_mask,
        unbound_proof_mask,
        passed_count,
        failed_count,
        blocked_count,
    );

    if decision == ReleaseGateDecision::Pass {
        assert_eq!(seen_mask, ALL_DOMAINS_MASK);
        assert_eq!(duplicate_mask, 0);
        assert_eq!(unbound_proof_mask, 0);
        assert_eq!(failed_count, 0);
        assert_eq!(blocked_count, 0);
        assert_eq!(passed_count, REQUIRED_DOMAIN_COUNT as u8);
    }
}

#[kani::proof]
fn kani_hardware_blocked_never_conflated_with_pass() {
    let seen_mask: u16 = kani::any();
    let duplicate_mask: u16 = kani::any();
    let unbound_proof_mask: u16 = kani::any();
    let passed_count: u8 = kani::any();
    let failed_count: u8 = kani::any();
    let blocked_count: u8 = kani::any();

    let decision = classify_gate_decision(
        seen_mask,
        duplicate_mask,
        unbound_proof_mask,
        passed_count,
        failed_count,
        blocked_count,
    );

    if blocked_count > 0 {
        assert_ne!(decision, ReleaseGateDecision::Pass);
        assert!(!decision.is_pass());
    }
    if failed_count > 0 || duplicate_mask != 0 || unbound_proof_mask != 0 {
        assert_eq!(decision, ReleaseGateDecision::Fail);
    }
}

#[kani::proof]
fn kani_cyrene_poison_and_security_always_fail_closed() {
    let profile = CyreneWorkstationProfile {
        cpu_zen5_ready: kani::any(),
        dual_gpu_rtx4090_igpu_ready: kani::any(),
        nvme_zfs_root_ready: kani::any(),
        nic_rtl8126_or_wifi7_ready: kani::any(),
        secure_boot_enforcing: kani::any(),
        tpm2_measured_boot: kani::any(),
        iommu_isolation_active: kani::any(),
        serial_headless_console: kani::any(),
        ssh_signed_admin_ready: kani::any(),
        mmio_bar_poison_checked: kani::any(),
        mem_gib: kani::any(),
        root_pool_gib: kani::any(),
        pci_vendor_id_read: kani::any(),
        bar0_read_u32: kani::any(),
    };

    let res = check_cyrene_non_deferrable(&profile);
    if profile.pci_vendor_id_read == PCI_VENDOR_POISON_16
        || profile.pci_vendor_id_read == 0
        || profile.bar0_read_u32 == MMIO_POISON_32
    {
        assert_eq!(res, Some(CyreneFailure::MmioPoison));
    } else if !profile.secure_boot_enforcing
        || !profile.tpm2_measured_boot
        || !profile.iommu_isolation_active
        || !profile.mmio_bar_poison_checked
    {
        assert_eq!(res, Some(CyreneFailure::SecurityPostureIncomplete));
    }
}

#[kani::proof]
fn kani_latch_pack_unpack_roundtrip() {
    let sealed: bool = kani::any();
    let tag: u8 = kani::any();
    let epoch: u64 = kani::any();
    let decision = ReleaseGateDecision::from_tag(tag);
    let masked_epoch = epoch & MAX_EPOCH;

    let word = pack_gate_latch(sealed, decision, masked_epoch);
    let snap = unpack_gate_latch(word);
    assert_eq!(snap.sealed, sealed);
    assert_eq!(snap.decision, decision);
    assert_eq!(snap.epoch, masked_epoch);
}
