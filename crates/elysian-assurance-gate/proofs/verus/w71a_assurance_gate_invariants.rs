//! Verus invariants for `elysian-assurance-gate` (`DAB-414`, `DAB-659`, `DAB-1213`).

use vstd::prelude::*;

verus! {

pub const REQUIRED_DOMAIN_COUNT: u16 = 11;
pub const ALL_DOMAINS_MASK: u16 = 0x07FF;
pub const MIN_CYRENE_MEM_GIB: u32 = 32;
pub const MIN_CYRENE_POOL_GIB: u32 = 128;
pub const MMIO_POISON_32: u32 = 0xFFFF_FFFF;
pub const PCI_VENDOR_POISON_16: u16 = 0xFFFF;
pub const MAX_EPOCH: u64 = 0x1FFF_FFFF_FFFF_FFFF;

/// Release gate decision tags matching `ReleaseGateDecision`.
pub const DECISION_FAIL: u8 = 0;
pub const DECISION_HW_BLOCKED: u8 = 1;
pub const DECISION_PASS: u8 = 2;

pub open spec fn spec_classify_gate(
    seen_mask: u16,
    duplicate_mask: u16,
    unbound_proof_mask: u16,
    passed_count: u8,
    failed_count: u8,
    blocked_count: u8,
) -> u8 {
    if seen_mask != ALL_DOMAINS_MASK
        || duplicate_mask != 0
        || unbound_proof_mask != 0
        || failed_count > 0
    {
        DECISION_FAIL
    } else if (passed_count as u16) + (blocked_count as u16) != REQUIRED_DOMAIN_COUNT {
        DECISION_FAIL
    } else if blocked_count > 0 {
        DECISION_HW_BLOCKED
    } else if passed_count == 11u8 {
        DECISION_PASS
    } else {
        DECISION_FAIL
    }
}

pub proof fn lemma_pass_requires_complete_unblocked_bound_domains(
    seen_mask: u16,
    duplicate_mask: u16,
    unbound_proof_mask: u16,
    passed_count: u8,
    failed_count: u8,
    blocked_count: u8,
)
    ensures
        spec_classify_gate(
            seen_mask,
            duplicate_mask,
            unbound_proof_mask,
            passed_count,
            failed_count,
            blocked_count,
        ) == DECISION_PASS ==> (
            seen_mask == ALL_DOMAINS_MASK
                && duplicate_mask == 0
                && unbound_proof_mask == 0
                && failed_count == 0
                && blocked_count == 0
                && passed_count == 11u8
        ),
{
}

pub proof fn lemma_hw_blocked_never_pass(
    seen_mask: u16,
    duplicate_mask: u16,
    unbound_proof_mask: u16,
    passed_count: u8,
    failed_count: u8,
    blocked_count: u8,
)
    requires
        blocked_count > 0,
    ensures
        spec_classify_gate(
            seen_mask,
            duplicate_mask,
            unbound_proof_mask,
            passed_count,
            failed_count,
            blocked_count,
        ) != DECISION_PASS,
{
}

pub open spec fn spec_check_cyrene_non_deferrable(
    pci_vendor: u16,
    bar0: u32,
    secure_boot: bool,
    tpm2: bool,
    iommu: bool,
    poison_checked: bool,
    serial_console: bool,
    ssh_signed: bool,
    mem_gib: u32,
    root_pool_gib: u32,
) -> u8 {
    if pci_vendor == PCI_VENDOR_POISON_16 || bar0 == MMIO_POISON_32 || pci_vendor == 0u16 {
        1u8 // MmioPoison
    } else if !secure_boot || !tpm2 || !iommu || !poison_checked {
        2u8 // SecurityPostureIncomplete
    } else if !serial_console || !ssh_signed {
        3u8 // HeadlessAccessIncomplete
    } else if mem_gib < MIN_CYRENE_MEM_GIB || root_pool_gib < MIN_CYRENE_POOL_GIB {
        4u8 // InsufficientCapacity
    } else {
        0u8 // Ok
    }
}

pub proof fn lemma_cyrene_poison_rejects_readiness(
    pci_vendor: u16,
    bar0: u32,
    secure_boot: bool,
    tpm2: bool,
    iommu: bool,
    poison_checked: bool,
    serial_console: bool,
    ssh_signed: bool,
    mem_gib: u32,
    root_pool_gib: u32,
)
    requires
        pci_vendor == PCI_VENDOR_POISON_16 || pci_vendor == 0u16 || bar0 == MMIO_POISON_32,
    ensures
        spec_check_cyrene_non_deferrable(
            pci_vendor,
            bar0,
            secure_boot,
            tpm2,
            iommu,
            poison_checked,
            serial_console,
            ssh_signed,
            mem_gib,
            root_pool_gib,
        ) == 1u8,
{
}

pub proof fn lemma_cyrene_ok_requires_full_posture_and_capacity(
    pci_vendor: u16,
    bar0: u32,
    secure_boot: bool,
    tpm2: bool,
    iommu: bool,
    poison_checked: bool,
    serial_console: bool,
    ssh_signed: bool,
    mem_gib: u32,
    root_pool_gib: u32,
)
    ensures
        spec_check_cyrene_non_deferrable(
            pci_vendor,
            bar0,
            secure_boot,
            tpm2,
            iommu,
            poison_checked,
            serial_console,
            ssh_signed,
            mem_gib,
            root_pool_gib,
        ) == 0u8 ==> (
            pci_vendor != PCI_VENDOR_POISON_16
                && pci_vendor != 0u16
                && bar0 != MMIO_POISON_32
                && secure_boot
                && tpm2
                && iommu
                && poison_checked
                && serial_console
                && ssh_signed
                && mem_gib >= MIN_CYRENE_MEM_GIB
                && root_pool_gib >= MIN_CYRENE_POOL_GIB
        ),
{
}

pub open spec fn spec_pack_latch(sealed: bool, decision: u8, epoch: u64) -> u64 {
    let s: u64 = if sealed { 1u64 } else { 0u64 };
    ((epoch & MAX_EPOCH) << 3u64) | (((decision as u64) & 3u64) << 1u64) | s
}

pub proof fn lemma_latch_pack_roundtrip(sealed: bool, decision: u8, epoch: u64)
    requires
        decision <= 2u8,
        epoch <= MAX_EPOCH,
    ensures
        (spec_pack_latch(sealed, decision, epoch) & 1u64) == (if sealed { 1u64 } else { 0u64 }),
        ((spec_pack_latch(sealed, decision, epoch) >> 1u64) & 3u64) == (decision as u64),
        (spec_pack_latch(sealed, decision, epoch) >> 3u64) == epoch,
{
    let s: u64 = if sealed { 1u64 } else { 0u64 };
    assert(
        ((((epoch & 0x1FFF_FFFF_FFFF_FFFFu64) << 3u64)
            | (((decision as u64) & 3u64) << 1u64)
            | s) & 1u64) == s
    ) by (bit_vector)
        requires s <= 1u64, decision <= 2u8, epoch <= 0x1FFF_FFFF_FFFF_FFFFu64;
    assert(
        (((((epoch & 0x1FFF_FFFF_FFFF_FFFFu64) << 3u64)
            | (((decision as u64) & 3u64) << 1u64)
            | s) >> 1u64) & 3u64) == (decision as u64)
    ) by (bit_vector)
        requires s <= 1u64, decision <= 2u8, epoch <= 0x1FFF_FFFF_FFFF_FFFFu64;
    assert(
        ((((epoch & 0x1FFF_FFFF_FFFF_FFFFu64) << 3u64)
            | (((decision as u64) & 3u64) << 1u64)
            | s) >> 3u64) == epoch
    ) by (bit_vector)
        requires s <= 1u64, decision <= 2u8, epoch <= 0x1FFF_FFFF_FFFF_FFFFu64;
}

pub proof fn lemma_latch_seal_is_absorbing(decision: u8, epoch: u64)
    requires
        decision <= 2u8,
        epoch <= MAX_EPOCH,
    ensures
        (spec_pack_latch(true, decision, epoch) & 1u64) == 1u64,
{
    lemma_latch_pack_roundtrip(true, decision, epoch);
}

} // verus!

fn main() {}
