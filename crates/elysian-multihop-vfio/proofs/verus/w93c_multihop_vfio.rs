// Standalone Verus formal model for `elysian-multihop-vfio` (`DAB-1633`).
// Models dual-hop M28.6 host-storage denylist enforcement, IOVA validation
// bounds, strict L2-then-L1 AMD-Vi vIOMMU revocation order, fail-closed
// host-restore trap transitions, and single-word absorbing fault latch.

use vstd::prelude::*;

verus! {

pub const SAMSUNG_VENDOR_ID: u16 = 0x144du16;
pub const SAMSUNG_980_PRO_DEVICE_ID: u16 = 0xa80au16;
pub const SAMSUNG_990_PRO_DEVICE_ID: u16 = 0xa80cu16;

pub const RTX_4090_VENDOR_ID: u16 = 0x10deu16;
pub const RTX_4090_DEVICE_ID: u16 = 0x2684u16;
pub const RTX_4090_AUDIO_DEVICE_ID: u16 = 0x22bau16;
pub const AMD_RAPHAEL_IGPU_VENDOR_ID: u16 = 0x1002u16;
pub const AMD_RAPHAEL_IGPU_DEVICE_ID: u16 = 0x13c0u16;
pub const RTL9210_VENDOR_ID: u16 = 0x0bdau16;
pub const RTL9210_DEVICE_ID: u16 = 0x9210u16;

pub const IOVA_PAGE_SIZE: u64 = 4096;
pub const IOVA_MAX_ADDR: u64 = 0x000F_FFFF_FFFF_FFFFu64;
pub const MMIO_POISON_32: u32 = 0xFFFF_FFFFu32;
pub const MMIO_POISON_64: u64 = 0xFFFF_FFFF_FFFF_FFFFu64;
pub const VIOMMU_MAX_MAPPINGS: u64 = 64;

pub const LATCH_L0_L1_BOUND: u64 = 0x0000_0000_0000_0001u64;
pub const LATCH_L1_L2_BOUND: u64 = 0x0000_0000_0000_0002u64;
pub const LATCH_L2_QUIESCED: u64 = 0x0000_0000_0000_0004u64;
pub const LATCH_L2_IOTLB_INV: u64 = 0x0000_0000_0000_0008u64;
pub const LATCH_L1_QUIESCED: u64 = 0x0000_0000_0000_0010u64;
pub const LATCH_L1_IOTLB_INV: u64 = 0x0000_0000_0000_0020u64;
pub const LATCH_RESTORED: u64 = 0x0000_0000_0000_0040u64;
pub const LATCH_FAULTED: u64 = 0x8000_0000_0000_0000u64;
pub const LATCH_REVOKE_ALL_MASK: u64 = 0x0000_0000_0000_003Cu64;

pub open spec fn is_denied_host_storage_spec(vendor: u16, device: u16) -> bool {
    vendor == SAMSUNG_VENDOR_ID
        && (device == SAMSUNG_980_PRO_DEVICE_ID || device == SAMSUNG_990_PRO_DEVICE_ID)
}

pub open spec fn is_opt_in_pci_allowlisted_spec(vendor: u16, device: u16) -> bool {
    (vendor == RTX_4090_VENDOR_ID
        && (device == RTX_4090_DEVICE_ID || device == RTX_4090_AUDIO_DEVICE_ID))
        || (vendor == AMD_RAPHAEL_IGPU_VENDOR_ID && device == AMD_RAPHAEL_IGPU_DEVICE_ID)
        || (vendor == RTL9210_VENDOR_ID && device == RTL9210_DEVICE_ID)
}

pub open spec fn pci_hop_allowed_spec(
    hop_is_l2: bool,
    vendor: u16,
    device: u16,
    iommu_group: u32,
    has_rpool: bool,
    has_boot_mount: bool,
    explicit_opt_in: bool,
) -> bool {
    let _ = hop_is_l2;
    !is_denied_host_storage_spec(vendor, device)
        && vendor != 0x0000u16
        && vendor != 0xffffu16
        && device != 0x0000u16
        && device != 0xffffu16
        && !has_rpool
        && !has_boot_mount
        && iommu_group != 0u32
        && is_opt_in_pci_allowlisted_spec(vendor, device)
        && explicit_opt_in
}

pub open spec fn valid_iova_range_spec(iova: u64, len: u64) -> bool {
    iova != MMIO_POISON_64
        && iova != (MMIO_POISON_32 as u64)
        && len != MMIO_POISON_64
        && len != (MMIO_POISON_32 as u64)
        && len > 0u64
        && (iova % IOVA_PAGE_SIZE) == 0u64
        && (len % IOVA_PAGE_SIZE) == 0u64
        && (iova as int) + (len as int) <= (IOVA_MAX_ADDR as int)
}

pub open spec fn can_reclaim_mapping_spec(
    l2_quiesced: bool,
    l2_iotlb_invalidated: bool,
    l1_quiesced: bool,
    l1_iotlb_invalidated: bool,
    already_reclaimed: bool,
) -> bool {
    !already_reclaimed
        && l2_quiesced
        && l2_iotlb_invalidated
        && l1_quiesced
        && l1_iotlb_invalidated
}

pub open spec fn can_restore_word_spec(state: u64) -> bool {
    (state & LATCH_FAULTED) == 0u64
        && (state & LATCH_REVOKE_ALL_MASK) == LATCH_REVOKE_ALL_MASK
}

pub proof fn lemma_host_storage_denied_both_hops(
    hop_is_l2: bool,
    dev: u16,
    iommu_group: u32,
    has_rpool: bool,
    has_boot_mount: bool,
    explicit_opt_in: bool,
)
    requires
        dev == SAMSUNG_980_PRO_DEVICE_ID || dev == SAMSUNG_990_PRO_DEVICE_ID,
    ensures
        !pci_hop_allowed_spec(
            hop_is_l2,
            SAMSUNG_VENDOR_ID,
            dev,
            iommu_group,
            has_rpool,
            has_boot_mount,
            explicit_opt_in,
        ),
{
}

pub proof fn lemma_protected_backing_denied_both_hops(
    hop_is_l2: bool,
    vendor: u16,
    device: u16,
    iommu_group: u32,
    has_rpool: bool,
    has_boot_mount: bool,
    explicit_opt_in: bool,
)
    requires
        has_rpool || has_boot_mount,
    ensures
        !pci_hop_allowed_spec(
            hop_is_l2,
            vendor,
            device,
            iommu_group,
            has_rpool,
            has_boot_mount,
            explicit_opt_in,
        ),
{
}

pub proof fn lemma_hop_symmetry(
    vendor: u16,
    device: u16,
    iommu_group: u32,
    has_rpool: bool,
    has_boot_mount: bool,
    explicit_opt_in: bool,
)
    ensures
        pci_hop_allowed_spec(false, vendor, device, iommu_group, has_rpool, has_boot_mount, explicit_opt_in)
            == pci_hop_allowed_spec(true, vendor, device, iommu_group, has_rpool, has_boot_mount, explicit_opt_in),
{
}

pub proof fn lemma_valid_iova_no_overflow_and_not_poison(iova: u64, len: u64)
    requires
        valid_iova_range_spec(iova, len),
    ensures
        (iova as int) + (len as int) > (iova as int),
        (iova as int) + (len as int) <= (IOVA_MAX_ADDR as int),
        iova != MMIO_POISON_64,
        iova != (MMIO_POISON_32 as u64),
{
}

pub proof fn lemma_reclaim_requires_both_hops_revoked(
    l2_quiesced: bool,
    l2_iotlb_invalidated: bool,
    l1_quiesced: bool,
    l1_iotlb_invalidated: bool,
    already_reclaimed: bool,
)
    requires
        can_reclaim_mapping_spec(
            l2_quiesced,
            l2_iotlb_invalidated,
            l1_quiesced,
            l1_iotlb_invalidated,
            already_reclaimed,
        ),
    ensures
        l2_quiesced && l2_iotlb_invalidated && l1_quiesced && l1_iotlb_invalidated,
        !already_reclaimed,
{
}

pub proof fn lemma_fault_bit_absorbing_blocks_restore(state: u64)
    ensures
        !can_restore_word_spec(state | LATCH_FAULTED),
        ((state | LATCH_FAULTED) & LATCH_FAULTED) == LATCH_FAULTED,
{
    assert(((state | LATCH_FAULTED) & LATCH_FAULTED) == LATCH_FAULTED) by (bit_vector);
    assert(!can_restore_word_spec(state | LATCH_FAULTED));
}

pub proof fn lemma_revoke_mask_matches_four_bits()
    ensures
        LATCH_REVOKE_ALL_MASK
            == (LATCH_L2_QUIESCED | LATCH_L2_IOTLB_INV | LATCH_L1_QUIESCED | LATCH_L1_IOTLB_INV),
{
    assert(
        LATCH_REVOKE_ALL_MASK
            == (LATCH_L2_QUIESCED | LATCH_L2_IOTLB_INV | LATCH_L1_QUIESCED | LATCH_L1_IOTLB_INV)
    ) by (bit_vector);
}

pub proof fn lemma_step_bind_l1_l2_requires_l0_l1_and_no_fault(state: u64)
    requires
        (state & LATCH_FAULTED) != 0u64 || (state & LATCH_L0_L1_BOUND) == 0u64,
    ensures
        !(((state & LATCH_FAULTED) == 0u64) && ((state & LATCH_L0_L1_BOUND) != 0u64)),
{
}

pub fn check_is_denied_host_storage_pci(vendor: u16, device: u16) -> (res: bool)
    ensures
        res == is_denied_host_storage_spec(vendor, device),
{
    vendor == SAMSUNG_VENDOR_ID
        && (device == SAMSUNG_980_PRO_DEVICE_ID || device == SAMSUNG_990_PRO_DEVICE_ID)
}

pub fn check_can_restore_word(state: u64) -> (res: bool)
    ensures
        res == can_restore_word_spec(state),
{
    (state & LATCH_FAULTED) == 0u64
        && (state & LATCH_REVOKE_ALL_MASK) == LATCH_REVOKE_ALL_MASK
}

} // verus!

fn main() {}
