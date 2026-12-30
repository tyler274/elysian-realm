use vstd::prelude::*;

verus! {

// Mirrored constants verified by scripts/check-proof-drift.py via
// formal/proof-manifest.d/w93f-m34-perf.toml (binding = "model-bound").
pub const IOVA_PAGE_SIZE: u64 = 4096;
pub const IOVA_MAX_ADDR: u64 = 0x000F_FFFF_FFFF_FFFF;
pub const MMIO_POISON_32: u32 = 0xFFFF_FFFF;
pub const MMIO_POISON_64: u64 = 0xFFFF_FFFF_FFFF_FFFF;
pub const VIOMMU_MAX_MAPPINGS: usize = 64;

pub const LATCH_L0_L1_BOUND: u64 = 0x0000_0000_0000_0001;
pub const LATCH_L1_L2_BOUND: u64 = 0x0000_0000_0000_0002;
pub const LATCH_L2_QUIESCED: u64 = 0x0000_0000_0000_0004;
pub const LATCH_L2_IOTLB_INV: u64 = 0x0000_0000_0000_0008;
pub const LATCH_L1_QUIESCED: u64 = 0x0000_0000_0000_0010;
pub const LATCH_L1_IOTLB_INV: u64 = 0x0000_0000_0000_0020;
pub const LATCH_RESTORED: u64 = 0x0000_0000_0000_0040;
pub const LATCH_FAULTED: u64 = 0x8000_0000_0000_0000;
pub const LATCH_REVOKE_ALL_MASK: u64 = 0x0000_0000_0000_003C;

pub const SAMSUNG_VENDOR_ID: u16 = 0x144d;
pub const SAMSUNG_980_PRO_DEVICE_ID: u16 = 0xa80a;
pub const SAMSUNG_990_PRO_DEVICE_ID: u16 = 0xa80c;

pub const LATCH_CONTROL_MASK: u64 = 0xF800_0000_0000_0000;
pub const LATCH_EPOCH_MASK: u64 = 0x07FF_FFFF_FFFF_FFFF;

pub open spec fn spec_is_denied_host_storage_pci(vendor: u16, device: u16) -> bool {
    vendor == SAMSUNG_VENDOR_ID
        && (device == SAMSUNG_980_PRO_DEVICE_ID || device == SAMSUNG_990_PRO_DEVICE_ID)
}

pub open spec fn spec_can_restore_word(word: u64) -> bool {
    (word & LATCH_FAULTED) == 0u64 && (word & LATCH_REVOKE_ALL_MASK) == LATCH_REVOKE_ALL_MASK
}

pub proof fn lemma_revoke_mask_exact_union()
    ensures
        (LATCH_L2_QUIESCED | LATCH_L2_IOTLB_INV | LATCH_L1_QUIESCED | LATCH_L1_IOTLB_INV)
            == LATCH_REVOKE_ALL_MASK,
        (LATCH_REVOKE_ALL_MASK & LATCH_FAULTED) == 0u64,
        (LATCH_REVOKE_ALL_MASK & LATCH_RESTORED) == 0u64,
        (LATCH_REVOKE_ALL_MASK & (LATCH_L0_L1_BOUND | LATCH_L1_L2_BOUND)) == 0u64,
{
    assert((0x04u64 | 0x08u64 | 0x10u64 | 0x20u64) == 0x3Cu64) by (bit_vector);
    assert((0x3Cu64 & 0x8000_0000_0000_0000u64) == 0u64) by (bit_vector);
    assert((0x3Cu64 & 0x40u64) == 0u64) by (bit_vector);
    assert((0x3Cu64 & (0x01u64 | 0x02u64)) == 0u64) by (bit_vector);
}

pub proof fn lemma_fault_bit_blocks_restore_and_absorbs(word: u64, other: u64)
    ensures
        !spec_can_restore_word(word | LATCH_FAULTED),
        (((word | LATCH_FAULTED) | other) & LATCH_FAULTED) != 0u64,
{
    assert((((word | 0x8000_0000_0000_0000u64) & 0x8000_0000_0000_0000u64) != 0u64)) by (bit_vector);
    assert(((((word | 0x8000_0000_0000_0000u64) | other) & 0x8000_0000_0000_0000u64) != 0u64)) by (bit_vector);
}

pub proof fn lemma_host_storage_nvme_always_denied(vendor: u16, device: u16)
    ensures
        (vendor == 0x144du16 && device == 0xa80au16) ==> spec_is_denied_host_storage_pci(vendor, device),
        (vendor == 0x144du16 && device == 0xa80cu16) ==> spec_is_denied_host_storage_pci(vendor, device),
{
}

pub proof fn lemma_selfhost_latch_masks_partition_u64()
    ensures
        (LATCH_CONTROL_MASK & LATCH_EPOCH_MASK) == 0u64,
        (LATCH_CONTROL_MASK | LATCH_EPOCH_MASK) == 0xFFFF_FFFF_FFFF_FFFFu64,
{
    assert((0xF800_0000_0000_0000u64 & 0x07FF_FFFF_FFFF_FFFFu64) == 0u64) by (bit_vector);
    assert((0xF800_0000_0000_0000u64 | 0x07FF_FFFF_FFFF_FFFFu64) == 0xFFFF_FFFF_FFFF_FFFFu64) by (bit_vector);
}

pub proof fn lemma_viommu_and_poison_bounds()
    ensures
        IOVA_PAGE_SIZE == 4096u64,
        (IOVA_PAGE_SIZE & 4095u64) == 0u64,
        IOVA_MAX_ADDR > IOVA_PAGE_SIZE,
        VIOMMU_MAX_MAPPINGS == 64usize,
        MMIO_POISON_32 == 0xFFFF_FFFFu32,
        MMIO_POISON_64 == 0xFFFF_FFFF_FFFF_FFFFu64,
{
    assert((4096u64 & 4095u64) == 0u64) by (bit_vector);
}

} // verus!

fn main() {}
