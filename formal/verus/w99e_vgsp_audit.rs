// Standalone Verus specification for Wave 99 Track 99E (DAB-1834 / DAB-1213).
// Models M40 Purple-Team security invariants across 99A-99D.

#[allow(unused_imports)]
use vstd::prelude::*;

verus! {

pub spec const M40_RPC_MAGIC: u64 = 1447514960;
pub spec const M40_RPC_VERSION: u64 = 1;
pub spec const M40_RPC_HEADER_BYTES: u64 = 24;
pub spec const M40_RPC_MAX_PAYLOAD_BYTES: u64 = 65536;
pub spec const M40_RPC_MAX_ALLOW_ID: u64 = 10;
pub spec const M40_VRAM_PAGE_BYTES: u64 = 4096;
pub spec const M40_VRAM_4G_BYTES: u64 = 4294967296;
pub spec const M40_VRAM_8G_BYTES: u64 = 8589934592;
pub spec const M40_VRAM_12G_BYTES: u64 = 12884901888;
pub spec const M40_GMMU_PTE_PRESENT: u64 = 1;
pub spec const M40_GMMU_PTE_WRITABLE: u64 = 2;
pub spec const M40_GMMU_PTE_VALID_MASK: u64 = 3;
pub spec const M40_BAR0_MAX_OFFSET: u64 = 1048576;
pub spec const M40_BAR0_READONLY_END: u64 = 256;
pub spec const M40_PCI_VENDOR_SAMSUNG: u64 = 5197;
pub spec const M40_PCI_DEV_NVME_PRIMARY: u64 = 43018;
pub spec const M40_PCI_DEV_NVME_SECONDARY: u64 = 43020;
pub spec const M40_PCI_VENDOR_NVIDIA: u64 = 4318;
pub spec const M40_PCI_DEV_RTX4090_GPU: u64 = 9860;
pub spec const M40_PCI_DEV_RTX4090_AUDIO: u64 = 8890;
pub spec const M40_PCI_CLASS_MASS_STORAGE: u64 = 1;
pub spec const M40_PCI_CLASS_DISPLAY: u64 = 3;
pub spec const M40_FAULT_BIT: u64 = 1;
pub spec const M40_EPOCH_SHIFT: u64 = 1;
pub spec const M40_MAX_EPOCH: u64 = 9223372036854775807;

pub open spec fn rpc_allowed_spec(func_id: u64) -> bool {
    func_id >= 1 && func_id <= M40_RPC_MAX_ALLOW_ID
}

pub open spec fn gmmu_pte_strict_ok(flags: u64, slice_allocated: bool) -> bool {
    slice_allocated
        && (flags & !M40_GMMU_PTE_VALID_MASK) == 0u64
        && (((flags & M40_GMMU_PTE_WRITABLE) == 0u64) || ((flags & M40_GMMU_PTE_PRESENT) != 0u64))
}

pub open spec fn vram_disjoint_spec(a_base: u64, a_size: u64, b_base: u64, b_size: u64) -> bool {
    a_base + a_size <= b_base || b_base + b_size <= a_base
}

pub open spec fn mdev_attach_strict_ok(
    base_class: u64,
    is_audio: bool,
    is_rpool: bool,
    is_boot: bool,
    already_attached: bool,
    flr_completed: bool,
) -> bool {
    !is_rpool
        && !is_boot
        && !already_attached
        && flr_completed
        && base_class != M40_PCI_CLASS_MASS_STORAGE
        && (base_class == M40_PCI_CLASS_DISPLAY || is_audio)
}

pub proof fn lemma_m40_rpc_blocks_privileged(func_id: u64)
    requires
        func_id >= 4096 && func_id <= 24575,
    ensures
        !rpc_allowed_spec(func_id),
{
}

pub proof fn lemma_m40_gmmu_writable_requires_present(flags: u64, slice_allocated: bool)
    requires
        gmmu_pte_strict_ok(flags, slice_allocated),
        (flags & M40_GMMU_PTE_WRITABLE) != 0u64,
    ensures
        slice_allocated,
        (flags & M40_GMMU_PTE_PRESENT) != 0u64,
{
}

pub proof fn lemma_m40_vram_profiles_pack_24g()
    ensures
        6 * M40_VRAM_4G_BYTES == 25769803776,
        M40_VRAM_8G_BYTES + M40_VRAM_12G_BYTES <= 25769803776,
        vram_disjoint_spec(0, M40_VRAM_8G_BYTES, M40_VRAM_8G_BYTES, M40_VRAM_12G_BYTES),
{
}

pub proof fn lemma_m40_mdev_flr_and_class_enforced(
    base_class: u64,
    is_audio: bool,
    is_rpool: bool,
    is_boot: bool,
    already_attached: bool,
    flr_completed: bool,
)
    requires
        mdev_attach_strict_ok(base_class, is_audio, is_rpool, is_boot, already_attached, flr_completed),
    ensures
        flr_completed,
        !already_attached,
        !is_rpool && !is_boot,
        base_class == M40_PCI_CLASS_DISPLAY || is_audio,
{
}

pub proof fn lemma_m40_latch_fault_absorbing(raw: u64)
    ensures
        ((raw | M40_FAULT_BIT) & M40_FAULT_BIT) != 0,
        (raw | M40_FAULT_BIT) >> M40_EPOCH_SHIFT == raw >> M40_EPOCH_SHIFT,
{
    assert(((raw | 1u64) & 1u64) == 1u64) by (bit_vector);
    assert((raw | 1u64) >> 1u64 == raw >> 1u64) by (bit_vector);
}

pub proof fn lemma_m40_constants_consistent()
    ensures
        M40_RPC_MAGIC == 1447514960,
        M40_RPC_VERSION == 1,
        M40_RPC_HEADER_BYTES == 24,
        M40_RPC_MAX_PAYLOAD_BYTES == 65536,
        M40_BAR0_READONLY_END < M40_BAR0_MAX_OFFSET,
        M40_PCI_VENDOR_SAMSUNG == 5197,
        M40_PCI_DEV_NVME_PRIMARY == 43018,
        M40_PCI_DEV_NVME_SECONDARY == 43020,
        M40_PCI_VENDOR_NVIDIA == 4318,
        M40_PCI_DEV_RTX4090_GPU == 9860,
        M40_PCI_DEV_RTX4090_AUDIO == 8890,
        M40_MAX_EPOCH == 9223372036854775807,
{
}

} // verus!

fn main() {}
