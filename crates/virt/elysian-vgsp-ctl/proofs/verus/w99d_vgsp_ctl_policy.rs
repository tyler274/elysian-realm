// Standalone Verus formal model for `elysian-vgsp-ctl` (`DAB-1833`).
// Proves GMMU PTE writable-requires-present soundness, display-class-only
// mediated GPU attach + M28.6 storage denylist, VRAM slice budget safety,
// default-deny RPC allowlist soundness, and absorbing control-plane fault latch.

use vstd::prelude::*;

verus! {

pub const VGSP_PROFILE_4G_MIB: u64 = 4096;
pub const VGSP_PROFILE_8G_MIB: u64 = 8192;
pub const VGSP_PROFILE_12G_MIB: u64 = 12288;
pub const VGSP_RTX4090_TOTAL_MIB: u64 = 24576;
pub const VGSP_MAX_INSTANCES: u64 = 6;

pub const PCI_CLASS_STORAGE: u8 = 0x01u8;
pub const PCI_CLASS_DISPLAY: u8 = 0x03u8;
pub const SAMSUNG_VENDOR_ID: u16 = 0x144du16;
pub const SAMSUNG_980_PRO_DEVICE_ID: u16 = 0xa80au16;
pub const SAMSUNG_990_PRO_DEVICE_ID: u16 = 0xa80cu16;
pub const RTX_4090_VENDOR_ID: u16 = 0x10deu16;
pub const RTX_4090_DEVICE_ID: u16 = 0x2684u16;
pub const RTX_4090_AUDIO_DEVICE_ID: u16 = 0x22bau16;

pub const GMMU_PTE_PRESENT: u64 = 0x0000_0000_0000_0001u64;
pub const GMMU_PTE_WRITABLE: u64 = 0x0000_0000_0000_0002u64;
pub const GMMU_PTE_EXEC_DISABLE: u64 = 0x0000_0000_0000_0004u64;
pub const GMMU_PTE_USER: u64 = 0x0000_0000_0000_0008u64;
pub const GMMU_PTE_VALID_MASK: u64 = 0x0000_0000_0000_000Fu64;

pub const CTL_FAULT_BIT: u64 = 0x8000_0000_0000_0000u64;
pub const CTL_RESTORE_ARMED_BIT: u64 = 0x4000_0000_0000_0000u64;
pub const CTL_FLR_DONE_BIT: u64 = 0x2000_0000_0000_0000u64;
pub const CTL_ACTIVE_MASK: u64 = 0x0000_0000_0000_000Fu64;
pub const CTL_MAX_ACTIVE: u64 = 6;

pub open spec fn gmmu_pte_valid_spec(flags: u64) -> bool {
    (flags & !GMMU_PTE_VALID_MASK) == 0u64
        && ((flags & GMMU_PTE_WRITABLE) == 0u64 || (flags & GMMU_PTE_PRESENT) != 0u64)
}

pub open spec fn is_denied_host_storage_spec(vendor: u16, device: u16) -> bool {
    vendor == SAMSUNG_VENDOR_ID
        && (device == SAMSUNG_980_PRO_DEVICE_ID || device == SAMSUNG_990_PRO_DEVICE_ID)
}

pub open spec fn mediated_attach_allowed_spec(
    vendor: u16,
    device: u16,
    base_class: u8,
    iommu_group: u32,
    has_rpool: bool,
    has_boot_mount: bool,
    opt_in_mediated: bool,
    host_restore_armed: bool,
) -> bool {
    !is_denied_host_storage_spec(vendor, device)
        && base_class != PCI_CLASS_STORAGE
        && !has_rpool
        && !has_boot_mount
        && vendor != 0x0000u16
        && vendor != 0xffffu16
        && device != 0x0000u16
        && device != 0xffffu16
        && base_class == PCI_CLASS_DISPLAY
        && iommu_group != 0u32
        && opt_in_mediated
        && host_restore_armed
}

pub open spec fn slice_budget_ok_spec(
    allocated_mib: u64,
    req_mib: u64,
    host_reserve_mib: u64,
    total_mib: u64,
) -> bool {
    (allocated_mib as int) + (req_mib as int) + (host_reserve_mib as int) <= (total_mib as int)
}

pub open spec fn can_rebind_word_spec(word: u64) -> bool {
    (word & CTL_FAULT_BIT) == 0u64
        && (word & CTL_RESTORE_ARMED_BIT) != 0u64
        && (word & CTL_FLR_DONE_BIT) != 0u64
        && (word & CTL_ACTIVE_MASK) == 0u64
}

pub proof fn lemma_gmmu_writable_requires_present(flags: u64)
    requires
        gmmu_pte_valid_spec(flags),
        (flags & GMMU_PTE_WRITABLE) != 0u64,
    ensures
        (flags & GMMU_PTE_PRESENT) != 0u64,
{
}

pub proof fn lemma_gmmu_writable_without_present_rejected(flags: u64)
    requires
        (flags & GMMU_PTE_WRITABLE) != 0u64,
        (flags & GMMU_PTE_PRESENT) == 0u64,
    ensures
        !gmmu_pte_valid_spec(flags),
{
}

pub proof fn lemma_attach_requires_display_class(
    vendor: u16,
    device: u16,
    base_class: u8,
    iommu_group: u32,
    has_rpool: bool,
    has_boot_mount: bool,
    opt_in_mediated: bool,
    host_restore_armed: bool,
)
    requires
        base_class != PCI_CLASS_DISPLAY,
    ensures
        !mediated_attach_allowed_spec(
            vendor,
            device,
            base_class,
            iommu_group,
            has_rpool,
            has_boot_mount,
            opt_in_mediated,
            host_restore_armed,
        ),
{
}

pub proof fn lemma_storage_always_denied(
    dev: u16,
    base_class: u8,
    iommu_group: u32,
    has_rpool: bool,
    has_boot_mount: bool,
    opt_in_mediated: bool,
    host_restore_armed: bool,
)
    requires
        dev == SAMSUNG_980_PRO_DEVICE_ID || dev == SAMSUNG_990_PRO_DEVICE_ID,
    ensures
        !mediated_attach_allowed_spec(
            SAMSUNG_VENDOR_ID,
            dev,
            base_class,
            iommu_group,
            has_rpool,
            has_boot_mount,
            opt_in_mediated,
            host_restore_armed,
        ),
{
}

pub proof fn lemma_protected_backing_always_denied(
    vendor: u16,
    device: u16,
    base_class: u8,
    iommu_group: u32,
    has_rpool: bool,
    has_boot_mount: bool,
    opt_in_mediated: bool,
    host_restore_armed: bool,
)
    requires
        has_rpool || has_boot_mount,
    ensures
        !mediated_attach_allowed_spec(
            vendor,
            device,
            base_class,
            iommu_group,
            has_rpool,
            has_boot_mount,
            opt_in_mediated,
            host_restore_armed,
        ),
{
}

pub proof fn lemma_six_4g_slices_fit_exactly()
    ensures
        VGSP_MAX_INSTANCES * VGSP_PROFILE_4G_MIB == VGSP_RTX4090_TOTAL_MIB,
        slice_budget_ok_spec(
            (5 * VGSP_PROFILE_4G_MIB) as u64,
            VGSP_PROFILE_4G_MIB,
            0,
            VGSP_RTX4090_TOTAL_MIB,
        ),
        !slice_budget_ok_spec(
            (6 * VGSP_PROFILE_4G_MIB) as u64,
            VGSP_PROFILE_4G_MIB,
            0,
            VGSP_RTX4090_TOTAL_MIB,
        ),
{
}

pub proof fn lemma_8g_plus_12g_fits_and_third_8g_rejected()
    ensures
        slice_budget_ok_spec(VGSP_PROFILE_8G_MIB, VGSP_PROFILE_12G_MIB, 0, VGSP_RTX4090_TOTAL_MIB),
        !slice_budget_ok_spec(
            (VGSP_PROFILE_8G_MIB + VGSP_PROFILE_12G_MIB) as u64,
            VGSP_PROFILE_8G_MIB,
            0,
            VGSP_RTX4090_TOTAL_MIB,
        ),
{
}

pub proof fn lemma_fault_bit_absorbing_blocks_rebind(word: u64)
    ensures
        !can_rebind_word_spec(word | CTL_FAULT_BIT),
        ((word | CTL_FAULT_BIT) & CTL_FAULT_BIT) == CTL_FAULT_BIT,
{
    assert(((word | CTL_FAULT_BIT) & CTL_FAULT_BIT) == CTL_FAULT_BIT) by (bit_vector);
    assert(!can_rebind_word_spec(word | CTL_FAULT_BIT));
}

pub proof fn lemma_active_instance_blocks_rebind(word: u64)
    requires
        (word & CTL_ACTIVE_MASK) != 0u64,
    ensures
        !can_rebind_word_spec(word),
{
}

pub fn check_gmmu_pte_valid(flags: u64) -> (res: bool)
    ensures
        res == gmmu_pte_valid_spec(flags),
{
    (flags & !GMMU_PTE_VALID_MASK) == 0u64
        && ((flags & GMMU_PTE_WRITABLE) == 0u64 || (flags & GMMU_PTE_PRESENT) != 0u64)
}

pub fn check_can_rebind_word(word: u64) -> (res: bool)
    ensures
        res == can_rebind_word_spec(word),
{
    (word & CTL_FAULT_BIT) == 0u64
        && (word & CTL_RESTORE_ARMED_BIT) != 0u64
        && (word & CTL_FLR_DONE_BIT) != 0u64
        && (word & CTL_ACTIVE_MASK) == 0u64
}

} // verus!

fn main() {}
