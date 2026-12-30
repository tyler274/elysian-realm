// Standalone Verus specification for Wave 98 Track 98F (DAB-1721 / DAB-1213).
// Models M39 Purple-Team security invariants across 98A-98E.

#[allow(unused_imports)]
use vstd::prelude::*;

verus! {

pub spec const M39_MAX_VEH_NESTED_DEPTH: u64 = 16;
pub spec const M39_VEH_USER_RFLAGS_MASK: u64 = 3285;
pub spec const M39_USER_VA_LIMIT_48: u64 = 140737488355328;
pub spec const M39_KERNEL_VA_BASE_48: u64 = 18446603336221196288;
pub spec const M39_TEB_ALIGN: u64 = 16;
pub spec const M39_MAX_PLACEHOLDER_REGIONS: u64 = 512;
pub spec const M39_MAX_WRITE_WATCH_PAGES: u64 = 4096;
pub spec const M39_MAX_PLACEHOLDER_BYTES: u64 = 68719476736;
pub spec const M39_DIRECTSTORAGE_MAX_QUEUE: u64 = 256;
pub spec const M39_DIRECTSTORAGE_DMA_ALIGN: u64 = 4096;
pub spec const M39_DUALSENSE_INPUT_BYTES: u64 = 64;
pub spec const M39_DUALSENSE_OUTPUT_BYTES: u64 = 48;
pub spec const M39_DUALSENSE_MAX_QUEUE: u64 = 64;
pub spec const M39_DUALSENSE_MAX_TRIGGER_MODE: u64 = 6;
pub spec const M39_IOCP_MAX_ENTRIES: u64 = 1024;
pub spec const M39_IOCP_MAX_CONCURRENCY: u64 = 256;
pub spec const M39_SRWLOCK_MAX_SPIN_ITERS: u64 = 64;
pub spec const M39_VRR_MIN_PERIOD_NS: u64 = 1000000;
pub spec const M39_VRR_MAX_PERIOD_NS: u64 = 41666667;
pub spec const M39_HDR10_MAX_NITS: u64 = 10000;
pub spec const M39_FAULT_BIT: u64 = 1;
pub spec const M39_EPOCH_SHIFT: u64 = 1;
pub spec const M39_MAX_EPOCH: u64 = 9223372036854775807;

pub open spec fn veh_restore_strict_ok(ip: u64, sp: u64, flags: u64, depth: u64) -> bool {
    depth < M39_MAX_VEH_NESTED_DEPTH
        && ip > 0 && ip < M39_USER_VA_LIMIT_48
        && sp > 0 && sp < M39_USER_VA_LIMIT_48
        && (sp & 15u64) == 0u64
        && (flags & !(M39_VEH_USER_RFLAGS_MASK | 2u64)) == 0u64
}

pub open spec fn dual_gs_isolated(fs_base: u64, gs_base: u64, kgs: u64) -> bool {
    fs_base > 0 && gs_base > 0
        && fs_base < M39_USER_VA_LIMIT_48
        && gs_base < M39_USER_VA_LIMIT_48
        && fs_base != gs_base
        && kgs >= M39_KERNEL_VA_BASE_48
        && gs_base != kgs
}

pub open spec fn p2p_allowed(iommu_ok: bool, mass_storage: bool, boot_disk: bool) -> bool {
    iommu_ok && !mass_storage && !boot_disk
}

pub open spec fn zero_gpl_clean(elysia_hits: u64, realm_hits: u64) -> bool {
    elysia_hits == 0 && realm_hits == 0
}

pub proof fn lemma_m39_veh_no_kernel_va_or_priv_bits(ip: u64, sp: u64, flags: u64, depth: u64)
    requires
        veh_restore_strict_ok(ip, sp, flags, depth),
    ensures
        ip < M39_USER_VA_LIMIT_48,
        sp < M39_USER_VA_LIMIT_48,
        depth < 16,
        (flags & !3287u64) == 0u64,
{
    assert((3285u64 | 2u64) == 3287u64) by (bit_vector);
}

pub proof fn lemma_m39_dual_gs_never_aliases(fs_base: u64, gs_base: u64, kgs: u64)
    requires
        dual_gs_isolated(fs_base, gs_base, kgs),
    ensures
        fs_base != gs_base,
        gs_base < kgs,
{
}

pub proof fn lemma_m39_p2p_blocks_host_storage(iommu_ok: bool, mass_storage: bool, boot_disk: bool)
    requires
        p2p_allowed(iommu_ok, mass_storage, boot_disk),
    ensures
        iommu_ok && !mass_storage && !boot_disk,
{
}

pub proof fn lemma_m39_latch_fault_absorbing(raw: u64)
    ensures
        ((raw | M39_FAULT_BIT) & M39_FAULT_BIT) != 0,
        (raw | M39_FAULT_BIT) >> M39_EPOCH_SHIFT == raw >> M39_EPOCH_SHIFT,
{
    assert(((raw | 1u64) & 1u64) == 1u64) by (bit_vector);
    assert((raw | 1u64) >> 1u64 == raw >> 1u64) by (bit_vector);
}

pub proof fn lemma_m39_license_and_bounds_clean(elysia_hits: u64, realm_hits: u64)
    requires
        zero_gpl_clean(elysia_hits, realm_hits),
    ensures
        elysia_hits + realm_hits == 0,
        M39_DUALSENSE_INPUT_BYTES == 64,
        M39_DUALSENSE_OUTPUT_BYTES == 48,
        M39_DUALSENSE_MAX_TRIGGER_MODE == 6,
        M39_MAX_PLACEHOLDER_REGIONS == 512,
        M39_MAX_WRITE_WATCH_PAGES == 4096,
        M39_DIRECTSTORAGE_MAX_QUEUE == 256,
        M39_IOCP_MAX_ENTRIES == 1024,
        M39_VRR_MIN_PERIOD_NS < M39_VRR_MAX_PERIOD_NS,
        M39_HDR10_MAX_NITS == 10000,
{
}

} // verus!

fn main() {}
