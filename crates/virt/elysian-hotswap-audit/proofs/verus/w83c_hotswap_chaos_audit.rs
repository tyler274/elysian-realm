use vstd::prelude::*;

verus! {

pub const MAX_HOTPLUG_IRQ_STORM_RATE: u32 = 10_000;
pub const MIN_ONLINE_CPUS: u32 = 1;
pub const LATCH_DMA_ACTIVE: u8 = 0x01;
pub const LATCH_QUIESCING: u8 = 0x02;
pub const LATCH_IOMMU_REVOKED: u8 = 0x04;
pub const LATCH_POISONED: u8 = 0x80;
pub const MMIO_POISON_32: u32 = 0xFFFF_FFFF;
pub const MMIO_POISON_64: u64 = 0xFFFF_FFFF_FFFF_FFFF;

pub open spec fn spec_dma_reuse_allowed(
    device_present: bool,
    dma_inflight: bool,
    iommu_unmapped: bool,
    iotlb_flushed: bool,
) -> bool {
    !dma_inflight && (device_present || (iommu_unmapped && iotlb_flushed))
}

pub open spec fn spec_state_allows_dma_reuse(bits: u8) -> bool {
    if (bits & LATCH_DMA_ACTIVE) != 0 {
        false
    } else if (bits & (LATCH_QUIESCING | LATCH_POISONED)) != 0 {
        (bits & LATCH_IOMMU_REVOKED) != 0
    } else {
        true
    }
}

pub open spec fn spec_mmio_u32_valid(val: u32) -> bool {
    val != MMIO_POISON_32
}

pub open spec fn spec_mmio_u64_valid(val: u64) -> bool {
    val != MMIO_POISON_64
}

pub open spec fn spec_irq_storm_allowed(irqs: u32, max_irqs: u32, masked: bool) -> bool {
    let cap = if max_irqs == 0 || max_irqs > MAX_HOTPLUG_IRQ_STORM_RATE {
        MAX_HOTPLUG_IRQ_STORM_RATE
    } else {
        max_irqs
    };
    masked || irqs <= cap
}

pub open spec fn spec_cpu_offline_allowed(
    online_cpus: u32,
    ipi_pending: bool,
    rcu_gp_active: bool,
    rq_drained: bool,
) -> bool {
    online_cpus > MIN_ONLINE_CPUS && !ipi_pending && !rcu_gp_active && rq_drained
}

pub open spec fn spec_uutils_fallback_allowed(
    is_nix_store: bool,
    is_symlink: bool,
    allow_gnu_fallback: bool,
) -> bool {
    allow_gnu_fallback && !is_symlink && is_nix_store
}

pub proof fn dma_reuse_blocks_active_dma(
    device_present: bool,
    iommu_unmapped: bool,
    iotlb_flushed: bool,
)
    ensures
        !spec_dma_reuse_allowed(device_present, true, iommu_unmapped, iotlb_flushed),
{
}

pub proof fn dma_reuse_after_pull_requires_unmap_and_flush(
    iommu_unmapped: bool,
    iotlb_flushed: bool,
)
    requires
        !iommu_unmapped || !iotlb_flushed,
    ensures
        !spec_dma_reuse_allowed(false, false, iommu_unmapped, iotlb_flushed),
{
}

pub proof fn dma_reuse_allowed_when_drained_and_revoked()
    ensures
        spec_dma_reuse_allowed(false, false, true, true),
{
}

pub proof fn latch_dma_active_blocks_reuse(bits: u8)
    requires
        (bits & LATCH_DMA_ACTIVE) != 0,
    ensures
        !spec_state_allows_dma_reuse(bits),
{
}

pub proof fn latch_poison_without_revoke_blocks_reuse(bits: u8)
    requires
        (bits & LATCH_POISONED) != 0,
        (bits & LATCH_IOMMU_REVOKED) == 0,
    ensures
        !spec_state_allows_dma_reuse(bits),
{
    assert((bits & (LATCH_QUIESCING | LATCH_POISONED)) != 0) by (bit_vector)
        requires
            (bits & LATCH_POISONED) != 0;
}

pub proof fn latch_poison_absorbing_under_or(bits: u8)
    requires
        (bits & LATCH_POISONED) != 0,
    ensures
        ((bits | LATCH_QUIESCING) & LATCH_POISONED) != 0,
        ((bits | LATCH_IOMMU_REVOKED) & LATCH_POISONED) != 0,
{
    assert(((bits | LATCH_QUIESCING) & LATCH_POISONED) != 0) by (bit_vector)
        requires
            (bits & LATCH_POISONED) != 0;
    assert(((bits | LATCH_IOMMU_REVOKED) & LATCH_POISONED) != 0) by (bit_vector)
        requires
            (bits & LATCH_POISONED) != 0;
}

pub proof fn mmio_poison_32_rejected()
    ensures
        !spec_mmio_u32_valid(MMIO_POISON_32),
{
}

pub proof fn mmio_poison_64_rejected()
    ensures
        !spec_mmio_u64_valid(MMIO_POISON_64),
{
}

pub proof fn irq_storm_unmasked_rejected(irqs: u32, max_irqs: u32)
    requires
        irqs > MAX_HOTPLUG_IRQ_STORM_RATE,
    ensures
        !spec_irq_storm_allowed(irqs, max_irqs, false),
{
}

pub proof fn irq_storm_masked_permitted(irqs: u32, max_irqs: u32)
    ensures
        spec_irq_storm_allowed(irqs, max_irqs, true),
{
}

pub proof fn cpu_offline_protects_last_cpu(
    ipi_pending: bool,
    rcu_gp_active: bool,
    rq_drained: bool,
)
    ensures
        !spec_cpu_offline_allowed(MIN_ONLINE_CPUS, ipi_pending, rcu_gp_active, rq_drained),
{
}

pub proof fn cpu_offline_requires_quiesce(online_cpus: u32, ipi: bool, rcu: bool, rq: bool)
    requires
        ipi || rcu || !rq,
    ensures
        !spec_cpu_offline_allowed(online_cpus, ipi, rcu, rq),
{
}

pub proof fn uutils_fallback_requires_store_no_symlink_and_enabled(
    is_nix_store: bool,
    is_symlink: bool,
    allow_gnu_fallback: bool,
)
    requires
        !allow_gnu_fallback || is_symlink || !is_nix_store,
    ensures
        !spec_uutils_fallback_allowed(is_nix_store, is_symlink, allow_gnu_fallback),
{
}

} // verus!

fn main() {}
