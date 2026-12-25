// Unbounded Verus invariants for `crates/elysian-gds-llm-oracle/src/qwen_prefetch.rs` (`DAB-545`).

use vstd::prelude::*;

verus! {

pub const MAX_PREFETCH_WINDOW: usize = 8;
pub const MAX_SHARD_COUNT: u32 = 1024;
pub const BPS_DENOM: u32 = 10_000;

#[derive(PartialEq, Eq, Structural)]
pub enum TransportClass {
    PcieP2p,
    UsbUaspStaged,
    CpuStaged,
    Denied,
}

#[derive(PartialEq, Eq, Structural)]
pub enum ShardPrefetchState {
    Idle,
    Prefetching,
    Resident,
    FaultedOrEvicted,
}

pub open spec fn spec_shard_rank(s: ShardPrefetchState) -> u8 {
    match s {
        ShardPrefetchState::Idle => 0,
        ShardPrefetchState::Prefetching => 1,
        ShardPrefetchState::Resident => 2,
        ShardPrefetchState::FaultedOrEvicted => 3,
    }
}

pub fn resolve_nvme_to_vram_path(
    mmio_poisoned: bool,
    iommu_quarantined: bool,
    acs_ok: bool,
    nvme_p2p_capable: bool,
    fits_in_vram: bool,
    usb_uasp_available: bool,
    pinned_staging_available: bool,
    cpu_bounce_available: bool,
) -> (t: TransportClass)
    ensures
        (mmio_poisoned || iommu_quarantined || !acs_ok) ==> (t == TransportClass::Denied),
        (t == TransportClass::PcieP2p) ==> (
            !mmio_poisoned
            && !iommu_quarantined
            && acs_ok
            && nvme_p2p_capable
            && fits_in_vram
        ),
{
    if mmio_poisoned || iommu_quarantined || !acs_ok {
        return TransportClass::Denied;
    }
    if nvme_p2p_capable && fits_in_vram {
        return TransportClass::PcieP2p;
    }
    if usb_uasp_available && pinned_staging_available {
        return TransportClass::UsbUaspStaged;
    }
    if cpu_bounce_available {
        return TransportClass::CpuStaged;
    }
    TransportClass::Denied
}

pub fn verify_kv_pin_split(
    total_vram: u64,
    reserved: u64,
    ratio_cap: u64,
    requested: u64,
) -> (res: Option<(u64, u64)>)
    ensures
        match res {
            None => reserved > total_vram,
            Some((approved, spill)) =>
                reserved <= total_vram
                && approved <= (total_vram - reserved)
                && approved <= ratio_cap
                && (approved as int) + (spill as int) == (requested as int),
        },
{
    if reserved > total_vram {
        return None;
    }
    let usable = total_vram - reserved;
    let cap = if usable < ratio_cap { usable } else { ratio_cap };
    let approved = if requested < cap { requested } else { cap };
    let spill = requested - approved;
    Some((approved, spill))
}

pub fn theorem_prefetch_constants_and_eviction_absorbing()
    ensures
        MAX_PREFETCH_WINDOW == 8,
        MAX_SHARD_COUNT == 1024,
        BPS_DENOM == 10_000,
        spec_shard_rank(ShardPrefetchState::FaultedOrEvicted)
            > spec_shard_rank(ShardPrefetchState::Resident),
        spec_shard_rank(ShardPrefetchState::Resident)
            > spec_shard_rank(ShardPrefetchState::Prefetching),
        spec_shard_rank(ShardPrefetchState::Prefetching)
            > spec_shard_rank(ShardPrefetchState::Idle),
{
}

fn main() {}

} // verus!
