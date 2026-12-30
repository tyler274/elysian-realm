// Unbounded Verus invariants for `elysian-hw-profiles` (`DAB-718`).
// Zero `assume`, zero `admit`, zero `unsafe`.

use vstd::prelude::*;

verus! {

pub const MAX_LOGICAL_CORES: u16 = 256;
pub const MIN_DMA_BITS: u8 = 32;
pub const MAX_DMA_BITS: u8 = 57;
pub const MIN_TJ_MAX_C: u8 = 65;
pub const MAX_TJ_MAX_C: u8 = 115;

pub open spec fn valid_power_envelope(idle_w: u16, balanced_w: u16, perf_w: u16, tj_max_c: u8) -> bool {
    idle_w > 0
        && idle_w < balanced_w
        && balanced_w <= perf_w
        && tj_max_c >= MIN_TJ_MAX_C
        && tj_max_c <= MAX_TJ_MAX_C
}

pub open spec fn valid_dma_pair(device_bits: u8, platform_bits: u8) -> bool {
    MIN_DMA_BITS <= platform_bits
        && platform_bits <= MAX_DMA_BITS
        && MIN_DMA_BITS <= device_bits
        && device_bits <= platform_bits
}

pub open spec fn valid_cluster_threads(tpc: u8) -> bool {
    tpc == 1 || tpc == 2
}

pub open spec fn valid_two_cluster_sum(c0: u8, t0: u8, c1: u8, t1: u8, declared: u16) -> bool {
    c0 > 0 && c1 > 0
        && valid_cluster_threads(t0)
        && valid_cluster_threads(t1)
        && (c0 as int) * (t0 as int) + (c1 as int) * (t1 as int) == (declared as int)
        && declared <= MAX_LOGICAL_CORES
}

pub proof fn proof_power_envelope_strict_order(idle_w: u16, balanced_w: u16, perf_w: u16, tj_max_c: u8)
    requires
        valid_power_envelope(idle_w, balanced_w, perf_w, tj_max_c),
    ensures
        idle_w < perf_w,
        1 <= idle_w,
        MIN_TJ_MAX_C <= tj_max_c && tj_max_c <= MAX_TJ_MAX_C,
{
}

pub proof fn proof_dma_pair_bounded(device_bits: u8, platform_bits: u8)
    requires
        valid_dma_pair(device_bits, platform_bits),
    ensures
        MIN_DMA_BITS <= device_bits && device_bits <= MAX_DMA_BITS,
        device_bits <= platform_bits,
{
}

pub proof fn proof_two_cluster_sum_no_overflow(c0: u8, t0: u8, c1: u8, t1: u8, declared: u16)
    requires
        valid_two_cluster_sum(c0, t0, c1, t1, declared),
    ensures
        (c0 as int) * (t0 as int) <= (MAX_LOGICAL_CORES as int),
        (c1 as int) * (t1 as int) <= (MAX_LOGICAL_CORES as int),
        declared >= 2,
{
}

pub proof fn proof_canonical_machines_satisfy_invariants()
    ensures
        valid_two_cluster_sum(8, 2, 8, 2, 32),
        valid_power_envelope(45, 170, 230, 95),
        valid_dma_pair(48, 48),
        valid_power_envelope(12, 55, 157, 100),
        valid_dma_pair(46, 46),
        valid_two_cluster_sum(8, 1, 4, 1, 12),
        valid_power_envelope(4, 23, 45, 95),
        valid_dma_pair(40, 40),
{
}

pub fn main() {}

} // verus!
