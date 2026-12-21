//! AMD Zen 5 PMU and IBS telemetry models using pure integer arithmetic.

/// 48-bit architectural performance monitoring counter mask.
pub const PMU_48BIT_MASK: u64 = (1u64 << 48) - 1;

/// Raw AMD Zen 5 core performance counter snapshot.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Zen5PmuSample {
    /// Core unhalted cycles.
    pub cycles: u64,
    /// Retired instructions.
    pub instructions: u64,
    /// L1 data cache accesses.
    pub l1d_accesses: u64,
    /// L1 data cache misses.
    pub l1d_misses: u64,
    /// Last-level cache accesses.
    pub llc_accesses: u64,
    /// Last-level cache misses.
    pub llc_misses: u64,
    /// Mispredicted retired branches.
    pub branch_misses: u64,
}

/// AMD Zen 5 Instruction-Based Sampling (IBS) op aggregate summary.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct IbsOpSample {
    /// Total IBS op records processed.
    pub total_ops: u64,
    /// Records successfully tagged with completion metadata.
    pub tagged_ops: u64,
    /// Ops served from remote DRAM/CCD memory.
    pub remote_dram_ops: u64,
    /// Ops experiencing a TLB miss.
    pub tlb_miss_ops: u64,
    /// Maximum observed tagged op completion latency in cycles.
    pub max_latency_cycles: u64,
}

/// Integer-derived PMU ratios avoiding floating-point nondeterminism.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DerivedPmuMetrics {
    /// Instructions per cycle multiplied by 1000 (`2450` == `2.450` IPC).
    pub ipc_milli: u64,
    /// L1D miss rate in parts per million.
    pub l1d_miss_ppm: u64,
    /// LLC miss rate in parts per million.
    pub llc_miss_ppm: u64,
    /// Branch misses per kilo-instruction multiplied by 1000.
    pub branch_mpki_milli: u64,
}

/// Computes the wraparound-safe delta between two 48-bit PMU readings.
///
/// Both inputs are masked to [`PMU_48BIT_MASK`], so the result is always
/// strictly `<= PMU_48BIT_MASK` and never panics on counter wraparound.
#[must_use]
pub const fn pmu_counter_delta_48bit(start: u64, end: u64) -> u64 {
    let s = start & PMU_48BIT_MASK;
    let e = end & PMU_48BIT_MASK;
    e.wrapping_sub(s) & PMU_48BIT_MASK
}

const fn ratio_scaled(numer: u64, denom: u64, scale: u64) -> Option<u64> {
    if denom == 0 {
        return None;
    }
    let wide = (numer as u128).saturating_mul(scale as u128) / (denom as u128);
    if wide > u64::MAX as u128 {
        Some(u64::MAX)
    } else {
        Some(wide as u64)
    }
}

/// Computes integer-derived Zen 5 PMU ratios, returning `None` if a required
/// denominator (`cycles`, `instructions`, `l1d_accesses`, or `llc_accesses`) is zero.
#[must_use]
pub const fn compute_pmu_metrics(sample: &Zen5PmuSample) -> Option<DerivedPmuMetrics> {
    let ipc_milli = match ratio_scaled(sample.instructions, sample.cycles, 1_000) {
        Some(v) => v,
        None => return None,
    };
    let l1d_miss_ppm = match ratio_scaled(sample.l1d_misses, sample.l1d_accesses, 1_000_000) {
        Some(v) => v,
        None => return None,
    };
    let llc_miss_ppm = match ratio_scaled(sample.llc_misses, sample.llc_accesses, 1_000_000) {
        Some(v) => v,
        None => return None,
    };
    let branch_mpki_milli = match ratio_scaled(sample.branch_misses, sample.instructions, 1_000_000)
    {
        Some(v) => v,
        None => return None,
    };
    Some(DerivedPmuMetrics {
        ipc_milli,
        l1d_miss_ppm,
        llc_miss_ppm,
        branch_mpki_milli,
    })
}

/// Computes the IBS op tagging rate in parts per million, or `None` when `total_ops == 0`.
#[must_use]
pub const fn ibs_tag_rate_ppm(sample: &IbsOpSample) -> Option<u64> {
    if sample.tagged_ops > sample.total_ops {
        return None;
    }
    ratio_scaled(sample.tagged_ops, sample.total_ops, 1_000_000)
}
