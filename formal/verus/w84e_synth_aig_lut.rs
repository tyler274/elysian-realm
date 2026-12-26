use vstd::prelude::*;

verus! {

pub const MIN_LUT_K: usize = 2;
pub const MAX_LUT_K: usize = 6;
pub const DSP48_MAX_A_BITS: u16 = 27;
pub const DSP48_MAX_B_BITS: u16 = 18;
pub const DSP48_MAX_ACC_BITS: u16 = 48;
pub const LUTRAM_MAX_BITS: u64 = 2048;
pub const BRAM18K_MAX_BITS: u64 = 18_432;
pub const BRAM36K_MAX_BITS: u64 = 36_864;
pub const STATS_EQUIV_FAILED_BIT: u64 = 0x8000_0000_0000_0000;

pub open spec fn spec_lit_make(var: u32, compl: bool) -> u32 {
    (var << 1u32) | (if compl { 1u32 } else { 0u32 })
}

pub open spec fn spec_is_valid_lut_k(k: usize) -> bool {
    k >= MIN_LUT_K && k <= MAX_LUT_K
}

pub open spec fn spec_pack_stats(failed: bool, jobs: u32) -> u64 {
    (if failed { STATS_EQUIV_FAILED_BIT } else { 0u64 }) | (jobs as u64)
}

pub proof fn lemma_aig_lit_roundtrip(var: u32, compl: bool)
    requires
        var <= 0x7FFF_FFFFu32,
    ensures
        (spec_lit_make(var, compl) >> 1u32) == var,
        ((spec_lit_make(var, compl) & 1u32) != 0u32) == compl,
{
    let c: u32 = if compl { 1u32 } else { 0u32 };
    assert((((var << 1u32) | c) >> 1u32) == var) by (bit_vector)
        requires
            var <= 0x7FFF_FFFFu32,
            c == 0u32 || c == 1u32;
    assert(((((var << 1u32) | c) & 1u32) != 0u32) == (c == 1u32)) by (bit_vector)
        requires
            var <= 0x7FFF_FFFFu32,
            c == 0u32 || c == 1u32;
}

pub proof fn lemma_aig_lit_not_involution(lit: u32)
    ensures
        ((lit ^ 1u32) ^ 1u32) == lit,
{
    assert(((lit ^ 1u32) ^ 1u32) == lit) by (bit_vector);
}

pub proof fn lemma_aig_and_annihilation(a: bool)
    ensures
        (a && !a) == false,
        (a && false) == false,
        (a && true) == a,
        (a && a) == a,
{
}

pub proof fn lemma_mig_maj3_simplifications(a: bool, b: bool)
    ensures
        ((if a { 1u8 } else { 0u8 }) + (if a { 1u8 } else { 0u8 }) + (if b { 1u8 } else { 0u8 }) >= 2u8) == a,
        ((if a { 1u8 } else { 0u8 }) + (if !a { 1u8 } else { 0u8 }) + (if b { 1u8 } else { 0u8 }) >= 2u8) == b,
{
}

pub proof fn lemma_lut_k_fits_u64_init(k: usize)
    requires
        spec_is_valid_lut_k(k),
    ensures
        (1u64 << (k as u64)) <= 64u64,
{
    assert((1u64 << (k as u64)) <= 64u64) by (bit_vector)
        requires
            k >= 2usize,
            k <= 6usize;
}

pub proof fn lemma_stats_pack_roundtrip(failed: bool, jobs: u32)
    ensures
        ((spec_pack_stats(failed, jobs) & STATS_EQUIV_FAILED_BIT) != 0u64) == failed,
        (spec_pack_stats(failed, jobs) & 0xFFFF_FFFFu64) == (jobs as u64),
{
    let flag: u64 = if failed { STATS_EQUIV_FAILED_BIT } else { 0u64 };
    assert((((flag | (jobs as u64)) & 0x8000_0000_0000_0000u64) != 0u64) == (flag != 0u64)) by (bit_vector)
        requires
            flag == 0u64 || flag == 0x8000_0000_0000_0000u64,
            (jobs as u64) <= 0xFFFF_FFFFu64;
    assert(((flag | (jobs as u64)) & 0xFFFF_FFFFu64) == (jobs as u64)) by (bit_vector)
        requires
            flag == 0u64 || flag == 0x8000_0000_0000_0000u64,
            (jobs as u64) <= 0xFFFF_FFFFu64;
}

pub proof fn lemma_stats_failure_absorbing_on_job_record(word: u64, next_jobs: u32)
    requires
        (word & STATS_EQUIV_FAILED_BIT) != 0u64,
    ensures
        (spec_pack_stats(true, next_jobs) & STATS_EQUIV_FAILED_BIT) != 0u64,
{
    assert(((0x8000_0000_0000_0000u64 | (next_jobs as u64)) & 0x8000_0000_0000_0000u64) != 0u64) by (bit_vector);
}

pub proof fn lemma_bram_thresholds_strictly_ordered()
    ensures
        LUTRAM_MAX_BITS < BRAM18K_MAX_BITS,
        BRAM18K_MAX_BITS < BRAM36K_MAX_BITS,
{
}

pub proof fn lemma_dsp48_bounds_positive()
    ensures
        DSP48_MAX_A_BITS > 0u16,
        DSP48_MAX_B_BITS > 0u16,
        DSP48_MAX_ACC_BITS > 0u16,
{
}

} // verus!

fn main() {}
