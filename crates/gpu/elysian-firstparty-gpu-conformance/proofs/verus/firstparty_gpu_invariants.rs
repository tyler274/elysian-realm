//! Verus formal invariants for Wave 63 Track 63E (`DAB-1086`, `DAB-1081`):
//! - Fail-closed `CC-BY-NC-4.0` commercial gating (`OmniVoice`).
//! - VRAM peak ceiling and latency budget enforcement.
//! - Zero-leak byte and allocation-count balance invariants.
//! - Packed 64-bit run-ledger bijection and absorbing seal latch.

use vstd::prelude::*;

verus! {

pub const WORKLOAD_COUNT: usize = 9;
pub const REPORT_SCHEMA_VERSION: u32 = 1;
pub const MAX_LEDGER_COUNT: u32 = 0x7fff_ffff;

/// `mode`: `0` = `NonCommercial`, `1` = `Commercial`.
/// `class`: `0` = `Permissive`, `1` = `CcByNc40`.
pub open spec fn spec_license_allowed(mode: u8, class: u8, has_attribution: bool) -> bool {
    if class == 0 {
        true
    } else if mode == 1 {
        false
    } else {
        has_attribution
    }
}

pub proof fn lemma_commercial_blocks_cc_by_nc(has_attribution: bool)
    ensures
        !spec_license_allowed(1, 1, has_attribution),
        spec_license_allowed(0, 1, has_attribution) <==> has_attribution,
        spec_license_allowed(1, 0, has_attribution),
        spec_license_allowed(0, 0, has_attribution),
{
}

pub open spec fn spec_workload_passes(
    mode: u8,
    class: u8,
    has_attribution: bool,
    peak_vram: u64,
    budget_vram: u64,
    latency_ms: u32,
    budget_latency_ms: u32,
    alloc_bytes: u64,
    freed_bytes: u64,
    alloc_count: u64,
    free_count: u64,
) -> bool {
    spec_license_allowed(mode, class, has_attribution)
        && peak_vram <= budget_vram
        && latency_ms <= budget_latency_ms
        && alloc_bytes == freed_bytes
        && alloc_count == free_count
}

pub proof fn lemma_workload_pass_guarantees_invariants(
    mode: u8,
    class: u8,
    has_attribution: bool,
    peak_vram: u64,
    budget_vram: u64,
    latency_ms: u32,
    budget_latency_ms: u32,
    alloc_bytes: u64,
    freed_bytes: u64,
    alloc_count: u64,
    free_count: u64,
)
    ensures
        spec_workload_passes(
            mode, class, has_attribution,
            peak_vram, budget_vram,
            latency_ms, budget_latency_ms,
            alloc_bytes, freed_bytes,
            alloc_count, free_count,
        ) ==> (
            !(mode == 1 && class == 1)
            && peak_vram <= budget_vram
            && latency_ms <= budget_latency_ms
            && alloc_bytes == freed_bytes
            && alloc_count == free_count
        ),
        peak_vram > budget_vram ==> !spec_workload_passes(
            mode, class, has_attribution,
            peak_vram, budget_vram,
            latency_ms, budget_latency_ms,
            alloc_bytes, freed_bytes,
            alloc_count, free_count,
        ),
        latency_ms > budget_latency_ms ==> !spec_workload_passes(
            mode, class, has_attribution,
            peak_vram, budget_vram,
            latency_ms, budget_latency_ms,
            alloc_bytes, freed_bytes,
            alloc_count, free_count,
        ),
        alloc_bytes != freed_bytes ==> !spec_workload_passes(
            mode, class, has_attribution,
            peak_vram, budget_vram,
            latency_ms, budget_latency_ms,
            alloc_bytes, freed_bytes,
            alloc_count, free_count,
        ),
        alloc_count != free_count ==> !spec_workload_passes(
            mode, class, has_attribution,
            peak_vram, budget_vram,
            latency_ms, budget_latency_ms,
            alloc_bytes, freed_bytes,
            alloc_count, free_count,
        ),
{
}

pub open spec fn spec_pack_ledger(passed: u32, failed: u32, sealed: bool) -> u64 {
    let seal: u64 = if sealed { 0x8000_0000_0000_0000u64 } else { 0u64 };
    seal | (((failed & 0x7fff_ffffu32) as u64) << 31) | ((passed & 0x7fff_ffffu32) as u64)
}

pub proof fn lemma_ledger_pack_unpack_round_trip(passed: u32, failed: u32, sealed: bool)
    requires
        passed <= MAX_LEDGER_COUNT,
        failed <= MAX_LEDGER_COUNT,
    ensures
        (spec_pack_ledger(passed, failed, sealed) & 0x7fff_ffffu64) as u32 == passed,
        ((spec_pack_ledger(passed, failed, sealed) >> 31) & 0x7fff_ffffu64) as u32 == failed,
        ((spec_pack_ledger(passed, failed, sealed) & 0x8000_0000_0000_0000u64) != 0) == sealed,
{
    let w = spec_pack_ledger(passed, failed, sealed);
    let seal: u64 = if sealed { 0x8000_0000_0000_0000u64 } else { 0u64 };
    let p64: u64 = (passed & 0x7fff_ffffu32) as u64;
    let f64: u64 = (failed & 0x7fff_ffffu32) as u64;
    assert((passed & 0x7fff_ffffu32) == passed) by (bit_vector)
        requires passed <= 0x7fff_ffffu32;
    assert((failed & 0x7fff_ffffu32) == failed) by (bit_vector)
        requires failed <= 0x7fff_ffffu32;
    assert(((seal | (f64 << 31) | p64) & 0x7fff_ffffu64) == p64) by (bit_vector)
        requires
            p64 <= 0x7fff_ffffu64,
            f64 <= 0x7fff_ffffu64,
            seal == 0u64 || seal == 0x8000_0000_0000_0000u64;
    assert((((seal | (f64 << 31) | p64) >> 31) & 0x7fff_ffffu64) == f64) by (bit_vector)
        requires
            p64 <= 0x7fff_ffffu64,
            f64 <= 0x7fff_ffffu64,
            seal == 0u64 || seal == 0x8000_0000_0000_0000u64;
    assert((((seal | (f64 << 31) | p64) & 0x8000_0000_0000_0000u64) != 0) == sealed) by (bit_vector)
        requires
            p64 <= 0x7fff_ffffu64,
            f64 <= 0x7fff_ffffu64,
            seal == (if sealed { 0x8000_0000_0000_0000u64 } else { 0u64 });
    let _ = w;
}

pub open spec fn spec_ledger_seal_absorbing(prev_sealed: bool, seal_op: bool) -> bool {
    prev_sealed || seal_op
}

pub proof fn lemma_ledger_seal_absorbing(prev_sealed: bool, op1: bool, op2: bool)
    ensures
        prev_sealed ==> spec_ledger_seal_absorbing(prev_sealed, op1),
        prev_sealed ==> spec_ledger_seal_absorbing(spec_ledger_seal_absorbing(prev_sealed, op1), op2),
{
}

} // verus!

fn main() {}
