use vstd::prelude::*;

verus! {

// Mirrored constants verified by scripts/check-proof-drift.py via
// formal/proof-manifest.d/w101a-app-corpus-policy.toml (binding = "model-bound").
pub const CORPUS_FAULT_BIT: u64 = 1;
pub const CORPUS_EPOCH_SHIFT: u32 = 1;
pub const MAX_CORPUS_EPOCH: u64 = 9_223_372_036_854_775_807;

pub const APP_CORPUS_SCHEMA_VERSION: u32 = 1;
pub const SHA256_HEX_LEN: usize = 64;
pub const MAX_APP_ID_LEN: usize = 64;
pub const MAX_CORPUS_APPS: usize = 128;
pub const MAX_RSS_MIB: u32 = 32_768;
pub const MAX_TIMEOUT_SECS: u32 = 3_600;
pub const MAX_DISK_MIB: u32 = 65_536;

pub const FULL_PASS_BPS: u16 = 10_000;

pub open spec fn spec_pack_corpus_latch(faulted: bool, epoch: u64) -> u64 {
    (epoch << CORPUS_EPOCH_SHIFT) | (if faulted { CORPUS_FAULT_BIT } else { 0u64 })
}

// 0 = Executed, 1 = ExternalCacheAbsent, 2 = PendingLiveCutover, 3 = HardwareBlocked.
pub open spec fn spec_resolve_corpus_status(
    cache_present: bool,
    cutover_ready: bool,
    needs_dgpu: bool,
    dgpu_opt_in: bool,
) -> u8 {
    if !cache_present {
        1u8
    } else if needs_dgpu && !dgpu_opt_in {
        3u8
    } else if !cutover_ready {
        2u8
    } else {
        0u8
    }
}

pub open spec fn spec_scorecard_valid(p99: u64, p99_9: u64, wayland_bps: u16) -> bool {
    p99_9 >= p99 && wayland_bps <= FULL_PASS_BPS
}

pub proof fn lemma_corpus_latch_roundtrip_and_absorbing(faulted: bool, epoch: u64, other: u64)
    requires
        epoch <= MAX_CORPUS_EPOCH,
    ensures
        ((spec_pack_corpus_latch(faulted, epoch) & CORPUS_FAULT_BIT) != 0) == faulted,
        (spec_pack_corpus_latch(faulted, epoch) >> CORPUS_EPOCH_SHIFT) == epoch,
        ((spec_pack_corpus_latch(true, epoch) | other) & CORPUS_FAULT_BIT) != 0,
{
    assert((((epoch << 1u32) | (if faulted { 1u64 } else { 0u64 })) & 1u64 != 0) == faulted)
        by (bit_vector)
        requires epoch <= 9_223_372_036_854_775_807u64;
    assert((((epoch << 1u32) | (if faulted { 1u64 } else { 0u64 })) >> 1u32) == epoch)
        by (bit_vector)
        requires epoch <= 9_223_372_036_854_775_807u64;
    assert(((((epoch << 1u32) | 1u64) | other) & 1u64) != 0) by (bit_vector);
}

pub proof fn lemma_status_fail_closed(
    cache_present: bool,
    cutover_ready: bool,
    needs_dgpu: bool,
    dgpu_opt_in: bool,
)
    ensures
        (!cache_present) ==> spec_resolve_corpus_status(cache_present, cutover_ready, needs_dgpu, dgpu_opt_in) == 1u8,
        (cache_present && needs_dgpu && !dgpu_opt_in)
            ==> spec_resolve_corpus_status(cache_present, cutover_ready, needs_dgpu, dgpu_opt_in) == 3u8,
        (cache_present && (!needs_dgpu || dgpu_opt_in) && !cutover_ready)
            ==> spec_resolve_corpus_status(cache_present, cutover_ready, needs_dgpu, dgpu_opt_in) == 2u8,
        (spec_resolve_corpus_status(cache_present, cutover_ready, needs_dgpu, dgpu_opt_in) == 0u8)
            ==> (cache_present && cutover_ready && (!needs_dgpu || dgpu_opt_in)),
{
}

pub proof fn lemma_manifest_and_scorecard_bounds(
    rss: u32,
    timeout: u32,
    disk: u32,
    p99: u64,
    p99_9: u64,
    wayland_bps: u16,
)
    requires
        1u32 <= rss && rss <= MAX_RSS_MIB,
        1u32 <= timeout && timeout <= MAX_TIMEOUT_SECS,
        1u32 <= disk && disk <= MAX_DISK_MIB,
        spec_scorecard_valid(p99, p99_9, wayland_bps),
    ensures
        APP_CORPUS_SCHEMA_VERSION == 1u32,
        SHA256_HEX_LEN == 64usize,
        MAX_APP_ID_LEN == 64usize,
        MAX_CORPUS_APPS == 128usize,
        rss <= 32_768u32,
        timeout <= 3_600u32,
        disk <= 65_536u32,
        p99 <= p99_9,
        wayland_bps <= 10_000u16,
{
}

fn main() {}

} // verus!
