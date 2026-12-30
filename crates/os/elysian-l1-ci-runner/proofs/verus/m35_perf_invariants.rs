use vstd::prelude::*;

verus! {

// Mirrored constants verified by scripts/check-proof-drift.py via
// formal/proof-manifest.d/w94f-m35-perf.toml (binding = "model-bound").
pub const MAX_CONCURRENT_JOBS: u16 = 8;
pub const MAX_JOB_TIMEOUT_SECS: u32 = 7_200;
pub const MAX_JOB_MOUNTS: usize = 16;

pub const SOAK_SCENARIO_COUNT: usize = 6;
pub const SOAK_FS_COUNT: usize = 4;
pub const MAX_SOAK_STEPS: u32 = 128;
pub const MAX_LINK_FLAPS: u32 = 8;
pub const FULL_PASS_BPS: u32 = 10_000;

pub const MAX_BURST_SIZE: usize = 5;
pub const MAX_RETRY_AFTER_SECS: u64 = 3_600;
pub const LEDGER_FAULT_BIT: u64 = 0x8000_0000_0000_0000;
pub const LEDGER_COUNT_MASK: u64 = 0x001F_FFFF;
pub const LEDGER_SKIP_SHIFT: u32 = 21;
pub const LEDGER_PUB_SHIFT: u32 = 42;

pub const CUTOVER_FAULT_BIT: u64 = 1;
pub const CUTOVER_EPOCH_SHIFT: u32 = 1;
pub const MAX_ZFS_GEN: u64 = 1_000_000;
pub const MAX_BOOT_SLOT: u16 = 255;

pub open spec fn spec_ci_limits_ok(concurrency: u16, timeout_secs: u32, mounts: usize) -> bool {
    concurrency > 0u16
        && concurrency <= MAX_CONCURRENT_JOBS
        && timeout_secs > 0u32
        && timeout_secs <= MAX_JOB_TIMEOUT_SECS
        && mounts <= MAX_JOB_MOUNTS
}

pub open spec fn spec_pass_bps(passed: nat, total: nat) -> nat
    recommends total > 0,
{
    (passed * 10_000nat) / total
}

pub open spec fn spec_soak_non_regression(
    base_pass: nat,
    cand_pass: nat,
    base_bps: nat,
    cand_bps: nat,
) -> bool {
    cand_pass >= base_pass && cand_bps >= base_bps && cand_bps <= 10_000nat
}

pub open spec fn spec_clamp_retry_after(raw: u64) -> u64 {
    if raw > MAX_RETRY_AFTER_SECS { MAX_RETRY_AFTER_SECS } else { raw }
}

pub open spec fn spec_pack_burst_ledger(faulted: bool, pub_c: u32, skip_c: u32, retry_c: u32) -> u64 {
    (if faulted { LEDGER_FAULT_BIT } else { 0u64 })
        | ((((pub_c as u64) & LEDGER_COUNT_MASK) << LEDGER_PUB_SHIFT))
        | ((((skip_c as u64) & LEDGER_COUNT_MASK) << LEDGER_SKIP_SHIFT))
        | ((retry_c as u64) & LEDGER_COUNT_MASK)
}

pub open spec fn spec_pack_cutover_word(faulted: bool, epoch: u64) -> u64 {
    (epoch << CUTOVER_EPOCH_SHIFT) | (if faulted { CUTOVER_FAULT_BIT } else { 0u64 })
}

pub proof fn lemma_ci_limits_bounded(concurrency: u16, timeout_secs: u32, mounts: usize)
    requires
        spec_ci_limits_ok(concurrency, timeout_secs, mounts),
    ensures
        1u16 <= concurrency && concurrency <= MAX_CONCURRENT_JOBS,
        1u32 <= timeout_secs && timeout_secs <= MAX_JOB_TIMEOUT_SECS,
        mounts <= MAX_JOB_MOUNTS,
{
}

pub proof fn lemma_soak_full_pass_is_10000_bps(total: nat)
    requires
        total > 0,
    ensures
        spec_pass_bps(total, total) == (FULL_PASS_BPS as nat),
{
    assert(((total * 10_000nat) / total) == 10_000nat) by (nonlinear_arith)
        requires total > 0;
}

pub proof fn lemma_soak_pass_bps_monotonic(p1: nat, p2: nat, total: nat)
    requires
        total > 0,
        p1 <= p2,
    ensures
        spec_pass_bps(p1, total) <= spec_pass_bps(p2, total),
{
    assert(((p1 * 10_000nat) / total) <= ((p2 * 10_000nat) / total)) by (nonlinear_arith)
        requires total > 0, p1 <= p2;
}

pub proof fn lemma_soak_baseline_witness()
    ensures
        spec_pass_bps(SOAK_SCENARIO_COUNT as nat, SOAK_SCENARIO_COUNT as nat) == (FULL_PASS_BPS as nat),
        SOAK_FS_COUNT == 4usize,
        MAX_SOAK_STEPS == 128u32,
        MAX_LINK_FLAPS == 8u32,
        spec_soak_non_regression(6nat, 6nat, 10_000nat, 10_000nat),
{
}

pub proof fn lemma_burst_and_retry_clamped(burst: usize, raw_retry: u64)
    requires
        1usize <= burst && burst <= MAX_BURST_SIZE,
    ensures
        burst <= 5usize,
        spec_clamp_retry_after(raw_retry) <= MAX_RETRY_AFTER_SECS,
{
}

pub proof fn lemma_burst_ledger_lanes_disjoint(faulted: bool, pub_c: u32, skip_c: u32, retry_c: u32)
    requires
        (pub_c as u64) <= LEDGER_COUNT_MASK,
        (skip_c as u64) <= LEDGER_COUNT_MASK,
        (retry_c as u64) <= LEDGER_COUNT_MASK,
    ensures
        ((spec_pack_burst_ledger(faulted, pub_c, skip_c, retry_c) >> LEDGER_PUB_SHIFT)
            & LEDGER_COUNT_MASK) == (pub_c as u64),
        ((spec_pack_burst_ledger(faulted, pub_c, skip_c, retry_c) >> LEDGER_SKIP_SHIFT)
            & LEDGER_COUNT_MASK) == (skip_c as u64),
        (spec_pack_burst_ledger(faulted, pub_c, skip_c, retry_c)
            & LEDGER_COUNT_MASK) == (retry_c as u64),
        ((spec_pack_burst_ledger(faulted, pub_c, skip_c, retry_c) & LEDGER_FAULT_BIT) != 0)
            == faulted,
{
    assert(
        (((if faulted { 0x8000_0000_0000_0000u64 } else { 0u64 })
            | (((pub_c as u64) & 0x001F_FFFFu64) << 42u32)
            | (((skip_c as u64) & 0x001F_FFFFu64) << 21u32)
            | ((retry_c as u64) & 0x001F_FFFFu64)) >> 42u32) & 0x001F_FFFFu64
            == (pub_c as u64)
    ) by (bit_vector)
        requires
            (pub_c as u64) <= 0x001F_FFFFu64,
            (skip_c as u64) <= 0x001F_FFFFu64,
            (retry_c as u64) <= 0x001F_FFFFu64;
    assert(
        (((if faulted { 0x8000_0000_0000_0000u64 } else { 0u64 })
            | (((pub_c as u64) & 0x001F_FFFFu64) << 42u32)
            | (((skip_c as u64) & 0x001F_FFFFu64) << 21u32)
            | ((retry_c as u64) & 0x001F_FFFFu64)) >> 21u32) & 0x001F_FFFFu64
            == (skip_c as u64)
    ) by (bit_vector)
        requires
            (pub_c as u64) <= 0x001F_FFFFu64,
            (skip_c as u64) <= 0x001F_FFFFu64,
            (retry_c as u64) <= 0x001F_FFFFu64;
    assert(
        (((if faulted { 0x8000_0000_0000_0000u64 } else { 0u64 })
            | (((pub_c as u64) & 0x001F_FFFFu64) << 42u32)
            | (((skip_c as u64) & 0x001F_FFFFu64) << 21u32)
            | ((retry_c as u64) & 0x001F_FFFFu64)) & 0x001F_FFFFu64)
            == (retry_c as u64)
    ) by (bit_vector)
        requires
            (pub_c as u64) <= 0x001F_FFFFu64,
            (skip_c as u64) <= 0x001F_FFFFu64,
            (retry_c as u64) <= 0x001F_FFFFu64;
    assert(
        ((((if faulted { 0x8000_0000_0000_0000u64 } else { 0u64 })
            | (((pub_c as u64) & 0x001F_FFFFu64) << 42u32)
            | (((skip_c as u64) & 0x001F_FFFFu64) << 21u32)
            | ((retry_c as u64) & 0x001F_FFFFu64)) & 0x8000_0000_0000_0000u64) != 0)
            == faulted
    ) by (bit_vector);
}

pub proof fn lemma_cutover_word_roundtrip_and_absorbing(faulted: bool, epoch: u64, other: u64)
    requires
        epoch <= 0x7FFF_FFFF_FFFF_FFFFu64,
    ensures
        ((spec_pack_cutover_word(faulted, epoch) & CUTOVER_FAULT_BIT) != 0) == faulted,
        (spec_pack_cutover_word(faulted, epoch) >> CUTOVER_EPOCH_SHIFT) == epoch,
        ((spec_pack_cutover_word(true, epoch) | other) & CUTOVER_FAULT_BIT) != 0,
        MAX_ZFS_GEN == 1_000_000u64,
        MAX_BOOT_SLOT == 255u16,
{
    assert(
        (((epoch << 1u32) | (if faulted { 1u64 } else { 0u64 })) & 1u64 != 0) == faulted
    ) by (bit_vector)
        requires epoch <= 0x7FFF_FFFF_FFFF_FFFFu64;
    assert(
        (((epoch << 1u32) | (if faulted { 1u64 } else { 0u64 })) >> 1u32) == epoch
    ) by (bit_vector)
        requires epoch <= 0x7FFF_FFFF_FFFF_FFFFu64;
    assert(
        ((((epoch << 1u32) | 1u64) | other) & 1u64) != 0
    ) by (bit_vector);
}

fn main() {}

} // verus!
