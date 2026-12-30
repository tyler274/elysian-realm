//! Verus invariants for `crates/elysian-fault-lab` (`DAB-1476`, `M28.2`,
//! `DAB-1213`): QMP `blkdebug` bounds, power-cut replay monotonicity, MMIO
//! poison rejection, and epoch-tagged `AtomicFaultCampaign` transitions.

use vstd::prelude::*;

verus! {

pub const MAX_BLKDEBUG_RULES: usize = 32;
pub const MAX_ERRNO: u16 = 4095;
pub const MAX_PROBABILITY_BPS: u16 = 10_000;
pub const MAX_FAULT_BUDGET: u32 = 1024;
pub const MAX_FAULT_STEPS: usize = 64;
pub const MAX_CAMPAIGN_EPOCH: u32 = 0x0FFF_FFFFu32;
pub const MMIO_POISON_32: u32 = 0xFFFF_FFFFu32;
pub const MMIO_POISON_64: u64 = 0xFFFF_FFFF_FFFF_FFFFu64;

pub const PHASE_IDLE: u8 = 0;
pub const PHASE_ARMED: u8 = 1;
pub const PHASE_RUNNING: u8 = 2;
pub const PHASE_RECOVERING: u8 = 3;
pub const PHASE_ABORTED: u8 = 4;

pub open spec fn spec_blkdebug_rule_ok(
    errno: u16,
    probability_bps: u16,
    sector_start: u64,
    sector_len: u64,
) -> bool {
    errno >= 1u16
        && errno <= MAX_ERRNO
        && probability_bps <= MAX_PROBABILITY_BPS
        && sector_len >= 1u64
        && (sector_start as int) + (sector_len as int) <= (u64::MAX as int)
}

pub open spec fn spec_should_inject(probability_bps: u16, roll_bps: u16) -> bool {
    probability_bps > 0u16
        && probability_bps <= MAX_PROBABILITY_BPS
        && roll_bps < probability_bps
}

pub open spec fn spec_replay_ok(seq_id: u64, checkpoint_seq: u64, replayed_seq: u64) -> bool {
    checkpoint_seq <= seq_id
        && replayed_seq >= checkpoint_seq
        && replayed_seq <= seq_id
}

pub open spec fn spec_mmio_u32_ok(val: u32) -> bool {
    val != MMIO_POISON_32
}

pub open spec fn spec_mmio_u64_ok(val: u64) -> bool {
    val != MMIO_POISON_64
}

pub open spec fn spec_pack_campaign(phase: u8, epoch: u32, count: u32) -> u64 {
    (((phase & 0xFu8) as u64) << 60u64)
        | (((epoch & MAX_CAMPAIGN_EPOCH) as u64) << 32u64)
        | (count as u64)
}

pub open spec fn spec_clamp_budget(budget: u32) -> u32 {
    if budget == 0u32 {
        1u32
    } else if budget > MAX_FAULT_BUDGET {
        MAX_FAULT_BUDGET
    } else {
        budget
    }
}

pub open spec fn spec_consume_fault(phase: u8, cur_count: u32, budget: u32) -> Option<u32> {
    if phase == PHASE_RUNNING && cur_count < budget {
        Some((cur_count + 1u32) as u32)
    } else {
        None
    }
}

pub open spec fn spec_can_arm(phase: u8, epoch: u32) -> bool {
    phase == PHASE_IDLE && epoch < MAX_CAMPAIGN_EPOCH
}

pub open spec fn spec_can_start(phase: u8, epoch: u32, expected_epoch: u32) -> bool {
    phase == PHASE_ARMED && expected_epoch <= MAX_CAMPAIGN_EPOCH && epoch == expected_epoch
}

pub open spec fn spec_can_reset(phase: u8, epoch: u32, expected_epoch: u32) -> bool {
    phase == PHASE_RECOVERING
        && expected_epoch <= MAX_CAMPAIGN_EPOCH
        && epoch == expected_epoch
        && epoch < MAX_CAMPAIGN_EPOCH
}

pub proof fn lemma_blkdebug_rejects_bad_errno(
    errno: u16,
    prob: u16,
    start: u64,
    len: u64,
)
    ensures
        !spec_blkdebug_rule_ok(0u16, prob, start, len),
        errno > MAX_ERRNO ==> !spec_blkdebug_rule_ok(errno, prob, start, len),
{
}

pub proof fn lemma_blkdebug_rejects_bad_prob(
    errno: u16,
    prob: u16,
    start: u64,
    len: u64,
)
    requires
        prob > MAX_PROBABILITY_BPS,
    ensures
        !spec_blkdebug_rule_ok(errno, prob, start, len),
{
}

pub proof fn lemma_blkdebug_rejects_zero_or_wrap_sector(
    errno: u16,
    prob: u16,
    start: u64,
    len: u64,
)
    ensures
        !spec_blkdebug_rule_ok(errno, prob, start, 0u64),
        (start as int) + (len as int) > (u64::MAX as int)
            ==> !spec_blkdebug_rule_ok(errno, prob, start, len),
{
}

pub proof fn lemma_inject_zero_prob_never_fires(roll: u16)
    ensures
        !spec_should_inject(0u16, roll),
{
}

pub proof fn lemma_inject_full_prob_fires_under_denom(roll: u16)
    requires
        roll < MAX_PROBABILITY_BPS,
    ensures
        spec_should_inject(MAX_PROBABILITY_BPS, roll),
{
}

pub proof fn lemma_replay_cannot_lose_checkpoint(
    seq_id: u64,
    checkpoint_seq: u64,
    replayed_seq: u64,
)
    requires
        replayed_seq < checkpoint_seq,
    ensures
        !spec_replay_ok(seq_id, checkpoint_seq, replayed_seq),
{
}

pub proof fn lemma_replay_cannot_invent_future_seq(
    seq_id: u64,
    checkpoint_seq: u64,
    replayed_seq: u64,
)
    requires
        replayed_seq > seq_id,
    ensures
        !spec_replay_ok(seq_id, checkpoint_seq, replayed_seq),
{
}

pub proof fn lemma_replay_checkpoint_itself_valid(seq_id: u64, checkpoint_seq: u64)
    requires
        checkpoint_seq <= seq_id,
    ensures
        spec_replay_ok(seq_id, checkpoint_seq, checkpoint_seq),
{
}

pub proof fn lemma_mmio_rejects_poison_sentinels()
    ensures
        !spec_mmio_u32_ok(MMIO_POISON_32),
        !spec_mmio_u64_ok(MMIO_POISON_64),
{
}

pub proof fn lemma_budget_clamp_in_bounds(budget: u32)
    ensures
        spec_clamp_budget(budget) >= 1u32,
        spec_clamp_budget(budget) <= MAX_FAULT_BUDGET,
{
}

pub proof fn lemma_consume_fault_stays_bounded(phase: u8, cur: u32, budget: u32)
    ensures
        match spec_consume_fault(phase, cur, budget) {
            Some(next) => phase == PHASE_RUNNING && next <= budget,
            None => phase != PHASE_RUNNING || cur >= budget,
        },
{
}

pub proof fn lemma_aborted_blocks_arm(epoch: u32)
    ensures
        !spec_can_arm(PHASE_ABORTED, epoch),
{
}

pub proof fn lemma_aborted_blocks_start(epoch: u32, expected: u32)
    ensures
        !spec_can_start(PHASE_ABORTED, epoch, expected),
{
}

pub proof fn lemma_aborted_blocks_consume(cur: u32, budget: u32)
    ensures
        spec_consume_fault(PHASE_ABORTED, cur, budget) is None,
{
}

pub proof fn lemma_reset_rejects_max_epoch(expected: u32)
    ensures
        !spec_can_reset(PHASE_RECOVERING, MAX_CAMPAIGN_EPOCH, expected),
{
}

pub proof fn lemma_campaign_pack_roundtrip(phase: u8, epoch: u32, count: u32)
    requires
        phase <= 4u8,
        epoch <= MAX_CAMPAIGN_EPOCH,
    ensures
        (spec_pack_campaign(phase, epoch, count) >> 60u64) == (phase as u64),
        ((spec_pack_campaign(phase, epoch, count) >> 32u64) & (MAX_CAMPAIGN_EPOCH as u64)) == (epoch as u64),
        (spec_pack_campaign(phase, epoch, count) & 0xFFFF_FFFFu64) == (count as u64),
{
    assert(((((phase & 0xFu8) as u64) << 60u64) | (((epoch & 0x0FFF_FFFFu32) as u64) << 32u64) | (count as u64)) >> 60u64 == (phase as u64))
        by (bit_vector)
        requires phase <= 4u8, epoch <= 0x0FFF_FFFFu32;
    assert((((((phase & 0xFu8) as u64) << 60u64) | (((epoch & 0x0FFF_FFFFu32) as u64) << 32u64) | (count as u64)) >> 32u64) & 0x0FFF_FFFFu64 == (epoch as u64))
        by (bit_vector)
        requires phase <= 4u8, epoch <= 0x0FFF_FFFFu32;
    assert(((((phase & 0xFu8) as u64) << 60u64) | (((epoch & 0x0FFF_FFFFu32) as u64) << 32u64) | (count as u64)) & 0xFFFF_FFFFu64 == (count as u64))
        by (bit_vector)
        requires phase <= 4u8, epoch <= 0x0FFF_FFFFu32;
}

} // verus!

fn main() {}
