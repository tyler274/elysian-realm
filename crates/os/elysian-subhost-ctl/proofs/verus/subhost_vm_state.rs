//! Unbounded Verus formal invariants for Wave 80A (`DAB-1475`, `M28.1`):
//! - Packed single-word `AtomicSubhostState` `(state: 0..=6, epoch: 3..=63)` roundtrip
//! - L1 sub-host lifecycle state machine soundness (no shortcut to `Running`,
//!   `Faulted` absorbing under same-epoch transitions)
//! - Monotonic epoch bump invariant on `begin_prepare`, `trip_fault`, and
//!   `reset_after_teardown`
//! - Policy invariants (`secure_boot ==> tpm2`, `active_id != base_id`, `depth <= 2`)

use vstd::prelude::*;

verus! {

pub spec const STATE_STOPPED: u8 = 0u8;
pub spec const STATE_PREPARING: u8 = 1u8;
pub spec const STATE_STARTING: u8 = 2u8;
pub spec const STATE_RUNNING: u8 = 3u8;
pub spec const STATE_PAUSED: u8 = 4u8;
pub spec const STATE_STOPPING: u8 = 5u8;
pub spec const STATE_FAULTED: u8 = 6u8;

pub spec const STATE_MASK: u64 = 0x7u64;
pub spec const EPOCH_SHIFT: u64 = 3u64;
pub spec const MAX_EPOCH: u64 = 0x1FFF_FFFF_FFFF_FFFFu64;

pub open spec fn pack_subhost_word(state: u8, epoch: u64) -> u64 {
    ((epoch & MAX_EPOCH) << EPOCH_SHIFT) | ((state as u64) & STATE_MASK)
}

pub open spec fn is_valid_transition(from: u8, to: u8) -> bool {
    (from == STATE_STOPPED && to == STATE_PREPARING)
        || (from == STATE_PREPARING && to == STATE_STARTING)
        || (from == STATE_STARTING && to == STATE_RUNNING)
        || (from == STATE_RUNNING && to == STATE_PAUSED)
        || (from == STATE_PAUSED && to == STATE_RUNNING)
        || (from == STATE_RUNNING && to == STATE_STOPPING)
        || (from == STATE_PAUSED && to == STATE_STOPPING)
        || (from == STATE_STARTING && to == STATE_STOPPING)
        || (from == STATE_STOPPING && to == STATE_STOPPED)
}

pub open spec fn policy_valid(
    secure_boot: bool,
    tpm2_attached: bool,
    active_is_base: bool,
    target_depth: u8,
) -> bool {
    (!secure_boot || tpm2_attached)
        && !active_is_base
        && target_depth >= 1u8
        && target_depth <= 2u8
}

pub proof fn lemma_subhost_word_roundtrip(state: u8, epoch: u64)
    requires
        state <= STATE_FAULTED,
        epoch <= MAX_EPOCH,
    ensures
        (pack_subhost_word(state, epoch) & STATE_MASK) == (state as u64),
        (pack_subhost_word(state, epoch) >> EPOCH_SHIFT) == epoch,
{
    let s = state as u64;
    let w = ((epoch & 0x1FFF_FFFF_FFFF_FFFFu64) << 3u64) | (s & 0x7u64);
    assert(w == pack_subhost_word(state, epoch));
    assert((w & 0x7u64) == s) by(bit_vector)
        requires
            s <= 6u64,
            epoch <= 0x1FFF_FFFF_FFFF_FFFFu64,
            w == (((epoch & 0x1FFF_FFFF_FFFF_FFFFu64) << 3u64) | (s & 0x7u64));
    assert((w >> 3u64) == epoch) by(bit_vector)
        requires
            s <= 6u64,
            epoch <= 0x1FFF_FFFF_FFFF_FFFFu64,
            w == (((epoch & 0x1FFF_FFFF_FFFF_FFFFu64) << 3u64) | (s & 0x7u64));
}

pub proof fn lemma_faulted_is_absorbing_and_no_shortcuts(from: u8, to: u8)
    requires
        is_valid_transition(from, to),
    ensures
        from != STATE_FAULTED,
        to != STATE_FAULTED,
        from == STATE_STOPPED ==> to == STATE_PREPARING,
        to == STATE_RUNNING ==> (from == STATE_STARTING || from == STATE_PAUSED),
{
}

pub proof fn lemma_epoch_bump_strictly_monotonic(ep: u64)
    requires
        ep < MAX_EPOCH,
    ensures
        (ep + 1) as u64 > ep,
        (ep + 1) as u64 <= MAX_EPOCH,
        (pack_subhost_word(STATE_FAULTED, (ep + 1) as u64) >> EPOCH_SHIFT) == (ep + 1) as u64,
{
    let next_ep = (ep + 1) as u64;
    lemma_subhost_word_roundtrip(STATE_FAULTED, next_ep);
}

pub proof fn lemma_policy_enforces_secure_boot_and_base_isolation(
    secure_boot: bool,
    tpm2_attached: bool,
    active_is_base: bool,
    target_depth: u8,
)
    requires
        policy_valid(secure_boot, tpm2_attached, active_is_base, target_depth),
    ensures
        secure_boot ==> tpm2_attached,
        !active_is_base,
        target_depth <= 2u8,
{
}

pub proof fn lemma_non_vacuous_witnesses()
    ensures
        is_valid_transition(STATE_STOPPED, STATE_PREPARING),
        !is_valid_transition(STATE_STOPPED, STATE_RUNNING),
        !is_valid_transition(STATE_FAULTED, STATE_STOPPED),
        policy_valid(true, true, false, 2u8),
        !policy_valid(true, false, false, 2u8),
        !policy_valid(true, true, true, 1u8),
{
}

fn main() {}

} // verus!
