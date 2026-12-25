// Verus proofs for Elysian Realm agent guardrails invariants (DAB-1056, DAB-1055).
// Run directly via scripts/run-verus.sh formal/verus/agent_guardrails_invariants.rs.

use vstd::prelude::*;

verus! {

pub spec const ALL_CAPABILITY_BITS: u8 = 0x7Fu8;
pub spec const HIGH_STAKES_CAP_BITS: u8 = 0x5Cu8;
pub spec const MAX_CONSUMED_TOKENS: int = 64;
pub spec const MAX_UNTRUSTED_BYTES: int = 65536;

pub open spec fn cap_contains(granted: u8, required: u8) -> bool {
    (granted & required) == required
}

pub open spec fn cap_attenuate(a: u8, b: u8) -> u8 {
    a & b
}

pub open spec fn hitl_allowed(
    granted: u8,
    required: u8,
    high_stakes: bool,
    has_hitl: bool,
) -> bool {
    cap_contains(granted, required) && (!high_stakes || has_hitl)
}

pub proof fn lemma_attenuate_never_escalates(a: u8, b: u8)
    ensures
        cap_contains(a, cap_attenuate(a, b)),
        cap_contains(b, cap_attenuate(a, b)),
{
    assert((a & (a & b)) == (a & b)) by (bit_vector);
    assert((b & (a & b)) == (a & b)) by (bit_vector);
}

pub proof fn lemma_high_stakes_denies_without_hitl(granted: u8, required: u8)
    ensures
        !hitl_allowed(granted, required, true, false),
{
}

pub open spec fn ledger_inv(count: int) -> bool {
    0 <= count && count <= MAX_CONSUMED_TOKENS
}

pub open spec fn ledger_consume_count(count: int) -> int {
    if count < MAX_CONSUMED_TOKENS { count + 1 } else { count }
}

pub proof fn lemma_ledger_count_bounded(count: int)
    requires
        ledger_inv(count),
    ensures
        ledger_inv(ledger_consume_count(count)),
        ledger_consume_count(count) >= count,
{
}

// Phase encoding: 0=Idle, 1=Snapshotted, 2=Applied, 3=HealthChecking,
// 4=Committed, 5=RollingBack, 6=RolledBack.
pub open spec fn tx_health_next_phase(passed: bool) -> int {
    if passed { 4 } else { 5 }
}

pub open spec fn tx_rollback_ok(phase: int, pre_snap: nat) -> bool {
    phase == 5 && pre_snap > 0
}

pub proof fn lemma_failed_health_forces_rollback(pre_snap: nat)
    requires
        pre_snap > 0,
    ensures
        tx_health_next_phase(false) == 5,
        tx_rollback_ok(tx_health_next_phase(false), pre_snap),
        tx_health_next_phase(true) == 4,
{
}

pub proof fn lemma_untrusted_cap_positive()
    ensures
        MAX_UNTRUSTED_BYTES > 0,
        MAX_CONSUMED_TOKENS > 0,
        (HIGH_STAKES_CAP_BITS & ALL_CAPABILITY_BITS) == HIGH_STAKES_CAP_BITS,
{
    assert((0x5Cu8 & 0x7Fu8) == 0x5Cu8) by (bit_vector);
}

fn main() {}

} // verus!
