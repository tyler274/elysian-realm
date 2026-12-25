// Verus invariants for the pure-safe elysian-bench-suite crate (`DAB-1037`, `DAB-1025`).
// Zero assume / admit / external_body / unsafe.

use vstd::prelude::*;

verus! {

pub const BPS_SCALE: u64 = 10_000;
pub const MAX_DEFAULT_REGRESSION_BPS: u64 = 500;
pub const LEDGER_COUNTER_BITS: u32 = 31;
pub const LEDGER_SEALED_SHIFT: u32 = 62;

pub open spec fn spec_within_budget(elyos: nat, linux: nat, max_bps: nat) -> bool {
    &&& elyos > 0
    &&& linux > 0
    &&& (elyos <= linux || elyos * (BPS_SCALE as nat) <= linux * ((BPS_SCALE as nat) + max_bps))
}

pub open spec fn spec_zero_leak(
    alloc_count: u64,
    free_count: u64,
    bytes_allocated: u64,
    bytes_freed: u64,
) -> bool {
    alloc_count == free_count && bytes_allocated == bytes_freed
}

pub open spec fn spec_ledger_next(passed: nat, failed: nat, sealed: bool, req_seal: bool) -> (nat, nat, bool) {
    if sealed || req_seal {
        (passed, failed, true)
    } else {
        (passed, failed, false)
    }
}

/// Zero-valued samples are always rejected fail-closed; non-zero parity always passes.
proof fn lemma_budget_zero_rejected_and_parity_passes(elyos: nat, linux: nat, max_bps: nat)
    ensures
        (elyos == 0 || linux == 0) ==> !spec_within_budget(elyos, linux, max_bps),
        (elyos > 0 && elyos <= linux) ==> spec_within_budget(elyos, linux, max_bps),
{
}

/// Tightening the regression ceiling never accepts a sample previously rejected.
proof fn lemma_budget_monotonic_in_ceiling(elyos: nat, linux: nat, b1: nat, b2: nat)
    requires
        b1 <= b2,
        spec_within_budget(elyos, linux, b1),
    ensures
        spec_within_budget(elyos, linux, b2),
{
    if elyos > linux {
        assert(elyos * (BPS_SCALE as nat) <= linux * ((BPS_SCALE as nat) + b2))
            by (nonlinear_arith)
            requires
                linux > 0,
                b1 <= b2,
                elyos * (BPS_SCALE as nat) <= linux * ((BPS_SCALE as nat) + b1);
    }
}

/// Metadata overhead quotient stays strictly within 0..=BPS_SCALE.
proof fn lemma_metadata_overhead_bounded(meta: nat, rss: nat)
    requires
        rss > 0,
        meta <= rss,
    ensures
        (meta * (BPS_SCALE as nat)) / rss <= (BPS_SCALE as nat),
{
    assert((meta * (BPS_SCALE as nat)) / rss <= (BPS_SCALE as nat))
        by (nonlinear_arith)
        requires
            rss > 0,
            meta <= rss;
}

/// Any count mismatch or byte mismatch violates zero-leak balance.
proof fn lemma_leak_or_overfree_rejected(ac: u64, fc: u64, ab: u64, fb: u64)
    requires
        ac != fc || ab != fb,
    ensures
        !spec_zero_leak(ac, fc, ab, fb),
{
}

/// Once AtomicBenchLedger is sealed, its counters and sealed bit never change.
proof fn lemma_ledger_sealed_absorbing(passed: nat, failed: nat, req_seal: bool)
    ensures
        spec_ledger_next(passed, failed, true, req_seal) == (passed, failed, true),
{
}

fn main() {}

} // verus!
