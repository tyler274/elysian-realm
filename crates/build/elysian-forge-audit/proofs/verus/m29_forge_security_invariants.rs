//! Standalone Verus invariants for `crates/elysian-forge-audit` (`DAB-1485`,
//! `M29.5`, `DAB-1213`).

use vstd::prelude::*;

verus! {

pub spec const MAX_PACK_OBJECTS: nat = 1_000_000;
pub spec const MAX_DELTA_DEPTH: nat = 50;
pub spec const MAX_DECOMPRESSED_BYTES: nat = 268_435_456;
pub spec const MAX_FTS5_OPERATORS: nat = 8;
pub spec const BIT_BLOCKED: u64 = 1;
pub spec const BIT_CUTOVER_READY: u64 = 2;

pub open spec fn pack_bounds_ok(count: nat, depth: nat, decomp: nat) -> bool {
    count >= 1 && count <= MAX_PACK_OBJECTS && depth <= MAX_DELTA_DEPTH && decomp <= MAX_DECOMPRESSED_BYTES
}

pub proof fn pt_pack_delta_never_exceeds_limits(count: nat, depth: nat, decomp: nat)
    requires
        pack_bounds_ok(count, depth, decomp),
    ensures
        count >= 1,
        depth <= 50,
        decomp <= 268_435_456,
{
}

pub open spec fn attestation_ok(has_sig: bool, is_ed25519: bool, verified: bool, dco: bool) -> bool {
    has_sig && is_ed25519 && verified && dco
}

pub proof fn pt_attestation_rejects_missing_sig_or_dco(
    has_sig: bool,
    is_ed25519: bool,
    verified: bool,
    dco: bool,
)
    requires
        !has_sig || !is_ed25519 || !verified || !dco,
    ensures
        !attestation_ok(has_sig, is_ed25519, verified, dco),
{
}

pub open spec fn outbound_allowed(shadow_mode: bool, is_write: bool) -> bool {
    !(shadow_mode && is_write)
}

pub proof fn pt_shadow_mode_blocks_all_outbound_writes()
    ensures
        !outbound_allowed(true, true),
        outbound_allowed(true, false),
{
}

pub open spec fn echo_safe(is_local_origin: bool, event_seq: nat, last_seq: nat) -> bool {
    !is_local_origin && event_seq > 0 && event_seq > last_seq
}

pub proof fn pt_echo_loop_rejects_local_and_stale(
    is_local_origin: bool,
    event_seq: nat,
    last_seq: nat,
)
    requires
        is_local_origin || event_seq <= last_seq,
    ensures
        !echo_safe(is_local_origin, event_seq, last_seq),
{
}

pub open spec fn csrf_ok(is_mutating: bool, same_origin: bool, token_valid: bool) -> bool {
    !is_mutating || (same_origin && token_valid)
}

pub proof fn pt_csrf_blocks_cross_origin_or_missing_token(same_origin: bool, token_valid: bool)
    requires
        !same_origin || !token_valid,
    ensures
        !csrf_ok(true, same_origin, token_valid),
{
}

pub proof fn pt_fts5_operators_bounded(ops: nat)
    requires
        ops <= MAX_FTS5_OPERATORS,
    ensures
        ops <= 8,
{
}

pub open spec fn gate_valid(findings: nat, blocked: bool, ready: bool) -> bool {
    !(blocked && ready) && (blocked <==> findings > 0)
}

pub proof fn pt_gate_finding_preserves_invariant(findings: nat, blocked: bool, ready: bool)
    requires
        gate_valid(findings, blocked, ready),
        !ready,
    ensures
        gate_valid(findings + 1, true, false),
{
}

pub proof fn pt_gate_ready_implies_zero_findings(findings: nat, blocked: bool, ready: bool)
    requires
        gate_valid(findings, blocked, ready),
        ready,
    ensures
        findings == 0,
        !blocked,
        BIT_BLOCKED != BIT_CUTOVER_READY,
{
}

} // verus!

fn main() {}
