// Standalone Verus model for elysian-acp-agent (DAB-1058, DAB-1055).
// Proves absorbing Closed session state, valid ACP lifecycle transitions,
// high-stakes MCP HITL gating, and fail-closed voice barge-in streaming fence.

use vstd::prelude::*;

verus! {

pub const ACP_STATE_UNINITIALIZED: u8 = 0;
pub const ACP_STATE_INITIALIZED: u8 = 1;
pub const ACP_STATE_ACTIVE: u8 = 2;
pub const ACP_STATE_AWAITING_APPROVAL: u8 = 3;
pub const ACP_STATE_CANCELLED: u8 = 4;
pub const ACP_STATE_CLOSED: u8 = 5;

pub open spec fn spec_acp_transition_valid(from: u8, to: u8) -> bool {
    if from == ACP_STATE_CLOSED {
        false
    } else if from == ACP_STATE_UNINITIALIZED {
        to == ACP_STATE_INITIALIZED || to == ACP_STATE_CLOSED
    } else if from == ACP_STATE_INITIALIZED {
        to == ACP_STATE_ACTIVE || to == ACP_STATE_CLOSED
    } else if from == ACP_STATE_ACTIVE {
        to == ACP_STATE_INITIALIZED
            || to == ACP_STATE_AWAITING_APPROVAL
            || to == ACP_STATE_CANCELLED
            || to == ACP_STATE_CLOSED
    } else if from == ACP_STATE_AWAITING_APPROVAL {
        to == ACP_STATE_ACTIVE || to == ACP_STATE_CANCELLED || to == ACP_STATE_CLOSED
    } else if from == ACP_STATE_CANCELLED {
        to == ACP_STATE_INITIALIZED || to == ACP_STATE_CLOSED
    } else {
        false
    }
}

pub fn acp_transition_valid(from: u8, to: u8) -> (ok: bool)
    ensures
        ok == spec_acp_transition_valid(from, to),
        from == ACP_STATE_CLOSED ==> !ok,
        (from > ACP_STATE_CLOSED || to > ACP_STATE_CLOSED) ==> !ok,
{
    if from == ACP_STATE_CLOSED {
        return false;
    }
    if from == ACP_STATE_UNINITIALIZED {
        to == ACP_STATE_INITIALIZED || to == ACP_STATE_CLOSED
    } else if from == ACP_STATE_INITIALIZED {
        to == ACP_STATE_ACTIVE || to == ACP_STATE_CLOSED
    } else if from == ACP_STATE_ACTIVE {
        to == ACP_STATE_INITIALIZED
            || to == ACP_STATE_AWAITING_APPROVAL
            || to == ACP_STATE_CANCELLED
            || to == ACP_STATE_CLOSED
    } else if from == ACP_STATE_AWAITING_APPROVAL {
        to == ACP_STATE_ACTIVE || to == ACP_STATE_CANCELLED || to == ACP_STATE_CLOSED
    } else if from == ACP_STATE_CANCELLED {
        to == ACP_STATE_INITIALIZED || to == ACP_STATE_CLOSED
    } else {
        false
    }
}

pub fn mcp_tool_call_permitted(
    granted_bits: u8,
    required_bits: u8,
    high_stakes: bool,
    has_valid_token: bool,
) -> (ok: bool)
    ensures
        ok ==> (granted_bits & required_bits) == required_bits,
        (high_stakes && !has_valid_token) ==> !ok,
        ok <==> (((granted_bits & required_bits) == required_bits) && (!high_stakes || has_valid_token)),
{
    if (granted_bits & required_bits) != required_bits {
        return false;
    }
    if high_stakes && !has_valid_token {
        return false;
    }
    true
}

pub fn stream_allowed(killed: bool, expected_epoch: u64, observed_epoch: u64) -> (ok: bool)
    ensures
        ok <==> (!killed && expected_epoch == observed_epoch),
        killed ==> !ok,
        expected_epoch != observed_epoch ==> !ok,
{
    !killed && expected_epoch == observed_epoch
}

pub proof fn lemma_closed_has_no_outgoing_edges(to: u8)
    ensures
        !spec_acp_transition_valid(ACP_STATE_CLOSED, to),
{
}

pub proof fn lemma_uninitialized_cannot_jump_to_active()
    ensures
        !spec_acp_transition_valid(ACP_STATE_UNINITIALIZED, ACP_STATE_ACTIVE),
        !spec_acp_transition_valid(ACP_STATE_UNINITIALIZED, ACP_STATE_AWAITING_APPROVAL),
{
}

pub proof fn lemma_route_slot_pair_non_tearing(provider_id: u32, generation: u32)
    ensures
        (((generation as u64) << 32) | (provider_id as u64)) & 0xffff_ffffu64 == (provider_id as u64),
        (((generation as u64) << 32) | (provider_id as u64)) >> 32 == (generation as u64),
{
    assert((((generation as u64) << 32) | (provider_id as u64)) & 0xffff_ffffu64 == (provider_id as u64)) by (bit_vector);
    assert((((generation as u64) << 32) | (provider_id as u64)) >> 32 == (generation as u64)) by (bit_vector);
}

pub proof fn lemma_runtime_metrics_monotonic(
    chunks: nat,
    cancels: nat,
    swaps: nat,
    approvals: nat,
    d_chunks: nat,
    d_cancels: nat,
    d_swaps: nat,
    d_approvals: nat,
)
    ensures
        chunks + d_chunks >= chunks,
        cancels + d_cancels >= cancels,
        swaps + d_swaps >= swaps,
        approvals + d_approvals >= approvals,
{
}

} // verus!

fn main() {}
