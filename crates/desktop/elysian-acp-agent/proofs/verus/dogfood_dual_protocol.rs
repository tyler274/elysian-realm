// SPDX-FileCopyrightText: Copyright 2026 Tyler Port
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Unbounded Verus SMT proofs for Wave 81 Track 81D (`DAB-1484`, `[M29.4]`):
//! - Dual-protocol MCP routing (`linear-mcp` + `irontomb-mcp`)
//! - Hard-block of authoritative outbound writes whenever `shadow_mode = true`
//! - `ShadowWrite` confinement strictly to `irontomb-mcp`
//! - Bounded telemetry retention (`MAX_TELEMETRY_EVENTS = 256`) and text cap
//!   (`MAX_TELEMETRY_TEXT_BYTES = 4096`)
//!
//! Zero verifier escapes.

use vstd::prelude::*;

verus! {

pub const MAX_TELEMETRY_EVENTS: usize = 256;
pub const MAX_TELEMETRY_TEXT_BYTES: usize = 4096;

// backend: 0 = Linear (authoritative), 1 = IronTomb (shadow)
// op_class: 0 = Read, 1 = ShadowWrite, 2 = AuthoritativeOutboundWrite
pub open spec fn dual_mcp_op_permitted_spec(
    shadow_mode: bool,
    transport_outbound_enabled: bool,
    backend: nat,
    op_class: nat,
) -> bool {
    if backend > 1 {
        false
    } else if op_class == 0 {
        true
    } else if op_class == 1 {
        backend == 1
    } else if op_class == 2 {
        !shadow_mode && transport_outbound_enabled
    } else {
        false
    }
}

pub open spec fn outbound_write_allowed_spec(
    shadow_mode: bool,
    transport_enabled: bool,
) -> bool {
    !shadow_mode && transport_enabled
}

pub open spec fn telemetry_push_len(cur_len: nat) -> nat {
    if cur_len >= MAX_TELEMETRY_EVENTS as nat {
        MAX_TELEMETRY_EVENTS as nat
    } else {
        cur_len + 1
    }
}

pub proof fn proof_shadow_mode_blocks_outbound_policy_and_transport(
    transport_enabled: bool,
    backend: nat,
)
    ensures
        !dual_mcp_op_permitted_spec(true, transport_enabled, backend, 2),
        !outbound_write_allowed_spec(true, transport_enabled),
{
}

pub proof fn proof_closed_transport_blocks_outbound(
    shadow_mode: bool,
    backend: nat,
)
    ensures
        !dual_mcp_op_permitted_spec(shadow_mode, false, backend, 2),
        !outbound_write_allowed_spec(shadow_mode, false),
{
}

pub proof fn proof_shadow_write_never_targets_linear(
    shadow_mode: bool,
    transport_enabled: bool,
)
    ensures
        !dual_mcp_op_permitted_spec(shadow_mode, transport_enabled, 0, 1),
{
}

pub proof fn proof_shadow_write_allowed_only_on_irontomb(
    shadow_mode: bool,
    transport_enabled: bool,
    backend: nat,
)
    ensures
        dual_mcp_op_permitted_spec(shadow_mode, transport_enabled, backend, 1)
            <==> backend == 1,
{
}

pub proof fn proof_reads_allowed_on_both_valid_backends(
    shadow_mode: bool,
    transport_enabled: bool,
)
    ensures
        dual_mcp_op_permitted_spec(shadow_mode, transport_enabled, 0, 0),
        dual_mcp_op_permitted_spec(shadow_mode, transport_enabled, 1, 0),
{
}

pub proof fn proof_unknown_backend_or_op_rejected(
    shadow_mode: bool,
    transport_enabled: bool,
    backend: nat,
    op_class: nat,
)
    requires
        backend > 1 || op_class > 2,
    ensures
        !dual_mcp_op_permitted_spec(shadow_mode, transport_enabled, backend, op_class),
{
}

pub proof fn proof_telemetry_push_preserves_cap(cur_len: nat)
    requires
        cur_len <= MAX_TELEMETRY_EVENTS as nat,
    ensures
        telemetry_push_len(cur_len) <= MAX_TELEMETRY_EVENTS as nat,
        telemetry_push_len(cur_len) >= 1,
{
}

pub proof fn proof_telemetry_push_at_cap_stays_bounded()
    ensures
        telemetry_push_len(MAX_TELEMETRY_EVENTS as nat) == MAX_TELEMETRY_EVENTS as nat,
{
}

pub proof fn proof_redacted_text_len_bounded(raw_len: nat)
    ensures
        ({
            let bounded = if raw_len < MAX_TELEMETRY_TEXT_BYTES as nat {
                raw_len
            } else {
                MAX_TELEMETRY_TEXT_BYTES as nat
            };
            bounded <= MAX_TELEMETRY_TEXT_BYTES as nat
        }),
{
}

pub proof fn proof_outbound_requires_both_flags(
    shadow_mode: bool,
    transport_enabled: bool,
)
    ensures
        outbound_write_allowed_spec(shadow_mode, transport_enabled)
            ==> (!shadow_mode && transport_enabled),
{
}

pub proof fn proof_counter_monotonic(cur: nat, delta: nat)
    ensures
        cur + delta >= cur,
{
}

pub proof fn proof_m29_4_non_vacuous_witnesses()
    ensures
        dual_mcp_op_permitted_spec(true, true, 0, 0),
        dual_mcp_op_permitted_spec(true, true, 1, 1),
        !dual_mcp_op_permitted_spec(true, true, 0, 1),
        !dual_mcp_op_permitted_spec(true, true, 0, 2),
        dual_mcp_op_permitted_spec(false, true, 0, 2),
        !dual_mcp_op_permitted_spec(false, false, 0, 2),
        telemetry_push_len(0) == 1,
        telemetry_push_len(256) == 256,
{
}

} // verus!

fn main() {}
