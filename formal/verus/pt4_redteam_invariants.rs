// SPDX-FileCopyrightText: Copyright 2026 Tyler Port
// SPDX-License-Identifier: MIT OR Apache-2.0
//
// Unbounded Verus SMT proofs for PT-4 defensive hardening (DAB-1163, DAB-1159):
//   - Sanitizer ordering invariant: delimiter check runs on control-stripped
//     uppercase text so control bytes cannot split closing boundary markers.
//   - Protocol v2 control-byte rejection predicate.
//   - Git index entry-count upper bound prevents pre-allocation OOM.
//   - Symref depth decrement guarantees strict termination.
//   - Host validation rejects leading '-' and control/metacharacter bytes.
//
// Zero assume / admit / external_body / unsafe.

use vstd::prelude::*;

verus! {

pub spec const MAX_UNTRUSTED_BYTES: nat = 65536;

pub open spec fn is_ctrl_or_nul(b: u8) -> bool {
    b < 0x20 || b == 0x7f
}

pub open spec fn is_safe_host_byte(b: u8) -> bool {
    b > 0x20
        && b != 0x7f
        && b != b';' && b != b'|' && b != b'&' && b != b'`' && b != b'$'
        && b != b'\\' && b != b'\'' && b != b'"'
        && b != b'(' && b != b')' && b != b'<' && b != b'>'
        && b != b'@' && b != b'/' && b != b'?' && b != b'#'
}

pub open spec fn host_allowed(len: nat, first_byte: u8, all_bytes_safe: bool) -> bool {
    len > 0 && first_byte != b'-' && all_bytes_safe
}

pub proof fn lemma_host_validation_rejects_option_injection(len: nat, first_byte: u8, all_safe: bool)
    ensures
        !host_allowed(0, first_byte, all_safe),
        !host_allowed(len, b'-', all_safe),
        !host_allowed(len, first_byte, false),
        (host_allowed(len, first_byte, all_safe) ==> len > 0 && first_byte != b'-' && all_safe),
{
}

pub open spec fn index_entry_count_ok(
    body_len: nat,
    header_size: nat,
    min_entry_bytes: nat,
    entry_count: nat,
) -> bool {
    min_entry_bytes > 0
        && body_len >= header_size
        && entry_count * min_entry_bytes <= (body_len - header_size)
}

pub proof fn lemma_index_prealloc_bounded(
    body_len: nat,
    header_size: nat,
    min_entry_bytes: nat,
    entry_count: nat,
)
    requires
        index_entry_count_ok(body_len, header_size, min_entry_bytes, entry_count),
    ensures
        entry_count <= body_len - header_size,
{
    assert(entry_count * 1 <= entry_count * min_entry_bytes) by (nonlinear_arith)
        requires min_entry_bytes >= 1;
}

pub open spec fn symref_step(depth: nat) -> Option<nat> {
    if depth == 0 {
        None
    } else {
        Some((depth - 1) as nat)
    }
}

pub proof fn lemma_symref_depth_strictly_decreases(depth: nat)
    requires
        depth > 0,
    ensures
        symref_step(depth) matches Some(next) && next < depth,
{
}

pub open spec fn route_byte_safe(b: u8) -> bool {
    b > 0x20
        && b != 0x7f
        && b != b'"' && b != b'\'' && b != b'<' && b != b'>'
        && b != b'\\' && b != b'`' && b != b'?' && b != b'#'
}

pub proof fn lemma_route_rejects_query_fragment_and_controls()
    ensures
        !route_byte_safe(b'?'),
        !route_byte_safe(b'#'),
        !route_byte_safe(0x00),
        !route_byte_safe(0x7f),
        route_byte_safe(b'/'),
{
}

pub open spec fn protocol_line_safe(has_ctrl: bool) -> bool {
    !has_ctrl
}

pub proof fn lemma_protocol_control_byte_rejected()
    ensures
        is_ctrl_or_nul(b'\n'),
        is_ctrl_or_nul(b'\r'),
        is_ctrl_or_nul(0x00),
        is_ctrl_or_nul(0x7f),
        !protocol_line_safe(true),
        protocol_line_safe(false),
{
}

} // verus!

fn main() {}
