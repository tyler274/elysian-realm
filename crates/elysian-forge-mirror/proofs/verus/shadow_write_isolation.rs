// Unbounded Verus formal invariants for Wave 81 Track 81C (DAB-1483, [M29.3]).
// Proves shadow-mode outbound write isolation at both policy and transport
// layers, absorbing kill-switch latch semantics, and bounded parity bps math.

use vstd::prelude::*;

verus! {

pub spec const SHADOW_ALLOW_READ: u8 = 0;
pub spec const SHADOW_DENY_OUTBOUND_WRITE: u8 = 1;
pub spec const SHADOW_DENY_UNKNOWN_SCOPE: u8 = 2;
pub spec const SHADOW_DENY_NON_HTTPS: u8 = 3;
pub spec const SHADOW_DENY_MUTATING_GRAPHQL: u8 = 4;
pub spec const SHADOW_DENY_AUTHORITATIVE_REF_WRITE: u8 = 5;

pub spec const METHOD_CODE_GET: u8 = 0;
pub spec const METHOD_CODE_POST: u8 = 1;
pub spec const METHOD_CODE_PUT: u8 = 2;
pub spec const METHOD_CODE_PATCH: u8 = 3;

pub spec const SHADOW_MODE_BIT: u8 = 0x01;
pub spec const SHADOW_KILL_SWITCH_BIT: u8 = 0x02;

pub spec const SHADOW_SCOPE_COUNT: nat = 9;

pub open spec fn evaluate_shadow_write_gate_spec(
    shadow_mode: bool,
    scope_registered: bool,
    is_https: bool,
    method_code: u8,
    is_readonly_graphql: bool,
    writes_authoritative_ref: bool,
) -> u8 {
    if !scope_registered {
        SHADOW_DENY_UNKNOWN_SCOPE
    } else if !is_https {
        SHADOW_DENY_NON_HTTPS
    } else if writes_authoritative_ref {
        SHADOW_DENY_AUTHORITATIVE_REF_WRITE
    } else if shadow_mode {
        if method_code == METHOD_CODE_GET {
            SHADOW_ALLOW_READ
        } else if method_code == METHOD_CODE_POST {
            if is_readonly_graphql {
                SHADOW_ALLOW_READ
            } else {
                SHADOW_DENY_MUTATING_GRAPHQL
            }
        } else {
            SHADOW_DENY_OUTBOUND_WRITE
        }
    } else if method_code <= METHOD_CODE_PATCH {
        SHADOW_ALLOW_READ
    } else {
        SHADOW_DENY_OUTBOUND_WRITE
    }
}

pub open spec fn dual_layer_allow_spec(policy_code: u8, transport_code: u8) -> bool {
    policy_code == SHADOW_ALLOW_READ && transport_code == SHADOW_ALLOW_READ
}

pub open spec fn kill_switch_disable_allowed_spec(state: u8) -> bool {
    (state & SHADOW_KILL_SWITCH_BIT) == 0
}

pub open spec fn shadow_parity_bps_spec(matched: nat, total: nat) -> nat {
    if total == 0 {
        0
    } else {
        let capped = if matched > total { total } else { matched };
        (capped * 10000) / total
    }
}

pub proof fn lemma_shadow_mode_blocks_mutating_verbs(
    scope_registered: bool,
    is_https: bool,
    method_code: u8,
    is_readonly_graphql: bool,
    writes_authoritative_ref: bool,
)
    ensures
        (method_code == METHOD_CODE_PUT
            || method_code == METHOD_CODE_PATCH
            || method_code > METHOD_CODE_PATCH
            || (method_code == METHOD_CODE_POST && !is_readonly_graphql)
            || writes_authoritative_ref) ==>
            evaluate_shadow_write_gate_spec(
                true,
                scope_registered,
                is_https,
                method_code,
                is_readonly_graphql,
                writes_authoritative_ref,
            ) != SHADOW_ALLOW_READ,
{
}

pub proof fn lemma_shadow_allow_requires_https_registered_readonly(
    scope_registered: bool,
    is_https: bool,
    method_code: u8,
    is_readonly_graphql: bool,
    writes_authoritative_ref: bool,
)
    ensures
        evaluate_shadow_write_gate_spec(
            true,
            scope_registered,
            is_https,
            method_code,
            is_readonly_graphql,
            writes_authoritative_ref,
        ) == SHADOW_ALLOW_READ ==>
            (scope_registered
                && is_https
                && !writes_authoritative_ref
                && (method_code == METHOD_CODE_GET
                    || (method_code == METHOD_CODE_POST && is_readonly_graphql))),
{
}

pub proof fn lemma_unknown_scope_and_http_always_denied(
    shadow_mode: bool,
    is_https: bool,
    method_code: u8,
    is_readonly_graphql: bool,
    writes_authoritative_ref: bool,
)
    ensures
        evaluate_shadow_write_gate_spec(
            shadow_mode,
            false,
            is_https,
            method_code,
            is_readonly_graphql,
            writes_authoritative_ref,
        ) == SHADOW_DENY_UNKNOWN_SCOPE,
        evaluate_shadow_write_gate_spec(
            shadow_mode,
            true,
            false,
            method_code,
            is_readonly_graphql,
            writes_authoritative_ref,
        ) == SHADOW_DENY_NON_HTTPS,
{
}

pub proof fn lemma_dual_layer_blocks_if_either_layer_denies(
    policy_code: u8,
    transport_code: u8,
)
    ensures
        (policy_code != SHADOW_ALLOW_READ || transport_code != SHADOW_ALLOW_READ) ==>
            !dual_layer_allow_spec(policy_code, transport_code),
{
}

pub proof fn lemma_kill_switch_latch_absorbing(state: u8)
    ensures
        !kill_switch_disable_allowed_spec(state | SHADOW_KILL_SWITCH_BIT),
        ((state | SHADOW_MODE_BIT | SHADOW_KILL_SWITCH_BIT) & SHADOW_MODE_BIT) != 0,
{
    assert(((state | 0x02u8) & 0x02u8) != 0u8) by (bit_vector);
    assert(((state | 0x01u8 | 0x02u8) & 0x01u8) != 0u8) by (bit_vector);
}

pub proof fn lemma_shadow_parity_bps_bounded(matched: nat, total: nat)
    ensures
        shadow_parity_bps_spec(matched, total) <= 10000,
        total == 0 ==> shadow_parity_bps_spec(matched, total) == 0,
{
    if total > 0 {
        let capped = if matched > total { total } else { matched };
        assert(capped <= total);
        assert(capped * 10000 <= total * 10000) by (nonlinear_arith)
            requires
                capped <= total,
        ;
        assert((capped * 10000) / total <= 10000) by (nonlinear_arith)
            requires
                total > 0,
                capped * 10000 <= total * 10000,
        ;
    }
}

pub proof fn lemma_nine_registered_scopes()
    ensures
        SHADOW_SCOPE_COUNT == 9,
{
}

fn main() {}

} // verus!
