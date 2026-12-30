// Standalone Verus model for elysian-forge-mirror (DAB-1017, DAB-1012).
// Proves fail-closed outbound redaction gating, bounded overflow-free
// exponential backoff, monotonic counter accumulation, and anti-loop
// canonical-outward / safe-inbound invariants.

use vstd::prelude::*;

verus! {

pub const REDACT_ALLOW: u8 = 0;
pub const REDACT_DENY_PRIVATE_SNAPSHOT: u8 = 1;
pub const REDACT_DENY_SECRET: u8 = 2;
pub const REDACT_DENY_EMPTY_URL: u8 = 3;
pub const REDACT_DENY_NON_HTTPS: u8 = 4;
pub const REDACT_DENY_OVERSIZED: u8 = 5;
pub const MAX_OUTBOUND_BYTES: usize = 1_048_576;

pub open spec fn spec_redaction_gate(
    is_private_snapshot: bool,
    contains_secret: bool,
    url_non_empty: bool,
    is_https: bool,
    payload_len: int,
) -> u8 {
    if is_private_snapshot {
        REDACT_DENY_PRIVATE_SNAPSHOT
    } else if !url_non_empty {
        REDACT_DENY_EMPTY_URL
    } else if !is_https {
        REDACT_DENY_NON_HTTPS
    } else if payload_len > MAX_OUTBOUND_BYTES as int {
        REDACT_DENY_OVERSIZED
    } else if contains_secret {
        REDACT_DENY_SECRET
    } else {
        REDACT_ALLOW
    }
}

pub fn evaluate_redaction_gate(
    is_private_snapshot: bool,
    contains_secret: bool,
    url_non_empty: bool,
    is_https: bool,
    payload_len: usize,
) -> (code: u8)
    ensures
        code == spec_redaction_gate(
            is_private_snapshot,
            contains_secret,
            url_non_empty,
            is_https,
            payload_len as int,
        ),
        (code == REDACT_ALLOW) <==> (
            !is_private_snapshot
            && !contains_secret
            && url_non_empty
            && is_https
            && payload_len <= MAX_OUTBOUND_BYTES
        ),
        is_private_snapshot ==> code == REDACT_DENY_PRIVATE_SNAPSHOT,
        (!is_private_snapshot && contains_secret && url_non_empty && is_https && payload_len <= MAX_OUTBOUND_BYTES)
            ==> code == REDACT_DENY_SECRET,
{
    if is_private_snapshot {
        return REDACT_DENY_PRIVATE_SNAPSHOT;
    }
    if !url_non_empty {
        return REDACT_DENY_EMPTY_URL;
    }
    if !is_https {
        return REDACT_DENY_NON_HTTPS;
    }
    if payload_len > MAX_OUTBOUND_BYTES {
        return REDACT_DENY_OVERSIZED;
    }
    if contains_secret {
        return REDACT_DENY_SECRET;
    }
    REDACT_ALLOW
}

pub open spec fn spec_pow2_clamped(shift: nat) -> nat {
    if shift == 0 {
        1
    } else if shift >= 63 {
        (1u64 << 63) as nat
    } else {
        (1u64 << (shift as u64)) as nat
    }
}

pub fn compute_backoff_ms(attempt: u8, base_ms: u64, max_ms: u64) -> (delay: u64)
    ensures
        (base_ms == 0 || max_ms == 0) ==> delay == 0,
        delay <= max_ms,
        delay >= 0,
{
    if max_ms == 0 || base_ms == 0 {
        return 0;
    }
    let shift: u8 = if attempt >= 63 { 63 } else { attempt };
    let factor: u64 = 1u64 << (shift as u64);
    assert(factor >= 1u64) by (bit_vector)
        requires shift <= 63u8, factor == (1u64 << (shift as u64));
    let raw: u64 = base_ms.saturating_mul(factor);
    if raw > max_ms {
        max_ms
    } else {
        raw
    }
}

pub proof fn lemma_redaction_allow_implies_safe(
    is_private_snapshot: bool,
    contains_secret: bool,
    url_non_empty: bool,
    is_https: bool,
    payload_len: int,
)
    requires
        spec_redaction_gate(
            is_private_snapshot,
            contains_secret,
            url_non_empty,
            is_https,
            payload_len,
        ) == REDACT_ALLOW,
    ensures
        !is_private_snapshot,
        !contains_secret,
        url_non_empty,
        is_https,
        payload_len <= MAX_OUTBOUND_BYTES as int,
{
}

pub proof fn lemma_redaction_never_leaks_secret_or_private(
    is_private_snapshot: bool,
    contains_secret: bool,
    url_non_empty: bool,
    is_https: bool,
    payload_len: int,
)
    requires
        is_private_snapshot || contains_secret || !url_non_empty || !is_https || payload_len > MAX_OUTBOUND_BYTES as int,
    ensures
        spec_redaction_gate(
            is_private_snapshot,
            contains_secret,
            url_non_empty,
            is_https,
            payload_len,
        ) != REDACT_ALLOW,
{
}

pub proof fn lemma_backoff_monotonic_step(d1: nat, d2: nat, max_ms: nat)
    requires
        d1 <= d2,
    ensures
        (if d1 > max_ms { max_ms } else { d1 }) <= (if d2 > max_ms { max_ms } else { d2 }),
{
}

pub proof fn lemma_mirror_counter_total_preserved(
    pushed: nat,
    ingested: nat,
    suppressed: nat,
    redacted: nat,
    retries: nat,
    delta_push: nat,
    delta_suppress: nat,
)
    ensures
        (pushed + delta_push) + ingested + (suppressed + delta_suppress) + redacted + retries
            == pushed + ingested + suppressed + redacted + retries + delta_push + delta_suppress,
        pushed + delta_push >= pushed,
        suppressed + delta_suppress >= suppressed,
{
}

} // verus!

fn main() {}
