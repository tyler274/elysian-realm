// Verus invariants for Wave 74 Track 74I (DAB-1300 / DAB-586 / DAB-1252):
// proof-citation tooltip URI scheme allowlisting, path-character safety,
// legacy Verus slash-zero rejection, and Whispersync narration-segment
// timing monotonicity and non-overlap.
//
// Pure model-bound verification with zero assume/admit/external_body escapes.

use vstd::prelude::*;

verus! {

pub spec const MAX_PROOF_URI_LEN: nat = 512;
pub spec const MAX_PROOF_SYMBOL_LEN: nat = 128;

pub const SCHEME_VERUS: u8 = 1;
pub const SCHEME_KANI: u8 = 2;
pub const SCHEME_LOOM: u8 = 3;
pub const SCHEME_LEAN: u8 = 4;

pub open spec fn is_allowed_proof_scheme(scheme: u8) -> bool {
    scheme == SCHEME_VERUS
        || scheme == SCHEME_KANI
        || scheme == SCHEME_LOOM
        || scheme == SCHEME_LEAN
}

pub open spec fn is_safe_uri_byte(b: u8) -> bool {
    b > 0x20u8
        && b != 0x7fu8
        && b != b'"'
        && b != b'\''
        && b != b'<'
        && b != b'>'
        && b != b'\\'
        && b != b'`'
        && b != b'?'
}

pub open spec fn is_ascii_digit(b: u8) -> bool {
    b >= b'0' && b <= b'9'
}

pub open spec fn is_legacy_slash_zero_triple(b0: u8, b1: u8, b2: u8, tail_is_digit: bool) -> bool {
    is_ascii_digit(b0) && b1 == b'/' && b2 == b'0' && !tail_is_digit
}

pub open spec fn valid_segment(start_ms: nat, end_ms: nat) -> bool {
    start_ms < end_ms
}

pub open spec fn valid_pair(s0: nat, e0: nat, s1: nat, e1: nat) -> bool {
    valid_segment(s0, e0) && valid_segment(s1, e1) && e0 <= s1
}

pub open spec fn valid_triple(s0: nat, e0: nat, s1: nat, e1: nat, s2: nat, e2: nat) -> bool {
    valid_pair(s0, e0, s1, e1) && valid_pair(s1, e1, s2, e2)
}

pub open spec fn segment_duration_u64_ok(start_ms: u64, end_ms: u64) -> bool {
    start_ms < end_ms && (end_ms - start_ms) > 0
}

pub proof fn proof_scheme_allowlist_exact(scheme: u8)
    ensures
        is_allowed_proof_scheme(scheme) <==> (
            scheme == SCHEME_VERUS
                || scheme == SCHEME_KANI
                || scheme == SCHEME_LOOM
                || scheme == SCHEME_LEAN
        ),
{
}

pub proof fn proof_scheme_rejects_zero_and_unknown(scheme: u8)
    requires
        scheme == 0u8 || scheme > 4u8,
    ensures
        !is_allowed_proof_scheme(scheme),
{
}

pub proof fn proof_uri_byte_rejects_controls_and_breakouts(b: u8)
    requires
        b <= 0x20u8
            || b == 0x7fu8
            || b == b'"'
            || b == b'\''
            || b == b'<'
            || b == b'>'
            || b == b'\\'
            || b == b'`'
            || b == b'?',
    ensures
        !is_safe_uri_byte(b),
{
}

pub proof fn proof_uri_byte_accepts_alnum(b: u8)
    requires
        (b >= b'a' && b <= b'z')
            || (b >= b'A' && b <= b'Z')
            || is_ascii_digit(b),
    ensures
        is_safe_uri_byte(b),
{
}

pub proof fn proof_uri_length_bound(len: nat)
    requires
        len == 0 || len > MAX_PROOF_URI_LEN,
    ensures
        !(len > 0 && len <= MAX_PROOF_URI_LEN),
{
}

pub proof fn proof_symbol_length_bound(len: nat)
    requires
        len > MAX_PROOF_SYMBOL_LEN,
    ensures
        len > 128,
{
}

pub proof fn proof_legacy_slash_zero_flags_digit_slash_zero(b0: u8)
    requires
        is_ascii_digit(b0),
    ensures
        is_legacy_slash_zero_triple(b0, b'/', b'0', false),
{
}

pub proof fn proof_legacy_slash_zero_allows_multi_digit_denom(b0: u8)
    ensures
        !is_legacy_slash_zero_triple(b0, b'/', b'0', true),
{
}

pub proof fn proof_narration_pair_disjoint_and_strict(s0: nat, e0: nat, s1: nat, e1: nat)
    requires
        valid_pair(s0, e0, s1, e1),
    ensures
        s0 < e0,
        e0 <= s1,
        s1 < e1,
        s0 < s1,
        e0 < e1,
{
}

pub proof fn proof_narration_pair_rejects_overlap(s0: nat, e0: nat, s1: nat, e1: nat)
    requires
        s1 < e0,
    ensures
        !valid_pair(s0, e0, s1, e1),
{
}

pub proof fn proof_narration_triple_transitive(
    s0: nat,
    e0: nat,
    s1: nat,
    e1: nat,
    s2: nat,
    e2: nat,
)
    requires
        valid_triple(s0, e0, s1, e1, s2, e2),
    ensures
        s0 < s2,
        e0 <= s2,
        e0 < e2,
{
}

pub proof fn proof_segment_duration_u64_no_underflow(start_ms: u64, end_ms: u64)
    requires
        start_ms < end_ms,
    ensures
        segment_duration_u64_ok(start_ms, end_ms),
        (end_ms as int) - (start_ms as int) >= 1,
{
}

} // verus!

fn main() {}
