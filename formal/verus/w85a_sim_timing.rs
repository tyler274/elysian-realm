// Standalone Verus invariants for `elysian-sim` (Wave 85 Track 85A, DAB-1439).
// Zero verifier escapes. Run directly with `verus` (no `--crate-type=lib`).

use vstd::prelude::*;

verus! {

pub const MAX_SDF_DELAY_PS: u64 = 1_000_000_000_000;
pub const MAX_SIGNALS: usize = 65_536;
pub const MAX_GATES: usize = 65_536;
pub const MAX_DFFS: usize = 16_384;
pub const MAX_SDF_ENTRIES: usize = 16_384;
pub const MAX_SDF_DEPTH: usize = 32;
pub const MAX_TRACE_ID_LEN: usize = 64;
pub const CANCEL_BIT: u64 = 0x8000_0000_0000_0000;

#[derive(PartialEq, Eq)]
pub enum Logic4 {
    Zero,
    One,
    X,
    Z,
}

pub open spec fn not4_s(a: Logic4) -> Logic4 {
    match a {
        Logic4::Zero => Logic4::One,
        Logic4::One => Logic4::Zero,
        Logic4::X => Logic4::X,
        Logic4::Z => Logic4::X,
    }
}

pub open spec fn and4_s(a: Logic4, b: Logic4) -> Logic4 {
    match (a, b) {
        (Logic4::Zero, _) => Logic4::Zero,
        (_, Logic4::Zero) => Logic4::Zero,
        (Logic4::One, Logic4::One) => Logic4::One,
        _ => Logic4::X,
    }
}

pub open spec fn or4_s(a: Logic4, b: Logic4) -> Logic4 {
    match (a, b) {
        (Logic4::One, _) => Logic4::One,
        (_, Logic4::One) => Logic4::One,
        (Logic4::Zero, Logic4::Zero) => Logic4::Zero,
        _ => Logic4::X,
    }
}

pub open spec fn resolve4_s(a: Logic4, b: Logic4) -> Logic4 {
    match (a, b) {
        (Logic4::Z, other) => other,
        (other, Logic4::Z) => other,
        (Logic4::Zero, Logic4::Zero) => Logic4::Zero,
        (Logic4::One, Logic4::One) => Logic4::One,
        _ => Logic4::X,
    }
}

pub open spec fn valid_sdf_delay_s(min_ps: u64, typ_ps: u64, max_ps: u64) -> bool {
    min_ps <= typ_ps && typ_ps <= max_ps && max_ps <= MAX_SDF_DELAY_PS
}

pub open spec fn within_trace_cap_s(current: usize, added: usize, max_bytes: usize) -> bool {
    (current as int) + (added as int) <= (max_bytes as int)
}

pub open spec fn cancel_word_step_s(word: u64) -> u64 {
    word | CANCEL_BIT
}

pub open spec fn is_cancelled_s(word: u64) -> bool {
    (word & CANCEL_BIT) != 0
}

pub fn valid_sdf_delay(min_ps: u64, typ_ps: u64, max_ps: u64) -> (ok: bool)
    ensures
        ok == valid_sdf_delay_s(min_ps, typ_ps, max_ps),
{
    min_ps <= typ_ps && typ_ps <= max_ps && max_ps <= MAX_SDF_DELAY_PS
}

pub fn within_trace_byte_cap(current: usize, added: usize, max_bytes: usize) -> (ok: bool)
    ensures
        ok == within_trace_cap_s(current, added, max_bytes),
{
    match current.checked_add(added) {
        Some(total) => total <= max_bytes,
        None => false,
    }
}

proof fn lemma_resolve4_commutative(a: Logic4, b: Logic4)
    ensures
        resolve4_s(a, b) == resolve4_s(b, a),
{
}

proof fn lemma_resolve4_idempotent(a: Logic4)
    ensures
        resolve4_s(a, a) == a,
{
}

proof fn lemma_resolve4_identity_z(a: Logic4)
    ensures
        resolve4_s(a, Logic4::Z) == a,
        resolve4_s(Logic4::Z, a) == a,
{
}

proof fn lemma_resolve4_absorbing_x(a: Logic4)
    ensures
        resolve4_s(a, Logic4::X) == Logic4::X,
        resolve4_s(Logic4::X, a) == Logic4::X,
{
}

proof fn lemma_resolve4_contention_is_x()
    ensures
        resolve4_s(Logic4::Zero, Logic4::One) == Logic4::X,
        resolve4_s(Logic4::One, Logic4::Zero) == Logic4::X,
{
}

proof fn lemma_resolve4_associative(a: Logic4, b: Logic4, c: Logic4)
    ensures
        resolve4_s(resolve4_s(a, b), c) == resolve4_s(a, resolve4_s(b, c)),
{
}

proof fn lemma_demorgan_nand(a: Logic4, b: Logic4)
    ensures
        not4_s(and4_s(a, b)) == or4_s(not4_s(a), not4_s(b)),
{
}

proof fn lemma_demorgan_nor(a: Logic4, b: Logic4)
    ensures
        not4_s(or4_s(a, b)) == and4_s(not4_s(a), not4_s(b)),
{
}

proof fn lemma_and4_or4_dominators(a: Logic4)
    ensures
        and4_s(a, Logic4::Zero) == Logic4::Zero,
        or4_s(a, Logic4::One) == Logic4::One,
{
}

proof fn lemma_sdf_delay_rejects_inverted(min_ps: u64, typ_ps: u64, max_ps: u64)
    requires
        min_ps > typ_ps || typ_ps > max_ps || max_ps > MAX_SDF_DELAY_PS,
    ensures
        !valid_sdf_delay_s(min_ps, typ_ps, max_ps),
{
}

proof fn lemma_trace_cap_overflow_fails_closed(current: usize, added: usize, max_bytes: usize)
    requires
        (current as int) + (added as int) > (usize::MAX as int),
    ensures
        !within_trace_cap_s(current, added, max_bytes),
{
}

proof fn lemma_cancel_bit_absorbing(word: u64)
    ensures
        is_cancelled_s(cancel_word_step_s(word)),
        cancel_word_step_s(cancel_word_step_s(word)) == cancel_word_step_s(word),
{
    assert((word | CANCEL_BIT) & CANCEL_BIT == CANCEL_BIT) by (bit_vector);
    assert((word | CANCEL_BIT) | CANCEL_BIT == (word | CANCEL_BIT)) by (bit_vector);
}

fn main() {
    let _ = valid_sdf_delay(10, 20, 30);
    let _ = within_trace_byte_cap(10, 5, 100);
}

} // verus!
