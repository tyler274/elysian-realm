//! Standalone Verus model for `elynix-dep` (`DAB-3294`, Milestone M48.3).
//!
//! Covers QTT semiring laws and usage soundness, step-budget bounds,
//! universe/row/document caps, and `AtomicDepEpoch` single-word packing and
//! fault absorption.

#[allow(unused_imports)]
use vstd::prelude::*;

verus! {

pub spec const MAX_UNIVERSE_LEVEL: u32 = 8;
pub spec const MAX_NBE_STEPS: usize = 4096;
pub spec const MAX_DEPTH: usize = 128;
pub spec const MAX_ROW_FIELDS: usize = 64;
pub spec const MAX_OPEN_DOCS: usize = 64;

pub spec const DEP_FAULT_BIT: u64 = 0x8000_0000_0000_0000;
pub spec const DEP_EPOCH_SHIFT: u64 = 32;
pub spec const DEP_EPOCH_MASK: u32 = 0x7FFF_FFFF;
pub spec const DEP_HITS_MASK: u32 = 0xFFFF_FFFF;

#[derive(PartialEq, Eq)]
pub enum Mult {
    Zero,
    One,
    Omega,
}

pub open spec fn mult_add(a: Mult, b: Mult) -> Mult {
    match (a, b) {
        (Mult::Zero, q) => q,
        (q, Mult::Zero) => q,
        (Mult::One, Mult::One) => Mult::Omega,
        (Mult::Omega, _) => Mult::Omega,
        (_, Mult::Omega) => Mult::Omega,
    }
}

pub open spec fn mult_mul(a: Mult, b: Mult) -> Mult {
    match (a, b) {
        (Mult::Zero, _) => Mult::Zero,
        (_, Mult::Zero) => Mult::Zero,
        (Mult::One, q) => q,
        (q, Mult::One) => q,
        (Mult::Omega, Mult::Omega) => Mult::Omega,
    }
}

pub open spec fn allows_usage(decl: Mult, used: Mult) -> bool {
    match decl {
        Mult::Zero => used == Mult::Zero,
        Mult::One => used == Mult::One,
        Mult::Omega => true,
    }
}

pub open spec fn clamp_budget(limit: usize) -> usize {
    if limit > MAX_NBE_STEPS { MAX_NBE_STEPS } else { limit }
}

pub open spec fn pack_epoch(rev: u32, hits: u32, faulted: bool) -> u64 {
    let f: u64 = if faulted { DEP_FAULT_BIT } else { 0u64 };
    let r: u64 = ((rev & DEP_EPOCH_MASK) as u64) << DEP_EPOCH_SHIFT;
    f | r | (hits as u64)
}

pub open spec fn unpack_faulted(raw: u64) -> bool {
    (raw & DEP_FAULT_BIT) != 0
}

pub open spec fn unpack_rev(raw: u64) -> u32 {
    ((raw >> DEP_EPOCH_SHIFT) as u32) & DEP_EPOCH_MASK
}

pub open spec fn unpack_hits(raw: u64) -> u32 {
    (raw as u32) & DEP_HITS_MASK
}

proof fn lemma_mult_add_comm(a: Mult, b: Mult)
    ensures mult_add(a, b) == mult_add(b, a)
{
}

proof fn lemma_mult_add_assoc(a: Mult, b: Mult, c: Mult)
    ensures mult_add(mult_add(a, b), c) == mult_add(a, mult_add(b, c))
{
}

proof fn lemma_mult_mul_comm(a: Mult, b: Mult)
    ensures mult_mul(a, b) == mult_mul(b, a)
{
}

proof fn lemma_mult_mul_zero_absorbs(a: Mult)
    ensures mult_mul(Mult::Zero, a) == Mult::Zero && mult_mul(a, Mult::Zero) == Mult::Zero
{
}

proof fn lemma_mult_mul_one_id(a: Mult)
    ensures mult_mul(Mult::One, a) == a && mult_mul(a, Mult::One) == a
{
}

proof fn lemma_allows_zero_only_erased(used: Mult)
    ensures allows_usage(Mult::Zero, used) <==> used == Mult::Zero
{
}

proof fn lemma_allows_one_exact(used: Mult)
    ensures allows_usage(Mult::One, used) <==> used == Mult::One
{
}

proof fn lemma_allows_omega_any(used: Mult)
    ensures allows_usage(Mult::Omega, used)
{
}

proof fn lemma_budget_bounded(limit: usize)
    ensures clamp_budget(limit) <= MAX_NBE_STEPS
{
}

proof fn lemma_budget_monotone(a: usize, b: usize)
    requires a <= b
    ensures clamp_budget(a) <= clamp_budget(b)
{
}

proof fn lemma_epoch_fault_absorbing(raw: u64)
    ensures unpack_faulted(raw | DEP_FAULT_BIT)
{
    assert((raw | DEP_FAULT_BIT) & DEP_FAULT_BIT == DEP_FAULT_BIT) by (bit_vector);
}

proof fn lemma_epoch_round_trip(rev: u32, hits: u32, faulted: bool)
    ensures
        unpack_faulted(pack_epoch(rev, hits, faulted)) == faulted,
        unpack_rev(pack_epoch(rev, hits, faulted)) == (rev & DEP_EPOCH_MASK),
        unpack_hits(pack_epoch(rev, hits, faulted)) == hits,
{
    let f: u64 = if faulted { DEP_FAULT_BIT } else { 0u64 };
    assert(((f | (((rev & DEP_EPOCH_MASK) as u64) << 32) | (hits as u64)) & DEP_FAULT_BIT) == f)
        by (bit_vector)
        requires f == 0u64 || f == DEP_FAULT_BIT;
    assert((((f | (((rev & DEP_EPOCH_MASK) as u64) << 32) | (hits as u64)) >> 32) as u32) & DEP_EPOCH_MASK
        == (rev & DEP_EPOCH_MASK))
        by (bit_vector)
        requires f == 0u64 || f == DEP_FAULT_BIT;
    assert(((f | (((rev & DEP_EPOCH_MASK) as u64) << 32) | (hits as u64)) as u32) & DEP_HITS_MASK == hits)
        by (bit_vector)
        requires f == 0u64 || f == DEP_FAULT_BIT;
}

proof fn lemma_caps_positive()
    ensures
        MAX_UNIVERSE_LEVEL == 8,
        MAX_NBE_STEPS == 4096,
        MAX_DEPTH == 128,
        MAX_ROW_FIELDS == 64,
        MAX_OPEN_DOCS == 64,
{
}

fn main() {}

} // verus!
