//! Standalone Verus model for `elynix-hs` (`DAB-3295`, Milestone M48.4).
//!
//! Models GHC 9.12+ version gating, bounded subprocess timeout clamping,
//! schema wire bounds, and single-word `AtomicOracleLatch` packing and fault
//! absorption.

#[allow(unused_imports)]
use vstd::prelude::*;

verus! {

pub spec const MIN_GHC_MAJOR: u32 = 9;
pub spec const MIN_GHC_MINOR: u32 = 12;
pub spec const MAX_GHC_TIMEOUT_MS: u64 = 30_000;
pub spec const MAX_WIRE_BYTES: usize = 262_144;
pub spec const MAX_JSON_DEPTH: usize = 32;
pub spec const MAX_STRING_BYTES: usize = 4_096;
pub spec const MAX_JSON_NODES: usize = 16_384;

pub spec const ORACLE_FAULT_BIT: u64 = 0x8000_0000_0000_0000;
pub spec const ORACLE_MISMATCH_SHIFT: u64 = 32;
pub spec const ORACLE_MISMATCH_MASK: u32 = 0x7FFF_FFFF;
pub spec const ORACLE_VERIFIED_MASK: u32 = 0xFFFF_FFFF;

pub open spec fn is_supported_ghc(major: u32, minor: u32) -> bool {
    major > MIN_GHC_MAJOR || (major == MIN_GHC_MAJOR && minor >= MIN_GHC_MINOR)
}

pub open spec fn clamp_timeout(req: u64) -> u64 {
    if req > MAX_GHC_TIMEOUT_MS {
        MAX_GHC_TIMEOUT_MS
    } else if req == 0 {
        1
    } else {
        req
    }
}

pub open spec fn pack_oracle(verified: u32, mismatches: u32, faulted: bool) -> u64 {
    let f: u64 = if faulted { ORACLE_FAULT_BIT } else { 0u64 };
    let m: u64 = ((mismatches & ORACLE_MISMATCH_MASK) as u64) << ORACLE_MISMATCH_SHIFT;
    f | m | (verified as u64)
}

pub open spec fn unpack_fault(raw: u64) -> bool {
    (raw & ORACLE_FAULT_BIT) != 0
}

pub open spec fn unpack_mismatches(raw: u64) -> u32 {
    ((raw >> ORACLE_MISMATCH_SHIFT) as u32) & ORACLE_MISMATCH_MASK
}

pub open spec fn unpack_verified(raw: u64) -> u32 {
    (raw as u32) & ORACLE_VERIFIED_MASK
}

proof fn lemma_ghc_9_11_rejected()
    ensures !is_supported_ghc(9, 11)
{
}

proof fn lemma_ghc_9_12_accepted()
    ensures is_supported_ghc(9, 12)
{
}

proof fn lemma_ghc_10_0_accepted()
    ensures is_supported_ghc(10, 0)
{
}

proof fn lemma_timeout_bounds(req: u64)
    ensures 1 <= clamp_timeout(req) && clamp_timeout(req) <= MAX_GHC_TIMEOUT_MS
{
}

proof fn lemma_oracle_fault_absorbing(raw: u64)
    ensures unpack_fault(raw | ORACLE_FAULT_BIT)
{
    assert((raw | ORACLE_FAULT_BIT) & ORACLE_FAULT_BIT == ORACLE_FAULT_BIT) by (bit_vector);
}

proof fn lemma_oracle_round_trip(verified: u32, mismatches: u32, faulted: bool)
    ensures
        unpack_fault(pack_oracle(verified, mismatches, faulted)) == faulted,
        unpack_mismatches(pack_oracle(verified, mismatches, faulted)) == (mismatches & ORACLE_MISMATCH_MASK),
        unpack_verified(pack_oracle(verified, mismatches, faulted)) == verified,
{
    let f: u64 = if faulted { ORACLE_FAULT_BIT } else { 0u64 };
    assert(((f | (((mismatches & ORACLE_MISMATCH_MASK) as u64) << 32) | (verified as u64)) & ORACLE_FAULT_BIT) == f)
        by (bit_vector)
        requires f == 0u64 || f == ORACLE_FAULT_BIT;
    assert((((f | (((mismatches & ORACLE_MISMATCH_MASK) as u64) << 32) | (verified as u64)) >> 32) as u32)
        & ORACLE_MISMATCH_MASK == (mismatches & ORACLE_MISMATCH_MASK))
        by (bit_vector)
        requires f == 0u64 || f == ORACLE_FAULT_BIT;
    assert(((f | (((mismatches & ORACLE_MISMATCH_MASK) as u64) << 32) | (verified as u64)) as u32)
        & ORACLE_VERIFIED_MASK == verified)
        by (bit_vector)
        requires f == 0u64 || f == ORACLE_FAULT_BIT;
}

proof fn lemma_wire_bounds()
    ensures
        MAX_WIRE_BYTES == 262_144,
        MAX_JSON_DEPTH == 32,
        MAX_STRING_BYTES == 4_096,
        MAX_JSON_NODES == 16_384,
{
}

fn main() {}

} // verus!
