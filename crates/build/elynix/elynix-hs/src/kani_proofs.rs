//! Bounded zero-`kani::assume` Kani verification harnesses for `elynix-hs`.

use crate::bridge::{
    MAX_GHC_TIMEOUT_MS, MIN_GHC_MAJOR, MIN_GHC_MINOR, clamp_timeout_ms, is_supported_ghc_version,
};
use crate::latch::{
    ORACLE_FAULT_BIT, ORACLE_MISMATCH_MASK, pack_oracle_latch, unpack_oracle_latch,
};

#[kani::proof]
fn kani_ghc_version_gate_exact() {
    let major: u32 = kani::any();
    let minor: u32 = kani::any();
    let ok = is_supported_ghc_version(major, minor);
    assert_eq!(
        ok,
        major > MIN_GHC_MAJOR || (major == MIN_GHC_MAJOR && minor >= MIN_GHC_MINOR)
    );
}

#[kani::proof]
fn kani_timeout_clamp_bounded_and_nonzero() {
    let req: u64 = kani::any();
    let clamped = clamp_timeout_ms(req);
    assert!(clamped >= 1);
    assert!(clamped <= MAX_GHC_TIMEOUT_MS);
}

#[kani::proof]
fn kani_oracle_latch_pack_unpack_round_trip() {
    let verified: u32 = kani::any();
    let mismatches: u32 = kani::any();
    let faulted: bool = kani::any();
    let raw = pack_oracle_latch(verified, mismatches, faulted);
    let (v2, m2, f2) = unpack_oracle_latch(raw);
    assert_eq!(v2, verified);
    assert_eq!(m2, mismatches & ORACLE_MISMATCH_MASK);
    assert_eq!(f2, faulted);
}

#[kani::proof]
fn kani_oracle_latch_fault_absorbing() {
    let raw: u64 = kani::any();
    let (_, _, f) = unpack_oracle_latch(raw | ORACLE_FAULT_BIT);
    assert!(f);
}
