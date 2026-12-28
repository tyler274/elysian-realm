//! Standalone Verus model for `elysian-systemd-oracle` (`DAB-2006`, Milestone M47.6).
//!
//! Run with: `verus formal/verus/m47_6_systemd_oracle.rs`.

use vstd::prelude::*;

verus! {

pub const MAX_ORACLE_SYMBOLS: usize = 4096;
pub const MAX_CLI_CASES: usize = 256;
pub const ORACLE_FAULT_BIT: u64 = 0x8000000000000000;
pub const ORACLE_EPOCH_SHIFT: u32 = 32;
pub const ORACLE_EPOCH_MASK: u32 = 0x7FFFFFFF;
pub const ORACLE_COUNT_MASK: u32 = 0xFFFFFFFF;

pub fn check_struct_layout_exact(
    expected_size: usize,
    expected_align: usize,
    actual_size: usize,
    actual_align: usize,
) -> (ok: bool)
    ensures
        ok <==> (expected_size == actual_size && expected_align == actual_align),
{
    expected_size == actual_size && expected_align == actual_align
}

pub fn check_errno_exact(expected: i32, actual: i32) -> (ok: bool)
    ensures
        ok <==> expected == actual,
{
    expected == actual
}

pub fn check_cli_result(rc_match: bool, stdout_match: bool) -> (passed: bool)
    ensures
        passed <==> (rc_match && stdout_match),
{
    rc_match && stdout_match
}

pub fn pack_latch_model(epoch: u32, count: u32, faulted: bool) -> (raw: u64)
    ensures
        ((raw & ORACLE_FAULT_BIT) != 0) == faulted,
        (((raw >> ORACLE_EPOCH_SHIFT) as u32) & ORACLE_EPOCH_MASK) == (epoch & ORACLE_EPOCH_MASK),
        ((raw as u32) & ORACLE_COUNT_MASK) == count,
{
    let fault: u64 = if faulted { ORACLE_FAULT_BIT } else { 0u64 };
    let ep: u64 = ((epoch & ORACLE_EPOCH_MASK) as u64) << ORACLE_EPOCH_SHIFT;
    let raw: u64 = fault | ep | (count as u64);
    assert(((raw & ORACLE_FAULT_BIT) != 0) == faulted) by (bit_vector)
        requires
            fault == (if faulted { 0x8000000000000000u64 } else { 0u64 }),
            ep == (((epoch & 0x7FFFFFFFu32) as u64) << 32u32),
            raw == (fault | ep | (count as u64));
    assert((((raw >> 32u32) as u32) & 0x7FFFFFFFu32) == (epoch & 0x7FFFFFFFu32)) by (bit_vector)
        requires
            fault == (if faulted { 0x8000000000000000u64 } else { 0u64 }),
            ep == (((epoch & 0x7FFFFFFFu32) as u64) << 32u32),
            raw == (fault | ep | (count as u64));
    assert(((raw as u32) & 0xFFFFFFFFu32) == count) by (bit_vector)
        requires
            fault == (if faulted { 0x8000000000000000u64 } else { 0u64 }),
            ep == (((epoch & 0x7FFFFFFFu32) as u64) << 32u32),
            raw == (fault | ep | (count as u64));
    raw
}

pub fn proof_systemd_oracle_smoke() {
    let s1 = check_struct_layout_exact(16, 8, 16, 8);
    assert(s1);
    let s2 = check_struct_layout_exact(16, 8, 24, 8);
    assert(!s2);
    let e1 = check_errno_exact(-22, -22);
    assert(e1);
    let c1 = check_cli_result(true, false);
    assert(!c1);
    let latched = pack_latch_model(2, 1, true);
    assert((latched & ORACLE_FAULT_BIT) != 0);
}

} // verus!

fn main() {}
