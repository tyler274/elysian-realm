//! Verus invariants for `crates/elysian-release-guard/src/crates_io_burst.rs`
//! (`DAB-1649`, `M35.3`): burst sizing bounds, HTTP 429 retry-after clamping,
//! and single-word `AtomicBurstLedger` bit-vector layout and absorbing fault.

use vstd::prelude::*;

verus! {

pub const DEFAULT_BURST_SIZE: usize = 5;
pub const MAX_BURST_SIZE: usize = 5;
pub const DEFAULT_RETRY_AFTER_SECS: u64 = 60;
pub const MAX_RETRY_AFTER_SECS: u64 = 3600;
pub const MAX_STDERR_SCAN_BYTES: usize = 1_048_576;
pub const MAX_TIER_INDEX: u8 = 7;
pub const LEDGER_FAULT_BIT: u64 = 0x8000_0000_0000_0000u64;
pub const LEDGER_COUNT_MASK: u64 = 0x001F_FFFFu64;
pub const LEDGER_SKIP_SHIFT: u32 = 21;
pub const LEDGER_PUB_SHIFT: u32 = 42;

pub open spec fn spec_burst_size_valid(sz: usize) -> bool {
    sz >= 1 && sz <= MAX_BURST_SIZE
}

pub open spec fn spec_clamp_retry(raw: u64) -> u64 {
    if raw == 0u64 {
        DEFAULT_RETRY_AFTER_SECS
    } else if raw > MAX_RETRY_AFTER_SECS {
        MAX_RETRY_AFTER_SECS
    } else {
        raw
    }
}

pub open spec fn spec_pack_ledger(faulted: bool, p: u32, s: u32, r: u32) -> u64 {
    let base: u64 = ((p as u64 & 0x001F_FFFFu64) << 42u64)
        | ((s as u64 & 0x001F_FFFFu64) << 21u64)
        | (r as u64 & 0x001F_FFFFu64);
    if faulted { base | 0x8000_0000_0000_0000u64 } else { base }
}

pub open spec fn spec_can_record(faulted: bool, count: u32) -> bool {
    !faulted && (count as u64) < LEDGER_COUNT_MASK
}

proof fn proof_burst_ledger_fields_disjoint()
    ensures
        (LEDGER_FAULT_BIT & (LEDGER_COUNT_MASK << 42u64)) == 0u64,
        (LEDGER_FAULT_BIT & (LEDGER_COUNT_MASK << 21u64)) == 0u64,
        (LEDGER_FAULT_BIT & LEDGER_COUNT_MASK) == 0u64,
        ((LEDGER_COUNT_MASK << 42u64) & (LEDGER_COUNT_MASK << 21u64)) == 0u64,
        ((LEDGER_COUNT_MASK << 42u64) & LEDGER_COUNT_MASK) == 0u64,
        ((LEDGER_COUNT_MASK << 21u64) & LEDGER_COUNT_MASK) == 0u64,
        (LEDGER_FAULT_BIT
            | (LEDGER_COUNT_MASK << 42u64)
            | (LEDGER_COUNT_MASK << 21u64)
            | LEDGER_COUNT_MASK) == u64::MAX,
{
    assert((0x8000_0000_0000_0000u64 & (0x001F_FFFFu64 << 42u64)) == 0u64) by (bit_vector);
    assert((0x8000_0000_0000_0000u64 & (0x001F_FFFFu64 << 21u64)) == 0u64) by (bit_vector);
    assert((0x8000_0000_0000_0000u64 & 0x001F_FFFFu64) == 0u64) by (bit_vector);
    assert(((0x001F_FFFFu64 << 42u64) & (0x001F_FFFFu64 << 21u64)) == 0u64) by (bit_vector);
    assert(((0x001F_FFFFu64 << 42u64) & 0x001F_FFFFu64) == 0u64) by (bit_vector);
    assert(((0x001F_FFFFu64 << 21u64) & 0x001F_FFFFu64) == 0u64) by (bit_vector);
    assert((0x8000_0000_0000_0000u64
        | (0x001F_FFFFu64 << 42u64)
        | (0x001F_FFFFu64 << 21u64)
        | 0x001F_FFFFu64) == u64::MAX) by (bit_vector);
}

proof fn proof_burst_ledger_roundtrip(faulted: bool, p: u32, s: u32, r: u32)
    ensures
        ((spec_pack_ledger(faulted, p, s, r) & LEDGER_FAULT_BIT) != 0u64) == faulted,
        ((spec_pack_ledger(faulted, p, s, r) >> 42u64) & LEDGER_COUNT_MASK) == (p as u64 & LEDGER_COUNT_MASK),
        ((spec_pack_ledger(faulted, p, s, r) >> 21u64) & LEDGER_COUNT_MASK) == (s as u64 & LEDGER_COUNT_MASK),
        (spec_pack_ledger(faulted, p, s, r) & LEDGER_COUNT_MASK) == (r as u64 & LEDGER_COUNT_MASK),
{
    let base: u64 = ((p as u64 & 0x001F_FFFFu64) << 42u64)
        | ((s as u64 & 0x001F_FFFFu64) << 21u64)
        | (r as u64 & 0x001F_FFFFu64);
    let w: u64 = if faulted { base | 0x8000_0000_0000_0000u64 } else { base };
    assert(((w & 0x8000_0000_0000_0000u64) != 0u64) == faulted) by (bit_vector)
        requires
            base == (((p as u64 & 0x001F_FFFFu64) << 42u64)
                | ((s as u64 & 0x001F_FFFFu64) << 21u64)
                | (r as u64 & 0x001F_FFFFu64)),
            w == (if faulted { base | 0x8000_0000_0000_0000u64 } else { base });
    assert(((w >> 42u64) & 0x001F_FFFFu64) == (p as u64 & 0x001F_FFFFu64)) by (bit_vector)
        requires
            base == (((p as u64 & 0x001F_FFFFu64) << 42u64)
                | ((s as u64 & 0x001F_FFFFu64) << 21u64)
                | (r as u64 & 0x001F_FFFFu64)),
            w == (if faulted { base | 0x8000_0000_0000_0000u64 } else { base });
    assert(((w >> 21u64) & 0x001F_FFFFu64) == (s as u64 & 0x001F_FFFFu64)) by (bit_vector)
        requires
            base == (((p as u64 & 0x001F_FFFFu64) << 42u64)
                | ((s as u64 & 0x001F_FFFFu64) << 21u64)
                | (r as u64 & 0x001F_FFFFu64)),
            w == (if faulted { base | 0x8000_0000_0000_0000u64 } else { base });
    assert((w & 0x001F_FFFFu64) == (r as u64 & 0x001F_FFFFu64)) by (bit_vector)
        requires
            base == (((p as u64 & 0x001F_FFFFu64) << 42u64)
                | ((s as u64 & 0x001F_FFFFu64) << 21u64)
                | (r as u64 & 0x001F_FFFFu64)),
            w == (if faulted { base | 0x8000_0000_0000_0000u64 } else { base });
}

proof fn proof_burst_ledger_fault_absorbing(count: u32)
    ensures
        !spec_can_record(true, count),
{
}

proof fn proof_burst_ledger_increment_bounded(count: u32)
    requires
        spec_can_record(false, count),
    ensures
        ((count as u64) + 1) <= LEDGER_COUNT_MASK,
{
}

proof fn proof_retry_after_always_bounded(raw: u64)
    ensures
        spec_clamp_retry(raw) >= 1u64,
        spec_clamp_retry(raw) <= MAX_RETRY_AFTER_SECS,
{
}

proof fn proof_default_burst_size_valid()
    ensures
        spec_burst_size_valid(DEFAULT_BURST_SIZE),
        !spec_burst_size_valid(0),
        !spec_burst_size_valid((MAX_BURST_SIZE + 1) as usize),
{
}

proof fn proof_eight_tiers_bounded()
    ensures
        MAX_TIER_INDEX == 7,
        MAX_STDERR_SCAN_BYTES == 1_048_576,
{
}

} // verus!

fn main() {}
