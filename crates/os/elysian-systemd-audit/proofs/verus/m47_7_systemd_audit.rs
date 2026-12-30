use vstd::prelude::*;

verus! {

pub const AUDIT_FAULT_BIT: u64 = 0x8000_0000_0000_0000;
pub const AUDIT_EPOCH_SHIFT: u32 = 32;
pub const AUDIT_EPOCH_MASK: u64 = 0x7FFF_FFFF;
pub const AUDIT_COUNT_MASK: u64 = 0xFFFF_FFFF;
pub const MAX_AUDIT_PROBES: u64 = 128;
pub const MAX_M47_CRATES: u64 = 12;

pub open spec fn validate_audit_batch_spec(crates: u64, probes: u64) -> bool {
    crates > 0 && crates <= MAX_M47_CRATES && probes > 0 && probes <= MAX_AUDIT_PROBES
}

pub open spec fn pack_audit_latch_spec(faulted: bool, epoch: u64, count: u64) -> u64 {
    let f: u64 = if faulted { AUDIT_FAULT_BIT } else { 0u64 };
    let e: u64 = (epoch & AUDIT_EPOCH_MASK) << AUDIT_EPOCH_SHIFT;
    let c: u64 = count & AUDIT_COUNT_MASK;
    f | e | c
}

pub open spec fn unpack_fault(word: u64) -> bool {
    (word & AUDIT_FAULT_BIT) != 0
}

pub open spec fn unpack_epoch(word: u64) -> u64 {
    (word >> AUDIT_EPOCH_SHIFT) & AUDIT_EPOCH_MASK
}

pub open spec fn unpack_count(word: u64) -> u64 {
    word & AUDIT_COUNT_MASK
}

pub fn validate_audit_batch(crates: u64, probes: u64) -> (res: bool)
    ensures res == validate_audit_batch_spec(crates, probes),
{
    crates > 0 && crates <= MAX_M47_CRATES && probes > 0 && probes <= MAX_AUDIT_PROBES
}

pub fn pack_audit_latch(faulted: bool, epoch: u64, count: u64) -> (word: u64)
    ensures
        word == pack_audit_latch_spec(faulted, epoch, count),
        unpack_fault(word) == faulted,
        unpack_epoch(word) == (epoch & AUDIT_EPOCH_MASK),
        unpack_count(word) == (count & AUDIT_COUNT_MASK),
{
    let f: u64 = if faulted { AUDIT_FAULT_BIT } else { 0u64 };
    let e: u64 = (epoch & AUDIT_EPOCH_MASK) << AUDIT_EPOCH_SHIFT;
    let c: u64 = count & AUDIT_COUNT_MASK;
    let word = f | e | c;
    proof {
        assert(unpack_fault(word) == faulted) by (bit_vector)
            requires
                f == (if faulted { 0x8000_0000_0000_0000u64 } else { 0u64 }),
                e == ((epoch & 0x7FFF_FFFFu64) << 32u32),
                c == (count & 0xFFFF_FFFFu64),
                word == (f | e | c);
        assert(unpack_epoch(word) == (epoch & 0x7FFF_FFFFu64)) by (bit_vector)
            requires
                f == (if faulted { 0x8000_0000_0000_0000u64 } else { 0u64 }),
                e == ((epoch & 0x7FFF_FFFFu64) << 32u32),
                c == (count & 0xFFFF_FFFFu64),
                word == (f | e | c);
        assert(unpack_count(word) == (count & 0xFFFF_FFFFu64)) by (bit_vector)
            requires
                f == (if faulted { 0x8000_0000_0000_0000u64 } else { 0u64 }),
                e == ((epoch & 0x7FFF_FFFFu64) << 32u32),
                c == (count & 0xFFFF_FFFFu64),
                word == (f | e | c);
    }
    word
}

pub proof fn lemma_fault_bit_absorbing(word: u64)
    ensures unpack_fault(word | AUDIT_FAULT_BIT) == true,
{
    assert(((word | 0x8000_0000_0000_0000u64) & 0x8000_0000_0000_0000u64) != 0) by (bit_vector);
}

pub proof fn lemma_batch_zero_rejected()
    ensures
        !validate_audit_batch_spec(0, 1),
        !validate_audit_batch_spec(1, 0),
        !validate_audit_batch_spec(13u64, 1u64),
        !validate_audit_batch_spec(1u64, 129u64),
{
}

pub fn main() {}

}
