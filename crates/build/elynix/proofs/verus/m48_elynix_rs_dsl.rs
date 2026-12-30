//! Standalone Verus model for `elynix-rs-dsl` (`DAB-3293`, Milestone M48.2).
//!
//! Run with: `verus formal/verus/m48_elynix_rs_dsl.rs`.

use vstd::prelude::*;

verus! {

pub const MAX_DRV_ARGS: usize = 128;
pub const DSL_FAULT_BIT: u64 = 0x8000000000000000;
pub const DSL_EPOCH_SHIFT: u32 = 32;
pub const DSL_EPOCH_MASK: u32 = 0x7FFFFFFF;
pub const DSL_COUNT_MASK: u32 = 0xFFFFFFFF;

pub fn check_pci_allowed(vendor: u16, device: u16) -> (allowed: bool)
    ensures
        (vendor == 0x144du16 && device == 0xa80au16) ==> !allowed,
        (vendor == 0x144du16 && device == 0xa80cu16) ==> !allowed,
        allowed <==> !(vendor == 0x144du16 && (device == 0xa80au16 || device == 0xa80cu16)),
{
    !(vendor == 0x144du16 && (device == 0xa80au16 || device == 0xa80cu16))
}

pub fn check_args_count(arg_count: usize) -> (ok: bool)
    ensures
        ok <==> arg_count <= MAX_DRV_ARGS,
{
    arg_count <= MAX_DRV_ARGS
}

pub fn check_bare_root_denied(len: usize, first_byte: u8) -> (ok: bool)
    ensures
        (len == 0 || len == 1 || first_byte != 47u8) ==> !ok,
        ok <==> (len >= 2 && first_byte == 47u8),
{
    len >= 2 && first_byte == 47u8
}

pub fn pack_latch_model(epoch: u32, count: u32, faulted: bool) -> (raw: u64)
    ensures
        ((raw & DSL_FAULT_BIT) != 0) == faulted,
        (((raw >> DSL_EPOCH_SHIFT) as u32) & DSL_EPOCH_MASK) == (epoch & DSL_EPOCH_MASK),
        ((raw as u32) & DSL_COUNT_MASK) == count,
{
    let fault: u64 = if faulted { DSL_FAULT_BIT } else { 0u64 };
    let ep: u64 = ((epoch & DSL_EPOCH_MASK) as u64) << DSL_EPOCH_SHIFT;
    let raw: u64 = fault | ep | (count as u64);
    assert(((raw & DSL_FAULT_BIT) != 0) == faulted) by (bit_vector)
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

pub fn proof_elynix_rs_dsl_smoke() {
    let p1 = check_pci_allowed(0x144d, 0xa80a);
    assert(!p1);
    let p2 = check_pci_allowed(0x1002, 0x13c0);
    assert(p2);
    let a1 = check_args_count(16);
    assert(a1);
    let a2 = check_args_count(129);
    assert(!a2);
    let r1 = check_bare_root_denied(1, 47u8);
    assert(!r1);
    let r2 = check_bare_root_denied(10, 47u8);
    assert(r2);
    let latched = pack_latch_model(3, 1, true);
    assert((latched & DSL_FAULT_BIT) != 0);
}

} // verus!

fn main() {}
