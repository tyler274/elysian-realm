//! Standalone Verus model for `elynix-typed-ir` (`DAB-3292`, Milestone M48.1).
//!
//! Run with: `verus formal/verus/m48_elynix_typed_ir.rs`.

use vstd::prelude::*;

verus! {

pub const MAX_PATH_BYTES: usize = 1024;
pub const MAX_MODULE_DRVS: usize = 256;
pub const MAX_INPUT_REFS: usize = 256;
pub const MAX_ENV_VARS: usize = 256;
pub const MAX_OUTPUTS: usize = 16;

pub const LOWERING_FAULT_BIT: u64 = 0x8000000000000000;
pub const LOWERING_EPOCH_SHIFT: u32 = 32;
pub const LOWERING_EPOCH_MASK: u32 = 0x7FFFFFFF;
pub const LOWERING_COUNT_MASK: u32 = 0xFFFFFFFF;

pub fn check_pci_denied(vendor: u16, device: u16) -> (denied: bool)
    ensures
        (vendor == 0x144du16 && device == 0xa80au16) ==> denied,
        (vendor == 0x144du16 && device == 0xa80cu16) ==> denied,
        denied <==> (vendor == 0x144du16 && (device == 0xa80au16 || device == 0xa80cu16)),
{
    vendor == 0x144du16 && (device == 0xa80au16 || device == 0xa80cu16)
}

pub fn check_caps_allowed(requested: u64, required: u64, allowed: u64) -> (ok: bool)
    ensures
        ok <==> ((requested & !allowed) == 0 && (required & !requested) == 0),
        ok ==> (requested & !allowed) == 0,
        ok ==> (required & !requested) == 0,
{
    (requested & !allowed) == 0 && (required & !requested) == 0
}

pub fn check_zero_ifd_gate(allow_ifd: bool, is_ifd_input: bool) -> (accepted: bool)
    ensures
        (!allow_ifd && is_ifd_input) ==> !accepted,
        !is_ifd_input ==> accepted,
{
    !(!allow_ifd && is_ifd_input)
}

pub fn check_lower_hex_byte(b: u8) -> (ok: bool)
    ensures
        ok <==> ((b >= 48 && b <= 57) || (b >= 97 && b <= 102)),
        ok ==> (b != 47 && b != 46 && b != 92 && b != 0),
{
    (b >= 48 && b <= 57) || (b >= 97 && b <= 102)
}

pub fn pack_latch_model(epoch: u32, count: u32, faulted: bool) -> (raw: u64)
    ensures
        ((raw & LOWERING_FAULT_BIT) != 0) == faulted,
        (((raw >> LOWERING_EPOCH_SHIFT) as u32) & LOWERING_EPOCH_MASK) == (epoch & LOWERING_EPOCH_MASK),
        ((raw as u32) & LOWERING_COUNT_MASK) == count,
{
    let fault: u64 = if faulted { LOWERING_FAULT_BIT } else { 0u64 };
    let ep: u64 = ((epoch & LOWERING_EPOCH_MASK) as u64) << LOWERING_EPOCH_SHIFT;
    let raw: u64 = fault | ep | (count as u64);
    assert(((raw & LOWERING_FAULT_BIT) != 0) == faulted) by (bit_vector)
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

pub fn proof_elynix_typed_ir_smoke() {
    let d1 = check_pci_denied(0x144d, 0xa80a);
    assert(d1);
    let d2 = check_pci_denied(0x144d, 0xa80c);
    assert(d2);
    assert((0b011u64 & !0b111u64) == 0 && (0b001u64 & !0b011u64) == 0) by (bit_vector);
    let c1 = check_caps_allowed(0b011, 0b001, 0b111);
    assert(c1);
    let g1 = check_zero_ifd_gate(false, true);
    assert(!g1);
    let h1 = check_lower_hex_byte(b'f');
    assert(h1);
    let latched = pack_latch_model(2, 1, true);
    assert((latched & LOWERING_FAULT_BIT) != 0);
}

} // verus!

fn main() {}
