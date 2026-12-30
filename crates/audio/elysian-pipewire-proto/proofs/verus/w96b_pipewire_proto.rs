// Standalone Verus specification for Wave 96 Track 96B (`elysian-pipewire-proto`).

use vstd::prelude::*;

verus! {

pub const PW_HEADER_BYTES: u64 = 16;
pub const MAX_MSG_BYTES: u32 = 1_048_576;
pub const MAX_FDS_PER_MSG: u32 = 16;
pub const MAX_POD_DEPTH: u64 = 16;
pub const MAX_POD_BYTES: u64 = 65_536;
pub const POD_ALIGN: u64 = 8;
pub const MAX_PROXIES: u64 = 256;
pub const PROTO_FAULT_BIT: u64 = 1;
pub const PROTO_EPOCH_SHIFT: u64 = 1;
pub const MAX_PROTO_EPOCH: u64 = 9_223_372_036_854_775_807;

pub open spec fn pack_word1(opcode: u8, size: u32) -> u32 {
    ((opcode as u32) << 24u32) | (size & 0x00FF_FFFFu32)
}

pub open spec fn pack_proto(faulted: bool, epoch: u64) -> u64 {
    let ep = if epoch > MAX_PROTO_EPOCH { MAX_PROTO_EPOCH } else { epoch };
    ((ep << 1u64) | (if faulted { 1u64 } else { 0u64 }))
}

pub open spec fn unpack_faulted(word: u64) -> bool {
    (word & PROTO_FAULT_BIT) != 0
}

pub open spec fn unpack_epoch(word: u64) -> u64 {
    word >> 1u64
}

pub open spec fn align8(len: u64) -> u64 {
    ((len + 7u64) as u64) & !7u64
}

proof fn lemma_word1_roundtrip(opcode: u8, size: u32)
    requires size <= MAX_MSG_BYTES
    ensures
        ((pack_word1(opcode, size) >> 24u32) as u8) == opcode,
        (pack_word1(opcode, size) & 0x00FF_FFFFu32) == size,
{
    let op = opcode as u32;
    assert(op <= 255u32 && size <= 0x0010_0000u32
        ==> ((((op << 24u32) | (size & 0x00FF_FFFFu32)) >> 24u32) == op)) by (bit_vector);
    assert(size <= 0x0010_0000u32
        ==> ((((op << 24u32) | (size & 0x00FF_FFFFu32)) & 0x00FF_FFFFu32) == size)) by (bit_vector);
}

proof fn lemma_proto_pack_unpack(faulted: bool, epoch: u64)
    requires epoch <= MAX_PROTO_EPOCH
    ensures
        unpack_faulted(pack_proto(faulted, epoch)) == faulted,
        unpack_epoch(pack_proto(faulted, epoch)) == epoch,
{
    let f: u64 = if faulted { 1u64 } else { 0u64 };
    assert((f == 0u64 || f == 1u64) ==> (((epoch << 1u64) | f) & 1u64) == f) by (bit_vector);
    assert(epoch <= 0x7FFF_FFFF_FFFF_FFFFu64 && (f == 0u64 || f == 1u64)
        ==> (((epoch << 1u64) | f) >> 1u64) == epoch) by (bit_vector);
}

proof fn lemma_fault_absorbing(epoch: u64)
    requires epoch < MAX_PROTO_EPOCH
    ensures
        unpack_faulted(pack_proto(true, (epoch + 1) as u64)) == true,
        unpack_epoch(pack_proto(true, (epoch + 1) as u64)) == (epoch + 1) as u64,
{
    lemma_proto_pack_unpack(true, (epoch + 1) as u64);
}

proof fn lemma_align8_bounds(len: u64)
    requires len <= MAX_POD_BYTES
    ensures
        align8(len) >= len,
        align8(len) % POD_ALIGN == 0,
        align8(len) - len < POD_ALIGN,
{
    assert(len <= 65_536u64 ==> ((add(len, 7u64) & !7u64) >= len)) by (bit_vector);
    assert(len <= 65_536u64 ==> ((add(len, 7u64) & !7u64) % 8u64 == 0u64)) by (bit_vector);
    assert(len <= 65_536u64 ==> (sub(add(len, 7u64) & !7u64, len) < 8u64)) by (bit_vector);
}

} // verus!

fn main() {}
