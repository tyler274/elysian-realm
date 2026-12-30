use vstd::prelude::*;

verus! {

pub const PE_DOS_MAGIC: u16 = 0x5A4D;
pub const PE_NT_SIGNATURE: u32 = 0x0000_4550;
pub const PE_MACHINE_AMD64: u16 = 0x8664;
pub const PE64_OPT_MAGIC: u16 = 0x020B;
pub const MAX_PE64_BYTES: usize = 16_777_216;
pub const MODE1_CHECK_COUNT: u32 = 8;
pub const SHA256_HEX_LEN: usize = 64;
pub const ORACLE_FAULT_BIT: u64 = 0x8000_0000_0000_0000;
pub const ORACLE_RUN_MASK: u64 = 0xFFFF_FFFF;

pub open spec fn spec_pack_oracle_latch(faulted: bool, runs: u32) -> u64 {
    (if faulted { ORACLE_FAULT_BIT } else { 0u64 }) | (runs as u64)
}

pub open spec fn spec_isolation_ok(allow_network: bool, read_only_bind: bool) -> bool {
    !allow_network && read_only_bind
}

pub proof fn lemma_oracle_latch_roundtrip_and_absorbing(faulted: bool, runs: u32)
    ensures
        ((spec_pack_oracle_latch(faulted, runs) & ORACLE_FAULT_BIT) != 0u64) == faulted,
        (spec_pack_oracle_latch(faulted, runs) & ORACLE_RUN_MASK) == (runs as u64),
        faulted ==> (((spec_pack_oracle_latch(true, runs) | ORACLE_FAULT_BIT) & ORACLE_FAULT_BIT) != 0u64),
{
    let flag: u64 = if faulted { ORACLE_FAULT_BIT } else { 0u64 };
    assert((((flag | (runs as u64)) & 0x8000_0000_0000_0000u64) != 0u64) == (flag != 0u64)) by (bit_vector)
        requires flag == 0u64 || flag == 0x8000_0000_0000_0000u64, (runs as u64) <= 0xFFFF_FFFFu64;
    assert(((flag | (runs as u64)) & 0xFFFF_FFFFu64) == (runs as u64)) by (bit_vector)
        requires flag == 0u64 || flag == 0x8000_0000_0000_0000u64, (runs as u64) <= 0xFFFF_FFFFu64;
    assert((((0x8000_0000_0000_0000u64 | (runs as u64)) | 0x8000_0000_0000_0000u64) & 0x8000_0000_0000_0000u64) != 0u64) by (bit_vector);
}

pub proof fn lemma_mode2_isolation_fail_closed(allow_network: bool, read_only_bind: bool)
    ensures
        allow_network ==> !spec_isolation_ok(allow_network, read_only_bind),
        !read_only_bind ==> !spec_isolation_ok(allow_network, read_only_bind),
        spec_isolation_ok(false, true),
{
}

pub proof fn lemma_pe64_and_mode1_constants()
    ensures
        PE_DOS_MAGIC == 0x5A4Du16,
        PE_NT_SIGNATURE == 0x0000_4550u32,
        PE_MACHINE_AMD64 == 0x8664u16,
        PE64_OPT_MAGIC == 0x020Bu16,
        MAX_PE64_BYTES == 16_777_216usize,
        MODE1_CHECK_COUNT == 8u32,
        SHA256_HEX_LEN == 64usize,
{
}

} // verus!

fn main() {}
