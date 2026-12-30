//! Standalone Verus model for `elysian-app-corpus-oracle` (`DAB-3411`, Milestone M49.4).
//!
//! Run with: `verus formal/verus/m49_4_app_corpus_oracle.rs`.

use vstd::prelude::*;

verus! {

pub const MAX_ELF_PHDRS: usize = 64;
pub const MAX_PE_SECTIONS: usize = 64;
pub const MAX_FAT_SLICES: usize = 8;
pub const MAX_MACHO_CMDS: u32 = 128;
pub const MAX_SIZEOFCMDS: u32 = 65536;
pub const MAX_RUNNER_ARGS: usize = 64;
pub const MAX_RUNNER_RUNTIME_MS: u64 = 300000;
pub const MAX_RUNNER_MEM_MIB: u32 = 16384;
pub const MAX_RUNNER_PATH_BYTES: usize = 1024;
pub const CORPUS_FAULT_BIT: u64 = 0x8000000000000000;
pub const CORPUS_EPOCH_SHIFT: u32 = 32;
pub const CORPUS_EPOCH_MASK: u32 = 0x7FFFFFFF;
pub const CORPUS_COUNT_MASK: u32 = 0xFFFFFFFF;

pub fn check_elf_wx(p_flags: u32) -> (ok: bool)
    ensures
        ok <==> (p_flags & 3u32) != 3u32,
{
    (p_flags & 3u32) != 3u32
}

pub fn check_runner_gate(opt_in: bool, requires_gpu: bool, gpu_attached: bool, arg_count: usize) -> (code: u8)
    ensures
        !opt_in ==> code == 0u8,
        (opt_in && requires_gpu && !gpu_attached) ==> code == 1u8,
        (opt_in && (!requires_gpu || gpu_attached) && arg_count > MAX_RUNNER_ARGS) ==> code == 2u8,
        code <= 3u8,
{
    if !opt_in {
        0
    } else if requires_gpu && !gpu_attached {
        1
    } else if arg_count > MAX_RUNNER_ARGS {
        2
    } else {
        3
    }
}

pub fn pack_latch_model(epoch: u32, count: u32, faulted: bool) -> (raw: u64)
    ensures
        ((raw & CORPUS_FAULT_BIT) != 0) == faulted,
        (((raw >> CORPUS_EPOCH_SHIFT) as u32) & CORPUS_EPOCH_MASK) == (epoch & CORPUS_EPOCH_MASK),
        ((raw as u32) & CORPUS_COUNT_MASK) == count,
{
    let fault: u64 = if faulted { CORPUS_FAULT_BIT } else { 0u64 };
    let ep: u64 = ((epoch & CORPUS_EPOCH_MASK) as u64) << CORPUS_EPOCH_SHIFT;
    let raw: u64 = fault | ep | (count as u64);
    assert(((raw & CORPUS_FAULT_BIT) != 0) == faulted) by (bit_vector)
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

pub fn proof_app_corpus_oracle_smoke() {
    assert((5u32 & 3u32) != 3u32) by (bit_vector);
    let e1 = check_elf_wx(5);
    assert(e1);
    assert((3u32 & 3u32) == 3u32) by (bit_vector);
    let e2 = check_elf_wx(3);
    assert(!e2);
    let g0 = check_runner_gate(false, true, false, 999);
    assert(g0 == 0u8);
    let g1 = check_runner_gate(true, true, false, 1);
    assert(g1 == 1u8);
    let latched = pack_latch_model(2, 1, true);
    assert((latched & CORPUS_FAULT_BIT) != 0);
}

} // verus!

fn main() {}
