//! Verus formal invariants for Wave 68 Track 68D (`DAB-613`):
//! - Strict W^X enforcement for Linux `v7.4` `mmap`/`mprotect` protection bits.
//! - Strict W^X and overflow-free bounds for `ElyLD` PIE `PT_LOAD` / `PT_GNU_RELRO`.

use vstd::prelude::*;

verus! {

pub const PROT_READ: u32 = 1;
pub const PROT_WRITE: u32 = 2;
pub const PROT_EXEC: u32 = 4;
pub const PROT_VALID_MASK: u32 = 7;
pub const PF_X: u32 = 1;
pub const PF_W: u32 = 2;
pub const PF_R: u32 = 4;

pub open spec fn spec_mmap_prot_ok(prot: u32) -> bool {
    (prot & !PROT_VALID_MASK) == 0u32 && (prot & (PROT_WRITE | PROT_EXEC)) != (PROT_WRITE | PROT_EXEC)
}

pub open spec fn spec_load_seg_ok(vaddr: u64, memsz: u64, flags: u32, image_size: u64) -> bool {
    memsz > 0u64
        && (flags & (PF_W | PF_X)) != (PF_W | PF_X)
        && vaddr <= u64::MAX - memsz
        && vaddr + memsz <= image_size
}

pub proof fn lemma_mmap_prot_wx_sound(prot: u32)
    ensures
        spec_mmap_prot_ok(prot) ==> (prot & 6u32) != 6u32,
        spec_mmap_prot_ok(prot) ==> (prot & !7u32) == 0u32,
        (prot & 6u32) == 6u32 ==> !spec_mmap_prot_ok(prot),
{
    assert((PROT_WRITE | PROT_EXEC) == 6u32) by (bit_vector);
}

pub proof fn lemma_load_seg_wx_and_bounded(vaddr: u64, memsz: u64, flags: u32, image_size: u64)
    ensures
        spec_load_seg_ok(vaddr, memsz, flags, image_size)
            ==> (memsz > 0u64 && (flags & 3u32) != 3u32 && vaddr + memsz <= image_size),
        (flags & 3u32) == 3u32 ==> !spec_load_seg_ok(vaddr, memsz, flags, image_size),
{
    assert((PF_W | PF_X) == 3u32) by (bit_vector);
}

fn main() {}

} // verus!
