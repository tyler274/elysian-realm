//! Standalone Verus invariants for `DAB-3417` (`M50.5`):
//! UEFI 2.10+ pre-boot machine model (`MemoryMap`, `ExitBootServices`,
//! Secure Boot `dbx` deny-wins, SBAT monotonicity, TPM2 PCR 0..7 bounds,
//! and absorbing `AtomicUefiLatch`).

use vstd::prelude::*;

verus! {

pub const EFI_PAGE_SIZE: u64 = 4096;
pub const MAX_MEMORY_DESCRIPTORS: usize = 128;
pub const MAX_DB_ENTRIES: usize = 64;
pub const NUM_PCRS: usize = 8;
pub const MAX_TPM_EVENTS: usize = 64;
pub const MAX_PE_SECTIONS: usize = 32;
pub const UEFI_FAULT_BIT: u64 = 0x8000_0000_0000_0000;
pub const UEFI_EXITED_BIT: u64 = 0x4000_0000_0000_0000;
pub const UEFI_MAP_KEY_MASK: u64 = 0x3FFF_FFFF_FFFF_FFFF;

pub open spec fn pack_uefi_latch(faulted: bool, exited: bool, map_key: u64) -> u64 {
    let f: u64 = if faulted { UEFI_FAULT_BIT } else { 0u64 };
    let e: u64 = if exited { UEFI_EXITED_BIT } else { 0u64 };
    f | e | (map_key & UEFI_MAP_KEY_MASK)
}

pub open spec fn secure_boot_allows(in_db: bool, in_dbx: bool, sbat_revoked: bool) -> bool {
    !in_dbx && in_db && !sbat_revoked
}

pub open spec fn ranges_overlap(a_start: int, a_end: int, b_start: int, b_end: int) -> bool {
    a_start < b_end && b_start < a_end
}

pub open spec fn is_aligned_page(addr: u64) -> bool {
    (addr % EFI_PAGE_SIZE) == 0u64
}

proof fn lemma_uefi_constants_positive()
    ensures
        EFI_PAGE_SIZE == 4096,
        MAX_MEMORY_DESCRIPTORS == 128,
        MAX_DB_ENTRIES == 64,
        NUM_PCRS == 8,
        MAX_TPM_EVENTS == 64,
        MAX_PE_SECTIONS == 32,
{
}

proof fn lemma_latch_bits_disjoint()
    ensures
        (UEFI_FAULT_BIT & UEFI_EXITED_BIT) == 0u64,
        (UEFI_FAULT_BIT & UEFI_MAP_KEY_MASK) == 0u64,
        (UEFI_EXITED_BIT & UEFI_MAP_KEY_MASK) == 0u64,
        (UEFI_FAULT_BIT | UEFI_EXITED_BIT | UEFI_MAP_KEY_MASK) == u64::MAX,
{
    assert((UEFI_FAULT_BIT & UEFI_EXITED_BIT) == 0u64) by (bit_vector);
    assert((UEFI_FAULT_BIT & UEFI_MAP_KEY_MASK) == 0u64) by (bit_vector);
    assert((UEFI_EXITED_BIT & UEFI_MAP_KEY_MASK) == 0u64) by (bit_vector);
    assert((UEFI_FAULT_BIT | UEFI_EXITED_BIT | UEFI_MAP_KEY_MASK) == u64::MAX) by (bit_vector);
}

proof fn lemma_latch_pack_unpack_exact(faulted: bool, exited: bool, key: u64)
    requires
        (key & UEFI_MAP_KEY_MASK) == key,
    ensures
        ((pack_uefi_latch(faulted, exited, key) & UEFI_FAULT_BIT) != 0u64) == faulted,
        ((pack_uefi_latch(faulted, exited, key) & UEFI_EXITED_BIT) != 0u64) == exited,
        (pack_uefi_latch(faulted, exited, key) & UEFI_MAP_KEY_MASK) == key,
{
    let f: u64 = if faulted { UEFI_FAULT_BIT } else { 0u64 };
    let e: u64 = if exited { UEFI_EXITED_BIT } else { 0u64 };
    assert(((f | e | (key & UEFI_MAP_KEY_MASK)) & UEFI_FAULT_BIT) == f) by (bit_vector)
        requires
            f == 0u64 || f == 0x8000_0000_0000_0000u64,
            e == 0u64 || e == 0x4000_0000_0000_0000u64;
    assert(((f | e | (key & UEFI_MAP_KEY_MASK)) & UEFI_EXITED_BIT) == e) by (bit_vector)
        requires
            f == 0u64 || f == 0x8000_0000_0000_0000u64,
            e == 0u64 || e == 0x4000_0000_0000_0000u64;
    assert(((f | e | (key & UEFI_MAP_KEY_MASK)) & UEFI_MAP_KEY_MASK) == (key & UEFI_MAP_KEY_MASK))
        by (bit_vector)
        requires
            f == 0u64 || f == 0x8000_0000_0000_0000u64,
            e == 0u64 || e == 0x4000_0000_0000_0000u64;
}

proof fn lemma_dbx_always_wins_over_db(sbat_revoked: bool)
    ensures
        !secure_boot_allows(true, true, sbat_revoked),
        !secure_boot_allows(false, true, sbat_revoked),
{
}

proof fn lemma_sbat_revocation_denies(in_db: bool, in_dbx: bool)
    ensures
        !secure_boot_allows(in_db, in_dbx, true),
{
}

proof fn lemma_overlap_symmetric(a_start: int, a_end: int, b_start: int, b_end: int)
    ensures
        ranges_overlap(a_start, a_end, b_start, b_end)
            == ranges_overlap(b_start, b_end, a_start, a_end),
{
}

proof fn lemma_adjacent_regions_disjoint(a_start: int, mid: int, b_end: int)
    requires
        a_start < mid && mid < b_end,
    ensures
        !ranges_overlap(a_start, mid, mid, b_end),
{
}

proof fn lemma_pcr_index_bounded(idx: usize)
    requires
        idx < NUM_PCRS,
    ensures
        idx <= 7,
{
}

proof fn lemma_sbat_monotonic(prev: u32, next: u32)
    requires
        next >= prev,
    ensures
        !(next < prev),
{
}

proof fn lemma_map_key_strictly_increases(key: u64)
    requires
        key < UEFI_MAP_KEY_MASK,
    ensures
        key + 1 > key,
        key + 1 <= UEFI_MAP_KEY_MASK,
{
}

proof fn lemma_page_zero_aligned()
    ensures
        is_aligned_page(0u64),
        is_aligned_page(EFI_PAGE_SIZE),
        !is_aligned_page(1u64),
{
}

} // verus!

fn main() {}
