// Standalone Verus model for Wave 97 Track 97A (`DAB-1694`):
// `libpipewire-0.3.so.0` C-ABI handle table caps, property bounds,
// `libspa-0.2` version, and absorbing fault latch invariants.

use vstd::prelude::*;

verus! {

pub const LIBSPA_ABI_VERSION: u32 = 2;
pub const MAX_ABI_HANDLES: usize = 1024;
pub const ABI_PROP_MAX_ENTRIES: usize = 128;
pub const ABI_PROP_MAX_BYTES: usize = 4096;
pub const ABI_INIT_BIT: u64 = 1;
pub const ABI_FAULT_BIT: u64 = 2;

pub proof fn lemma_abi_constants_bounded()
    ensures
        LIBSPA_ABI_VERSION == 2u32,
        MAX_ABI_HANDLES == 1024usize,
        ABI_PROP_MAX_ENTRIES == 128usize,
        ABI_PROP_MAX_BYTES == 4096usize,
{
}

pub proof fn lemma_handle_alloc_bounded(live: usize)
    requires
        live < MAX_ABI_HANDLES,
    ensures
        live + 1 <= MAX_ABI_HANDLES,
{
}

pub proof fn lemma_prop_bounds(entries: usize, len: usize)
    requires
        entries < ABI_PROP_MAX_ENTRIES,
        len >= 1usize,
        len <= ABI_PROP_MAX_BYTES,
    ensures
        entries + 1 <= 128usize,
        len <= 4096usize,
{
}

pub proof fn lemma_absorbing_abi_fault(word: u64)
    requires
        (word & ABI_FAULT_BIT) != 0u64,
    ensures
        (((word & !ABI_INIT_BIT) | ABI_FAULT_BIT) & ABI_FAULT_BIT) != 0u64,
        (((word & !ABI_INIT_BIT) | ABI_FAULT_BIT) & ABI_INIT_BIT) == 0u64,
{
    assert((((word & !1u64) | 2u64) & 2u64) != 0u64) by (bit_vector);
    assert((((word & !1u64) | 2u64) & 1u64) == 0u64) by (bit_vector);
}

fn main() {}

} // verus!
