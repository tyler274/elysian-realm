use vstd::prelude::*;

verus! {

pub const RATTLE_FAULT_BIT: u64 = 0x8000_0000_0000_0000u64;
pub const RATTLE_EPOCH_SHIFT: u64 = 32u64;
pub const RATTLE_EPOCH_MASK: u64 = 0x7FFF_FFFFu64;
pub const RATTLE_VERIFIED_MASK: u64 = 0xFFFF_FFFFu64;
pub const MAX_FIELDS: usize = 64usize;
pub const MAX_ENUM_VARIANTS: usize = 64usize;
pub const MAX_STRUCT_BYTES: u64 = 16384u64;
pub const MAX_SLAB_SLOTS: usize = 256usize;
pub const MAX_QUARANTINE_DEPTH: usize = 64usize;
pub const MAX_SCRUB_BYTES: u64 = 16777216u64;
pub const MAX_PHYS_ADDR: u64 = 0x000F_FFFF_FFFF_FFFFu64;
pub const MAX_TARGET_CODE_BYTES: u64 = 67108864u64;

pub open spec fn spec_pack_latch(faulted: bool, epoch: u32, verified: u32) -> u64 {
    let f: u64 = if faulted { RATTLE_FAULT_BIT } else { 0u64 };
    let e: u64 = ((epoch as u64) & RATTLE_EPOCH_MASK) << RATTLE_EPOCH_SHIFT;
    let v: u64 = (verified as u64) & RATTLE_VERIFIED_MASK;
    f | e | v
}

pub open spec fn spec_unpack_fault(raw: u64) -> bool {
    (raw & RATTLE_FAULT_BIT) != 0u64
}

pub open spec fn spec_unpack_epoch(raw: u64) -> u32 {
    ((raw >> RATTLE_EPOCH_SHIFT) & RATTLE_EPOCH_MASK) as u32
}

pub open spec fn spec_unpack_verified(raw: u64) -> u32 {
    (raw & RATTLE_VERIFIED_MASK) as u32
}

proof fn lemma_latch_roundtrip(faulted: bool, epoch: u32, verified: u32)
    requires
        epoch <= 0x7FFF_FFFFu32,
    ensures
        spec_unpack_fault(spec_pack_latch(faulted, epoch, verified)) == faulted,
        spec_unpack_epoch(spec_pack_latch(faulted, epoch, verified)) == epoch,
        spec_unpack_verified(spec_pack_latch(faulted, epoch, verified)) == verified,
{
    let e = epoch as u64;
    let v = verified as u64;
    assert((e & 0x7FFF_FFFFu64) == e) by (bit_vector)
        requires
            e <= 0x7FFF_FFFFu64,
    ;
    assert((v & 0xFFFF_FFFFu64) == v) by (bit_vector)
        requires
            v <= 0xFFFF_FFFFu64,
    ;
    if faulted {
        assert(spec_pack_latch(faulted, epoch, verified)
            == (0x8000_0000_0000_0000u64 | ((e & 0x7FFF_FFFFu64) << 32u64) | (v & 0xFFFF_FFFFu64)));
        assert(((0x8000_0000_0000_0000u64 | ((e & 0x7FFF_FFFFu64) << 32u64) | (v & 0xFFFF_FFFFu64)) & 0x8000_0000_0000_0000u64) != 0u64) by (bit_vector);
        assert((((0x8000_0000_0000_0000u64 | ((e & 0x7FFF_FFFFu64) << 32u64) | (v & 0xFFFF_FFFFu64)) >> 32u64) & 0x7FFF_FFFFu64) == (e & 0x7FFF_FFFFu64)) by (bit_vector);
        assert(((0x8000_0000_0000_0000u64 | ((e & 0x7FFF_FFFFu64) << 32u64) | (v & 0xFFFF_FFFFu64)) & 0xFFFF_FFFFu64) == (v & 0xFFFF_FFFFu64)) by (bit_vector);
    } else {
        assert(spec_pack_latch(faulted, epoch, verified)
            == (0u64 | ((e & 0x7FFF_FFFFu64) << 32u64) | (v & 0xFFFF_FFFFu64)));
        assert(((0u64 | ((e & 0x7FFF_FFFFu64) << 32u64) | (v & 0xFFFF_FFFFu64)) & 0x8000_0000_0000_0000u64) == 0u64) by (bit_vector);
        assert((((0u64 | ((e & 0x7FFF_FFFFu64) << 32u64) | (v & 0xFFFF_FFFFu64)) >> 32u64) & 0x7FFF_FFFFu64) == (e & 0x7FFF_FFFFu64)) by (bit_vector);
        assert(((0u64 | ((e & 0x7FFF_FFFFu64) << 32u64) | (v & 0xFFFF_FFFFu64)) & 0xFFFF_FFFFu64) == (v & 0xFFFF_FFFFu64)) by (bit_vector);
    }
}

proof fn lemma_fault_absorbing(raw: u64)
    ensures
        spec_unpack_fault(raw | RATTLE_FAULT_BIT),
        spec_unpack_epoch(raw | RATTLE_FAULT_BIT) == spec_unpack_epoch(raw),
        spec_unpack_verified(raw | RATTLE_FAULT_BIT) == spec_unpack_verified(raw),
{
    assert(((raw | RATTLE_FAULT_BIT) & RATTLE_FAULT_BIT) != 0u64) by (bit_vector);
    assert((((raw | RATTLE_FAULT_BIT) >> RATTLE_EPOCH_SHIFT) & RATTLE_EPOCH_MASK) == ((raw >> RATTLE_EPOCH_SHIFT) & RATTLE_EPOCH_MASK)) by (bit_vector);
    assert(((raw | RATTLE_FAULT_BIT) & RATTLE_VERIFIED_MASK) == (raw & RATTLE_VERIFIED_MASK)) by (bit_vector);
}

pub open spec fn slab_conserved(free: nat, alloc: nat, quar: nat, total: nat) -> bool {
    free + alloc + quar == total
}

proof fn lemma_slab_alloc_preserves_conservation(free: nat, alloc: nat, quar: nat, total: nat)
    requires
        slab_conserved(free, alloc, quar, total),
        free >= 1,
    ensures
        slab_conserved((free - 1) as nat, alloc + 1, quar, total),
{
}

proof fn lemma_slab_free_quarantine_preserves_conservation(free: nat, alloc: nat, quar: nat, total: nat, cap: nat)
    requires
        slab_conserved(free, alloc, quar, total),
        alloc >= 1,
        quar <= cap,
    ensures
        quar < cap ==> slab_conserved(free, (alloc - 1) as nat, quar + 1, total),
        (quar == cap && cap >= 1) ==> slab_conserved(free + 1, (alloc - 1) as nat, quar, total),
{
}

proof fn lemma_slab_flush_preserves_conservation(free: nat, alloc: nat, quar: nat, total: nat)
    requires
        slab_conserved(free, alloc, quar, total),
    ensures
        slab_conserved(free + quar, alloc, 0, total),
{
}

proof fn lemma_generation_bump_strictly_increases(g: u64)
    requires
        g < u64::MAX,
    ensures
        g + 1 > g,
{
}

proof fn lemma_scrub_range_in_bounds(base: u64, len: u64, vw: u64)
    requires
        vw == 16u64 || vw == 32u64 || vw == 64u64 || vw == 128u64 || vw == 256u64,
        len > 0u64,
        len <= MAX_SCRUB_BYTES,
        base <= MAX_PHYS_ADDR,
        base + len <= MAX_PHYS_ADDR + 1u64,
        base % vw == 0u64,
        len % vw == 0u64,
    ensures
        (len / vw) * vw == len,
        len / vw >= 1u64,
        base + len - 1u64 <= MAX_PHYS_ADDR,
{
    assert(len % vw == 0u64);
    assert((len / vw) * vw == len) by (nonlinear_arith)
        requires vw > 0u64, len % vw == 0u64;
    assert(len >= vw) by (nonlinear_arith)
        requires vw > 0u64, len > 0u64, len % vw == 0u64;
}

proof fn lemma_packed_field_non_overlapping(cursor: u64, offset: u64, size: u64, declared_size: u64)
    requires
        size > 0u64,
        offset >= cursor,
        offset <= MAX_STRUCT_BYTES,
        size <= MAX_STRUCT_BYTES,
        offset + size <= declared_size,
        declared_size <= MAX_STRUCT_BYTES,
    ensures
        offset + size > cursor,
        offset + size <= MAX_STRUCT_BYTES,
{
}

proof fn lemma_constants_sane()
    ensures
        MAX_FIELDS == 64usize,
        MAX_ENUM_VARIANTS == 64usize,
        MAX_SLAB_SLOTS == 256usize,
        MAX_QUARANTINE_DEPTH == 64usize,
        MAX_TARGET_CODE_BYTES == 67108864u64,
{
}

fn main() {}

} // verus!
