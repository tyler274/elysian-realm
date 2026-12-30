use vstd::prelude::*;

verus! {

pub spec const ALL_REQUIRED_SYMBOLS_MASK: u32 = 0x0001_FFFFu32;
pub spec const LINUX_MAX_ERRNO: int = 4095;
pub spec const PROT_READ: u32 = 0x1u32;
pub spec const PROT_WRITE: u32 = 0x2u32;
pub spec const PROT_EXEC: u32 = 0x4u32;
pub spec const PROT_VALID_MASK: u32 = 0x7u32;

pub open spec fn ring_inc_spec(idx: nat, cap: nat) -> nat {
    if idx + 1 == cap { 0 } else { idx + 1 }
}

pub open spec fn ring_add_spec(base: nat, offset: nat, cap: nat) -> nat {
    if base + offset >= cap { (base + offset - cap) as nat } else { base + offset }
}

proof fn lemma_required_symbols_mask_exact_17_bits()
    ensures
        ((1u32 << 17u32) - 1u32) == ALL_REQUIRED_SYMBOLS_MASK,
        (ALL_REQUIRED_SYMBOLS_MASK & !ALL_REQUIRED_SYMBOLS_MASK) == 0u32,
{
    assert(((1u32 << 17u32) - 1u32) == 0x0001_FFFFu32) by (bit_vector);
    assert((0x0001_FFFFu32 & !0x0001_FFFFu32) == 0u32) by (bit_vector);
}

proof fn lemma_symbol_bit_union_stays_within_mask(seen: u32, idx: u32)
    requires
        (seen & !ALL_REQUIRED_SYMBOLS_MASK) == 0u32,
        idx < 17u32,
    ensures
        ((seen | (1u32 << idx)) & !ALL_REQUIRED_SYMBOLS_MASK) == 0u32,
        ((seen | (1u32 << idx)) & (1u32 << idx)) != 0u32,
{
    assert(
        ((seen & !0x0001_FFFFu32) == 0u32 && idx < 17u32) ==>
        (((seen | (1u32 << idx)) & !0x0001_FFFFu32) == 0u32)
    ) by (bit_vector);
    assert((idx < 17u32) ==> (((seen | (1u32 << idx)) & (1u32 << idx)) != 0u32)) by (bit_vector);
}

proof fn lemma_symbol_mask_monotonic_and_idempotent(seen: u32, bit: u32)
    ensures
        ((seen | bit) | bit) == (seen | bit),
        (seen & (seen | bit)) == seen,
{
    assert(((seen | bit) | bit) == (seen | bit)) by (bit_vector);
    assert((seen & (seen | bit)) == seen) by (bit_vector);
}

proof fn lemma_missing_bit_implies_incomplete_mask(seen: u32, idx: u32)
    requires
        idx < 17u32,
        (seen & (1u32 << idx)) == 0u32,
    ensures
        seen != ALL_REQUIRED_SYMBOLS_MASK,
{
    assert(
        (idx < 17u32 && (seen & (1u32 << idx)) == 0u32) ==> (seen != 0x0001_FFFFu32)
    ) by (bit_vector);
}

proof fn lemma_ring_inc_in_bounds(idx: nat, cap: nat)
    requires
        cap > 0,
        idx < cap,
    ensures
        ring_inc_spec(idx, cap) < cap,
        ring_inc_spec(idx, cap) == (idx + 1) % cap,
{
    if idx + 1 == cap {
        assert((idx + 1) % cap == 0) by (nonlinear_arith)
            requires idx + 1 == cap && cap > 0;
    } else {
        assert(idx + 1 < cap);
        assert((idx + 1) % cap == idx + 1) by (nonlinear_arith)
            requires idx + 1 < cap && cap > 0;
    }
}

proof fn lemma_ring_add_matches_mod(base: nat, offset: nat, cap: nat)
    requires
        cap > 0,
        base < cap,
        offset < cap,
    ensures
        ring_add_spec(base, offset, cap) < cap,
        ring_add_spec(base, offset, cap) == (base + offset) % cap,
{
    if base + offset >= cap {
        assert((base + offset) < 2 * cap);
        assert((base + offset) % cap == base + offset - cap) by (nonlinear_arith)
            requires cap > 0 && base + offset >= cap && base + offset < 2 * cap;
    } else {
        assert((base + offset) % cap == base + offset) by (nonlinear_arith)
            requires cap > 0 && base + offset < cap;
    }
}

proof fn lemma_ring_full_wrap_returns_to_head(head: nat, cap: nat)
    requires
        cap > 0,
        head < cap,
    ensures
        ring_add_spec(head, cap, cap) == head,
{
}

proof fn lemma_errno_decode_partition(raw: int)
    ensures
        (raw >= -LINUX_MAX_ERRNO && raw < 0) ==> (-raw >= 1 && -raw <= LINUX_MAX_ERRNO),
        !(raw >= -LINUX_MAX_ERRNO && raw < 0) ==> (raw >= 0 || raw < -LINUX_MAX_ERRNO),
{
}

proof fn lemma_wx_prot_mask_excludes_wx_and_unknown(prot: u32)
    requires
        (prot & !PROT_VALID_MASK) == 0u32,
        (prot & (PROT_WRITE | PROT_EXEC)) != (PROT_WRITE | PROT_EXEC),
    ensures
        prot <= 5u32,
        !((prot & PROT_WRITE) != 0u32 && (prot & PROT_EXEC) != 0u32),
{
    assert((0x2u32 | 0x4u32) == 0x6u32) by (bit_vector);
    assert(
        ((prot & !0x7u32) == 0u32 && (prot & 0x6u32) != 0x6u32) ==>
        (prot <= 5u32 && !((prot & 0x2u32) != 0u32 && (prot & 0x4u32) != 0u32))
    ) by (bit_vector);
}

proof fn lemma_align_up_mask_rounds_cleanly(value: u64, mask: u64)
    requires
        value <= u64::MAX - mask,
        mask == 15u64,
    ensures
        (add(value, mask) & !mask) >= value,
        (add(value, mask) & !mask) - value <= mask,
        ((add(value, mask) & !mask) & mask) == 0u64,
{
    assert(
        (value <= u64::MAX - 15u64) ==>
        ((add(value, 15u64) & !15u64) >= value
            && (add(value, 15u64) & !15u64) - value <= 15u64
            && ((add(value, 15u64) & !15u64) & 15u64) == 0u64)
    ) by (bit_vector);
}

fn main() {}

} // verus!
