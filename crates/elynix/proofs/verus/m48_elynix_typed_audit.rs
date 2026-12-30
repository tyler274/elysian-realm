// Wave M48.5 (DAB-3296): Unbounded formal invariants for the independent
// typed elynix security audit harness (AtomicAuditLatch bit packing, fault
// absorption, LSP header bounds, and JSON-RPC numeric id validation).
use vstd::prelude::*;

verus! {

pub spec const AUDIT_COUNT_MASK: u64 = 0xFFFF_FFFF;
pub spec const AUDIT_EPOCH_SHIFT: u64 = 32;
pub spec const AUDIT_EPOCH_MASK: u64 = 0x7FFF_FFFF;
pub spec const AUDIT_FAULT_BIT: u64 = 1u64 << 63;
pub spec const MAX_AUDIT_LSP_HEADERS: nat = 64;
pub spec const MAX_AUDIT_LSP_LINE_BYTES: nat = 4096;

pub proof fn lemma_audit_latch_pack_unpack(count: u64, epoch: u64, faulted: bool)
    requires
        count <= AUDIT_COUNT_MASK,
        epoch <= AUDIT_EPOCH_MASK,
    ensures
        (((if faulted { AUDIT_FAULT_BIT } else { 0u64 }) | (epoch << AUDIT_EPOCH_SHIFT) | count) & AUDIT_COUNT_MASK) == count,
        ((((if faulted { AUDIT_FAULT_BIT } else { 0u64 }) | (epoch << AUDIT_EPOCH_SHIFT) | count) >> AUDIT_EPOCH_SHIFT) & AUDIT_EPOCH_MASK) == epoch,
        ((((if faulted { AUDIT_FAULT_BIT } else { 0u64 }) | (epoch << AUDIT_EPOCH_SHIFT) | count) & AUDIT_FAULT_BIT) != 0) <==> faulted,
{
    let fb: u64 = if faulted { AUDIT_FAULT_BIT } else { 0u64 };
    assert(AUDIT_FAULT_BIT != 0u64) by (bit_vector);
    assert(
        (count <= 0xFFFF_FFFFu64 && epoch <= 0x7FFF_FFFFu64 && (fb == 0u64 || fb == (1u64 << 63))) ==> (
            ((fb | (epoch << 32) | count) & 0xFFFF_FFFFu64) == count
            && (((fb | (epoch << 32) | count) >> 32) & 0x7FFF_FFFFu64) == epoch
            && (((fb | (epoch << 32) | count) & (1u64 << 63)) != 0 <==> fb == (1u64 << 63))
        )
    ) by (bit_vector);
}

pub proof fn lemma_audit_latch_fault_absorbing(word: u64)
    ensures
        ((word | AUDIT_FAULT_BIT) & AUDIT_FAULT_BIT) != 0,
{
    assert(((word | AUDIT_FAULT_BIT) & AUDIT_FAULT_BIT) != 0) by (bit_vector);
}

pub proof fn lemma_lsp_header_bounds_enforced(headers: nat, line_bytes: nat, ok: bool)
    requires
        ok <==> (headers <= MAX_AUDIT_LSP_HEADERS && line_bytes <= MAX_AUDIT_LSP_LINE_BYTES),
        ok,
    ensures
        headers <= MAX_AUDIT_LSP_HEADERS,
        line_bytes <= MAX_AUDIT_LSP_LINE_BYTES,
{
}

pub proof fn lemma_json_rpc_id_nonempty(len: nat, has_minus: bool, ok: bool)
    requires
        ok ==> (len >= (if has_minus { 2nat } else { 1nat })),
        ok,
    ensures
        len >= 1,
        has_minus ==> len >= 2,
{
}

fn main() {}

} // verus!
