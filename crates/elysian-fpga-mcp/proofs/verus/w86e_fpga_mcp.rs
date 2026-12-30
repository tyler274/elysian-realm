// Standalone Verus specification for Wave 86 Track 86E (`elysian-fpga-mcp`).
// Models the absorbing revocation latch, fail-closed Ungate consent gate, and
// bounded closed-loop timing closure budget clamping.

use vstd::prelude::*;

verus! {

pub const CONSENT_READ_ONLY: u8 = 1;
pub const CONSENT_COMPUTE: u8 = 2;
pub const CONSENT_HW_MUTATE: u8 = 4;
pub const CONSENT_SILICON_FLASH: u8 = 8;
pub const REVOKED_BIT: u64 = 1;
pub const EPOCH_SHIFT: u64 = 1;
pub const MAX_POLICY_EPOCH: u64 = 9_223_372_036_854_775_807;
pub const MAX_CLOSURE_ITERS: u32 = 32;
pub const MAX_RUNTIME_MS: u64 = 300_000;
pub const MAX_CELL_BUDGET: u32 = 1_000_000;

pub open spec fn pack_revocation(revoked: bool, epoch: u64) -> u64 {
    let ep = if epoch > MAX_POLICY_EPOCH { MAX_POLICY_EPOCH } else { epoch };
    ((ep << 1u64) | (if revoked { 1u64 } else { 0u64 }))
}

pub open spec fn unpack_revoked(word: u64) -> bool {
    (word & REVOKED_BIT) != 0
}

pub open spec fn unpack_epoch(word: u64) -> u64 {
    word >> 1u64
}

pub open spec fn consent_ok(
    required_bit: u8,
    allowed_mask: u8,
    consent_epoch: u64,
    expires_at_ms: u64,
    now_ms: u64,
    latch_revoked: bool,
    latch_epoch: u64,
) -> bool {
    !latch_revoked
        && consent_epoch == latch_epoch
        && now_ms <= expires_at_ms
        && (allowed_mask & required_bit) != 0
}

pub open spec fn clamp_u32(val: u32, hi: u32) -> u32 {
    if val == 0 { 1 } else if val > hi { hi } else { val }
}

pub open spec fn clamp_u64(val: u64, hi: u64) -> u64 {
    if val == 0 { 1 } else if val > hi { hi } else { val }
}

proof fn lemma_pack_unpack_roundtrip(revoked: bool, epoch: u64)
    requires epoch <= MAX_POLICY_EPOCH
    ensures
        unpack_revoked(pack_revocation(revoked, epoch)) == revoked,
        unpack_epoch(pack_revocation(revoked, epoch)) == epoch,
{
    let r: u64 = if revoked { 1u64 } else { 0u64 };
    assert((r == 0u64 || r == 1u64) ==> (((epoch << 1u64) | r) & 1u64) == r) by (bit_vector);
    assert(epoch <= 0x7FFF_FFFF_FFFF_FFFFu64 && (r == 0u64 || r == 1u64)
        ==> (((epoch << 1u64) | r) >> 1u64) == epoch) by (bit_vector);
}

proof fn lemma_revocation_blocks_all_consent(
    required_bit: u8,
    allowed_mask: u8,
    consent_epoch: u64,
    expires_at_ms: u64,
    now_ms: u64,
    latch_epoch: u64,
)
    ensures
        !consent_ok(required_bit, allowed_mask, consent_epoch, expires_at_ms, now_ms, true, latch_epoch),
{
}

proof fn lemma_stale_epoch_denied(
    required_bit: u8,
    allowed_mask: u8,
    consent_epoch: u64,
    expires_at_ms: u64,
    now_ms: u64,
    latch_revoked: bool,
    latch_epoch: u64,
)
    requires consent_epoch != latch_epoch
    ensures
        !consent_ok(required_bit, allowed_mask, consent_epoch, expires_at_ms, now_ms, latch_revoked, latch_epoch),
{
}

proof fn lemma_expired_consent_denied(
    required_bit: u8,
    allowed_mask: u8,
    consent_epoch: u64,
    expires_at_ms: u64,
    now_ms: u64,
    latch_revoked: bool,
    latch_epoch: u64,
)
    requires now_ms > expires_at_ms
    ensures
        !consent_ok(required_bit, allowed_mask, consent_epoch, expires_at_ms, now_ms, latch_revoked, latch_epoch),
{
}

proof fn lemma_flash_requires_explicit_bit(
    allowed_mask: u8,
    consent_epoch: u64,
    expires_at_ms: u64,
    now_ms: u64,
    latch_revoked: bool,
    latch_epoch: u64,
)
    requires (allowed_mask & CONSENT_SILICON_FLASH) == 0
    ensures
        !consent_ok(CONSENT_SILICON_FLASH, allowed_mask, consent_epoch, expires_at_ms, now_ms, latch_revoked, latch_epoch),
{
}

proof fn lemma_revocation_absorbing_across_bump(epoch: u64)
    requires epoch < MAX_POLICY_EPOCH
    ensures
        unpack_revoked(pack_revocation(true, (epoch + 1) as u64)) == true,
        unpack_epoch(pack_revocation(true, (epoch + 1) as u64)) == (epoch + 1) as u64,
{
    lemma_pack_unpack_roundtrip(true, (epoch + 1) as u64);
}

proof fn lemma_budgets_clamped_in_bounds(iters: u32, runtime_ms: u64, cells: u32)
    ensures
        1 <= clamp_u32(iters, MAX_CLOSURE_ITERS) <= MAX_CLOSURE_ITERS,
        1 <= clamp_u64(runtime_ms, MAX_RUNTIME_MS) <= MAX_RUNTIME_MS,
        1 <= clamp_u32(cells, MAX_CELL_BUDGET) <= MAX_CELL_BUDGET,
{
}

proof fn lemma_next_iter_strictly_increases(iter: u32, max_iters: u32)
    requires iter < max_iters, max_iters <= MAX_CLOSURE_ITERS
    ensures
        iter + 1 <= max_iters,
        iter + 1 > iter,
{
}

} // verus!

fn main() {}
