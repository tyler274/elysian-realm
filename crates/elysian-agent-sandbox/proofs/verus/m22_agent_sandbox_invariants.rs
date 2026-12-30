//! Verus formal invariants for Wave 67 Track 67B (`DAB-1192`, `DAB-1185`):
//! - Packed 64-bit `WorkerLease` bit-field bijection.
//! - Absorbing `Reaped` terminal phase (no resurrection).
//! - Monotonic `ContainmentTier` no-downgrade invariant.
//! - Drop-only spool mode enforcement (`0o1733`).
//! - Reserved `AF_VSOCK` CID rejection (`100 <= cid < u32::MAX`).
//! - Bounded worker pool quota overflow freedom.

use vstd::prelude::*;

verus! {

pub const MAX_POOL_WORKERS: u32 = 64;
pub const MAX_REFQUOTA_GIB: u32 = 2048;
pub const DROP_ONLY_SPOOL_MODE: u16 = 0o1733;
pub const MIN_AGENT_VSOCK_CID: u32 = 100;

pub const PHASE_MASK: u64 = 0x7;
pub const TIER_SHIFT: u64 = 3;
pub const TIER_MASK: u64 = 0x3;
pub const CHECKPOINT_GEN_SHIFT: u64 = 8;
pub const MAX_CHECKPOINT_GEN: u32 = 0x00ff_ffff;
pub const SLOT_GEN_SHIFT: u64 = 32;

pub open spec fn spec_pack_lease(phase: u8, tier: u8, cp_gen: u32, slot_gen: u32) -> u64 {
    ((slot_gen as u64) << SLOT_GEN_SHIFT)
        | (((cp_gen & MAX_CHECKPOINT_GEN) as u64) << CHECKPOINT_GEN_SHIFT)
        | (((tier as u64) & TIER_MASK) << TIER_SHIFT)
        | ((phase as u64) & PHASE_MASK)
}

pub open spec fn spec_unpack_phase(raw: u64) -> u8 {
    (raw & PHASE_MASK) as u8
}

pub open spec fn spec_unpack_tier(raw: u64) -> u8 {
    ((raw >> TIER_SHIFT) & TIER_MASK) as u8
}

pub open spec fn spec_unpack_cp_gen(raw: u64) -> u32 {
    ((raw >> CHECKPOINT_GEN_SHIFT) as u32) & MAX_CHECKPOINT_GEN
}

pub open spec fn spec_unpack_slot_gen(raw: u64) -> u32 {
    (raw >> SLOT_GEN_SHIFT) as u32
}

pub proof fn lemma_pack_unpack_lease_bijection(phase: u8, tier: u8, cp_gen: u32, slot_gen: u32)
    requires
        phase <= 6,
        tier <= 2,
        cp_gen <= MAX_CHECKPOINT_GEN,
    ensures
        spec_unpack_phase(spec_pack_lease(phase, tier, cp_gen, slot_gen)) == phase,
        spec_unpack_tier(spec_pack_lease(phase, tier, cp_gen, slot_gen)) == tier,
        spec_unpack_cp_gen(spec_pack_lease(phase, tier, cp_gen, slot_gen)) == cp_gen,
        spec_unpack_slot_gen(spec_pack_lease(phase, tier, cp_gen, slot_gen)) == slot_gen,
{
    let raw = spec_pack_lease(phase, tier, cp_gen, slot_gen);
    assert(raw == spec_pack_lease(phase, tier, cp_gen, slot_gen));
    assert((raw & 0x7u64) == (phase as u64)) by (bit_vector)
        requires
            phase <= 6u8,
            tier <= 2u8,
            cp_gen <= 0x00ff_ffffu32,
            raw == (((slot_gen as u64) << 32u64)
                | (((cp_gen & 0x00ff_ffffu32) as u64) << 8u64)
                | (((tier as u64) & 0x3u64) << 3u64)
                | ((phase as u64) & 0x7u64));
    assert(((raw >> 3u64) & 0x3u64) == (tier as u64)) by (bit_vector)
        requires
            phase <= 6u8,
            tier <= 2u8,
            cp_gen <= 0x00ff_ffffu32,
            raw == (((slot_gen as u64) << 32u64)
                | (((cp_gen & 0x00ff_ffffu32) as u64) << 8u64)
                | (((tier as u64) & 0x3u64) << 3u64)
                | ((phase as u64) & 0x7u64));
    assert((((raw >> 8u64) as u32) & 0x00ff_ffffu32) == cp_gen) by (bit_vector)
        requires
            phase <= 6u8,
            tier <= 2u8,
            cp_gen <= 0x00ff_ffffu32,
            raw == (((slot_gen as u64) << 32u64)
                | (((cp_gen & 0x00ff_ffffu32) as u64) << 8u64)
                | (((tier as u64) & 0x3u64) << 3u64)
                | ((phase as u64) & 0x7u64));
    assert(((raw >> 32u64) as u32) == slot_gen) by (bit_vector)
        requires
            phase <= 6u8,
            tier <= 2u8,
            cp_gen <= 0x00ff_ffffu32,
            raw == (((slot_gen as u64) << 32u64)
                | (((cp_gen & 0x00ff_ffffu32) as u64) << 8u64)
                | (((tier as u64) & 0x3u64) << 3u64)
                | ((phase as u64) & 0x7u64));
}

pub open spec fn spec_lease_transition_valid(from: u8, to: u8) -> bool {
    (from == 0 && to == 1)
        || (from == 1 && (to == 2 || to == 5))
        || (from == 2 && (to == 3 || to == 4 || to == 5))
        || (from == 3 && to == 2)
        || (from == 4 && to == 2)
        || (from == 5 && to == 6)
}

pub proof fn lemma_reaped_phase_absorbing(to: u8)
    ensures
        !spec_lease_transition_valid(6, to),
{
}

pub open spec fn spec_tier_can_transition(from: u8, to: u8) -> bool {
    from <= 2 && to <= 2 && to >= from
}

pub proof fn lemma_tier_no_downgrade(from: u8, to: u8)
    ensures
        spec_tier_can_transition(from, to) ==> to >= from,
        (from <= 2 && to < from) ==> !spec_tier_can_transition(from, to),
{
}

pub open spec fn spec_valid_spool_mode(mode: u16) -> bool {
    (mode & 0o7777) == DROP_ONLY_SPOOL_MODE
}

pub proof fn lemma_drop_only_spool_has_sticky_and_no_read(mode: u16)
    requires
        spec_valid_spool_mode(mode),
    ensures
        (mode & 0o1000) == 0o1000,
        (mode & 0o044) == 0,
        (mode & 0o6000) == 0,
{
    assert(((mode & 0o7777u16) == 0o1733u16) ==> ((mode & 0o1000u16) == 0o1000u16 && (mode & 0o044u16) == 0u16 && (mode & 0o6000u16) == 0u16)) by (bit_vector);
}

pub open spec fn spec_valid_vsock_cid(cid: u32) -> bool {
    cid >= MIN_AGENT_VSOCK_CID && cid < u32::MAX
}

pub proof fn lemma_reserved_vsock_cids_rejected(cid: u32)
    requires
        cid == 0 || cid == 1 || cid == 2 || cid == u32::MAX,
    ensures
        !spec_valid_vsock_cid(cid),
{
}

pub proof fn lemma_pool_quota_product_no_overflow(max_workers: u32, refquota_gib: u32)
    requires
        1 <= max_workers <= MAX_POOL_WORKERS,
        1 <= refquota_gib <= MAX_REFQUOTA_GIB,
    ensures
        max_workers * refquota_gib <= MAX_POOL_WORKERS * MAX_REFQUOTA_GIB,
        max_workers * refquota_gib <= u32::MAX,
{
    assert(max_workers * refquota_gib <= MAX_POOL_WORKERS * MAX_REFQUOTA_GIB) by (nonlinear_arith)
        requires
            1 <= max_workers <= MAX_POOL_WORKERS,
            1 <= refquota_gib <= MAX_REFQUOTA_GIB;
    assert(MAX_POOL_WORKERS * MAX_REFQUOTA_GIB == 131_072);
}

fn main() {}

} // verus!
