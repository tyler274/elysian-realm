// Standalone Verus specification for Wave 94 Track 94D (`elysian-cutover-preflight`).

use vstd::prelude::*;

verus! {

pub const CUTOVER_FAULT_BIT: u64 = 1;
pub const CUTOVER_EPOCH_SHIFT: u64 = 1;
pub const MAX_CUTOVER_EPOCH: u64 = 9_223_372_036_854_775_807;
pub const MAX_ZFS_GEN: u64 = 1_000_000;
pub const MAX_BOOT_SLOT: u16 = 255;

pub open spec fn pack_word(faulted: bool, epoch: u64) -> u64 {
    let ep = if epoch > MAX_CUTOVER_EPOCH { MAX_CUTOVER_EPOCH } else { epoch };
    ((ep << 1u64) | (if faulted { 1u64 } else { 0u64 }))
}

pub open spec fn unpack_faulted(word: u64) -> bool {
    (word & CUTOVER_FAULT_BIT) != 0
}

pub open spec fn unpack_epoch(word: u64) -> u64 {
    word >> 1u64
}

pub open spec fn bootnext_safe(
    target_slot: u16,
    fallback_slot: u16,
    single_shot: bool,
    boot_order_preserves_fallback: bool,
    dry_run: bool,
) -> bool {
    dry_run
        && single_shot
        && boot_order_preserves_fallback
        && target_slot <= MAX_BOOT_SLOT
        && fallback_slot <= MAX_BOOT_SLOT
        && target_slot != fallback_slot
}

pub open spec fn secure_boot_ok(
    pk: bool,
    kek: bool,
    db: bool,
    uki_signed: bool,
    tpm2_valid: bool,
    pcr_bound: bool,
) -> bool {
    pk && kek && db && uki_signed && tpm2_valid && pcr_bound
}

pub open spec fn zfs_rollback_safe(
    active_gen: u64,
    target_gen: u64,
    snapshot_present: bool,
    ashift_12: bool,
) -> bool {
    ashift_12
        && snapshot_present
        && active_gen > 0
        && target_gen > 0
        && target_gen <= MAX_ZFS_GEN
        && target_gen != active_gen
}

proof fn lemma_cutover_pack_unpack(faulted: bool, epoch: u64)
    requires epoch <= MAX_CUTOVER_EPOCH
    ensures
        unpack_faulted(pack_word(faulted, epoch)) == faulted,
        unpack_epoch(pack_word(faulted, epoch)) == epoch,
{
    let f: u64 = if faulted { 1u64 } else { 0u64 };
    assert((f == 0u64 || f == 1u64) ==> (((epoch << 1u64) | f) & 1u64) == f) by (bit_vector);
    assert(epoch <= 0x7FFF_FFFF_FFFF_FFFFu64 && (f == 0u64 || f == 1u64)
        ==> (((epoch << 1u64) | f) >> 1u64) == epoch) by (bit_vector);
}

proof fn lemma_fault_absorbing(epoch: u64)
    requires epoch < MAX_CUTOVER_EPOCH
    ensures
        unpack_faulted(pack_word(true, (epoch + 1) as u64)) == true,
        unpack_epoch(pack_word(true, (epoch + 1) as u64)) == (epoch + 1) as u64,
{
    lemma_cutover_pack_unpack(true, (epoch + 1) as u64);
}

proof fn lemma_non_dry_run_bootnext_rejected(
    target_slot: u16,
    fallback_slot: u16,
    single_shot: bool,
    boot_order_preserves_fallback: bool,
)
    ensures !bootnext_safe(target_slot, fallback_slot, single_shot, boot_order_preserves_fallback, false),
{
}

proof fn lemma_same_slot_bootnext_rejected(
    slot: u16,
    single_shot: bool,
    boot_order_preserves_fallback: bool,
    dry_run: bool,
)
    ensures !bootnext_safe(slot, slot, single_shot, boot_order_preserves_fallback, dry_run),
{
}

proof fn lemma_unsigned_uki_rejected(
    pk: bool,
    kek: bool,
    db: bool,
    tpm2_valid: bool,
    pcr_bound: bool,
)
    ensures !secure_boot_ok(pk, kek, db, false, tpm2_valid, pcr_bound),
{
}

proof fn lemma_missing_snapshot_rejected(active_gen: u64, target_gen: u64, ashift_12: bool)
    ensures !zfs_rollback_safe(active_gen, target_gen, false, ashift_12),
{
}

} // verus!

fn main() {}
