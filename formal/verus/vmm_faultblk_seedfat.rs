//! Standalone Verus invariants for `crates/elysian-vmm-faultblk` and
//! `crates/elysian-vmm-seedfat` (`M46.1`, `DAB-1943`).

use vstd::prelude::*;

verus! {

pub const SECTOR_SIZE: usize = 512;
pub const MAX_INJECTOR_RULES: usize = 32;
pub const MAX_TORN_PREFIX_BYTES: usize = 511;
pub const MAX_FAULT_BUDGET: u32 = 1024;
pub const MAX_FAULTBLK_EPOCH: u32 = 0x0FFF_FFFFu32;

pub const MAX_AUTHORIZED_KEYS_BYTES: usize = 65_536;
pub const MAX_ENTRY_BYTES: usize = 65_536;
pub const MAX_SEED_ENTRIES: usize = 15;
pub const MAX_IMAGE_BYTES: usize = 134_217_728;
pub const MIN_FAT32_DATA_CLUSTERS: u32 = 65_525;
pub const FAT32_DATA_CLUSTERS: u32 = 65_536;
pub const TOTAL_DISK_SECTORS: u64 = 68_675;

pub const PHASE_ACTIVE: u8 = 0;
pub const PHASE_CUT: u8 = 1;
pub const PHASE_ABORTED: u8 = 2;

pub const SEAL_OPEN: u8 = 0;
pub const SEAL_SEALED: u8 = 1;
pub const SEAL_RETIRED: u8 = 2;

pub open spec fn spec_pack_word(phase: u8, epoch: u32, count: u32) -> u64 {
    (((phase & 0xFu8) as u64) << 60u64)
        | (((epoch & MAX_FAULTBLK_EPOCH) as u64) << 32u64)
        | (count as u64)
}

pub open spec fn spec_consume_fault(phase: u8, count: u32, budget: u32) -> Option<u32> {
    if phase == PHASE_ACTIVE && count < budget {
        Some((count + 1u32) as u32)
    } else {
        None
    }
}

pub open spec fn spec_resume_after_cut(phase: u8, epoch: u32) -> Option<u32> {
    if phase == PHASE_CUT && epoch < MAX_FAULTBLK_EPOCH {
        Some((epoch + 1u32) as u32)
    } else {
        None
    }
}

pub open spec fn spec_clamp_budget(budget: u32) -> u32 {
    if budget == 0u32 {
        1u32
    } else if budget > MAX_FAULT_BUDGET {
        MAX_FAULT_BUDGET
    } else {
        budget
    }
}

pub open spec fn spec_torn_prefix_ok(prefix: u16) -> bool {
    prefix >= 1u16 && (prefix as usize) <= MAX_TORN_PREFIX_BYTES
}

pub open spec fn spec_sector_range_ok(lba: u64, count: u64, cap: u64) -> bool {
    (lba as int) + (count as int) <= (cap as int)
}

pub open spec fn spec_seal_transition(cur: u8) -> Option<u8> {
    if cur == SEAL_OPEN {
        Some(SEAL_SEALED)
    } else {
        None
    }
}

pub open spec fn spec_seed_readable(cur: u8) -> bool {
    cur == SEAL_SEALED
}

proof fn lemma_clamp_budget_in_range(budget: u32)
    ensures
        1u32 <= spec_clamp_budget(budget),
        spec_clamp_budget(budget) <= MAX_FAULT_BUDGET,
{
}

proof fn lemma_pack_unpack_fields(phase: u8, epoch: u32, count: u32)
    requires
        phase <= PHASE_ABORTED,
        epoch <= MAX_FAULTBLK_EPOCH,
    ensures
        ((spec_pack_word(phase, epoch, count) >> 60u64) & 0xFu64) == phase as u64,
        ((spec_pack_word(phase, epoch, count) >> 32u64) & (MAX_FAULTBLK_EPOCH as u64)) == epoch as u64,
        (spec_pack_word(phase, epoch, count) & 0xFFFF_FFFFu64) == count as u64,
{
    let w = spec_pack_word(phase, epoch, count);
    assert(((w >> 60u64) & 0xFu64) == phase as u64) by (bit_vector)
        requires
            phase <= 2u8,
            epoch <= 0x0FFF_FFFFu32,
            w == (((phase & 0xFu8) as u64) << 60u64)
                | (((epoch & 0x0FFF_FFFFu32) as u64) << 32u64)
                | (count as u64);
    assert(((w >> 32u64) & 0x0FFF_FFFFu64) == epoch as u64) by (bit_vector)
        requires
            phase <= 2u8,
            epoch <= 0x0FFF_FFFFu32,
            w == (((phase & 0xFu8) as u64) << 60u64)
                | (((epoch & 0x0FFF_FFFFu32) as u64) << 32u64)
                | (count as u64);
    assert((w & 0xFFFF_FFFFu64) == count as u64) by (bit_vector)
        requires
            phase <= 2u8,
            epoch <= 0x0FFF_FFFFu32,
            w == (((phase & 0xFu8) as u64) << 60u64)
                | (((epoch & 0x0FFF_FFFFu32) as u64) << 32u64)
                | (count as u64);
}

proof fn lemma_aborted_is_absorbing(count: u32, budget: u32, epoch: u32)
    ensures
        spec_consume_fault(PHASE_ABORTED, count, budget).is_none(),
        spec_resume_after_cut(PHASE_ABORTED, epoch).is_none(),
{
}

proof fn lemma_consume_never_exceeds_budget(phase: u8, count: u32, budget: u32)
    requires
        count <= budget,
        budget <= MAX_FAULT_BUDGET,
    ensures
        match spec_consume_fault(phase, count, budget) {
            Some(next) => next <= budget && next == count + 1u32,
            None => true,
        },
{
}

proof fn lemma_resume_strictly_advances_epoch(epoch: u32)
    requires
        epoch < MAX_FAULTBLK_EPOCH,
    ensures
        spec_resume_after_cut(PHASE_CUT, epoch) == Some((epoch + 1u32) as u32),
{
}

proof fn lemma_torn_prefix_strictly_partial(prefix: u16)
    requires
        spec_torn_prefix_ok(prefix),
    ensures
        prefix >= 1u16,
        (prefix as usize) < SECTOR_SIZE,
{
}

proof fn lemma_sector_range_bounded(lba: u64, count: u64, cap: u64)
    requires
        spec_sector_range_ok(lba, count, cap),
    ensures
        lba <= cap,
        count <= cap - lba,
{
}

proof fn lemma_fat32_geometry_compliant()
    ensures
        FAT32_DATA_CLUSTERS >= MIN_FAT32_DATA_CLUSTERS,
        (TOTAL_DISK_SECTORS as int) * (SECTOR_SIZE as int) <= (MAX_IMAGE_BYTES as int),
{
}

proof fn lemma_seal_retired_blocks_read_and_reseal()
    ensures
        !spec_seed_readable(SEAL_OPEN),
        spec_seed_readable(SEAL_SEALED),
        !spec_seed_readable(SEAL_RETIRED),
        spec_seal_transition(SEAL_SEALED).is_none(),
        spec_seal_transition(SEAL_RETIRED).is_none(),
{
}

fn main() {}

} // verus!
