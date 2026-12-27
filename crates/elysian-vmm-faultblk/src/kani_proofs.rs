//! Assume-free Kani bounded model-checking proofs for `elysian-vmm-faultblk`.

use elysian_fault_lab::{BlkdebugOp, BlkdebugRule, MAX_FAULT_BUDGET};

use crate::injector::{
    FaultBlkRule, FaultMode, MAX_TORN_PREFIX_BYTES, sector_range_in_bounds, validate_fault_rule,
    validate_torn_prefix,
};
use crate::state::{FaultBlkPhase, MAX_FAULTBLK_EPOCH, clamp_budget, pack_word, unpack_word};

#[kani::proof]
fn proof_pack_unpack_roundtrip() {
    let phase_bits: u8 = kani::any();
    let phase = match phase_bits % 3 {
        0 => FaultBlkPhase::Active,
        1 => FaultBlkPhase::Cut,
        _ => FaultBlkPhase::Aborted,
    };
    let epoch: u32 = kani::any();
    let count: u32 = kani::any();
    let packed = pack_word(phase, epoch, count);
    let (p2, e2, c2) = unpack_word(packed);
    assert!(p2 == phase);
    assert!(e2 == (epoch & MAX_FAULTBLK_EPOCH));
    assert!(c2 == count);
}

#[kani::proof]
fn proof_clamp_budget_bounded() {
    let raw: u32 = kani::any();
    let clamped = clamp_budget(raw);
    assert!(clamped >= 1 && clamped <= MAX_FAULT_BUDGET);
}

#[kani::proof]
fn proof_torn_prefix_bounds() {
    let prefix: u16 = kani::any();
    let res = validate_torn_prefix(prefix);
    assert!(res.is_ok() == (prefix >= 1 && (prefix as usize) <= MAX_TORN_PREFIX_BYTES));
}

#[kani::proof]
fn proof_sector_range_no_overflow() {
    let lba: u64 = kani::any();
    let count: u64 = kani::any();
    let cap: u64 = kani::any();
    let ok = sector_range_in_bounds(lba, count, cap);
    if ok {
        assert!(lba <= cap);
        assert!(count <= cap - lba);
    }
}

#[kani::proof]
fn proof_validate_fault_rule_enforces_torn_and_errno() {
    let errno: u16 = kani::any();
    let probability_bps: u16 = kani::any();
    let sector_start: u64 = kani::any();
    let sector_len: u64 = kani::any();
    let prefix_bytes: u16 = kani::any();
    let rule = FaultBlkRule {
        base: BlkdebugRule {
            op: BlkdebugOp::Write,
            errno,
            probability_bps,
            sector_start,
            sector_len,
            once: true,
            immediately: true,
        },
        mode: FaultMode::TornSector { prefix_bytes },
    };
    let ok = validate_fault_rule(&rule).is_ok();
    if ok {
        assert!(errno >= 1 && errno <= 4095);
        assert!(probability_bps <= 10_000);
        assert!(sector_len >= 1);
        assert!(prefix_bytes >= 1 && (prefix_bytes as usize) <= MAX_TORN_PREFIX_BYTES);
    }
}
