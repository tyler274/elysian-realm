//! Zero-`kani::assume` Kani harnesses for `elysian-fault-lab`.

use crate::blkdebug::{
    BlkdebugOp, BlkdebugRule, MAX_ERRNO, MAX_PROBABILITY_BPS, should_inject_fault,
    validate_blkdebug_rule,
};
use crate::budget::{CampaignPhase, MAX_CAMPAIGN_EPOCH, pack_for_kani};
use crate::scenario::{
    FaultKind, PowerCutPoint, evaluate_mmio_fault_injection, validate_power_cut_replay,
};
use elysian_nested_virt_oracle::{MMIO_POISON_32, MMIO_POISON_64};

#[kani::proof]
fn kani_blkdebug_rule_bounds_and_probability() {
    let op = match kani::any::<u8>() % 3 {
        0 => BlkdebugOp::Read,
        1 => BlkdebugOp::Write,
        _ => BlkdebugOp::Flush,
    };
    let rule = BlkdebugRule {
        op,
        errno: kani::any(),
        probability_bps: kani::any(),
        sector_start: kani::any(),
        sector_len: kani::any(),
        once: kani::any(),
        immediately: kani::any(),
    };
    if validate_blkdebug_rule(&rule).is_ok() {
        assert!(rule.errno >= 1 && rule.errno <= MAX_ERRNO);
        assert!(rule.probability_bps <= MAX_PROBABILITY_BPS);
        assert!(rule.sector_len >= 1);
        assert!(rule.sector_start.checked_add(rule.sector_len).is_some());
    }
    let roll: u16 = kani::any();
    if should_inject_fault(&rule, roll) {
        assert!(rule.probability_bps > 0);
        assert!(rule.probability_bps <= MAX_PROBABILITY_BPS);
        assert!(roll < rule.probability_bps);
    }
}

#[kani::proof]
fn kani_power_cut_replay_monotonic_window() {
    let pt = PowerCutPoint {
        seq_id: kani::any(),
        checkpoint_seq: kani::any(),
        dirty_sectors: kani::any(),
    };
    let replayed: u64 = kani::any();
    if validate_power_cut_replay(pt, replayed).is_ok() {
        assert!(pt.checkpoint_seq <= pt.seq_id);
        assert!(replayed >= pt.checkpoint_seq);
        assert!(replayed <= pt.seq_id);
    }
}

#[kani::proof]
fn kani_mmio_poison_reuses_nested_oracle() {
    let raw: u64 = kani::any();
    assert!(evaluate_mmio_fault_injection(FaultKind::MmioPoison32, MMIO_POISON_32 as u64).is_err());
    assert!(evaluate_mmio_fault_injection(FaultKind::MmioPoison64, MMIO_POISON_64).is_err());
    assert!(
        evaluate_mmio_fault_injection(FaultKind::PcieSurprisePull, MMIO_POISON_32 as u64).is_err()
    );
    assert!(evaluate_mmio_fault_injection(FaultKind::PcieSurprisePull, MMIO_POISON_64).is_err());
    if evaluate_mmio_fault_injection(FaultKind::MmioPoison32, raw).is_ok() {
        assert!((raw as u32) != MMIO_POISON_32);
    }
}

#[kani::proof]
fn kani_campaign_pack_roundtrip_and_bounds() {
    let phase = match kani::any::<u8>() % 5 {
        0 => CampaignPhase::Idle,
        1 => CampaignPhase::Armed,
        2 => CampaignPhase::Running,
        3 => CampaignPhase::Recovering,
        _ => CampaignPhase::Aborted,
    };
    let epoch: u32 = kani::any();
    let count: u32 = kani::any();
    if epoch <= MAX_CAMPAIGN_EPOCH {
        let (p2, e2, c2) = pack_for_kani(phase, epoch, count);
        assert_eq!(p2, phase);
        assert_eq!(e2, epoch);
        assert_eq!(c2, count);
    }
}
