//! Bounded Kani CBMC proofs for `elysian-systemd-audit` (`0` `kani::assume`).

use crate::latch::{
    AUDIT_COUNT_MASK, AUDIT_EPOCH_MASK, MAX_AUDIT_PROBES, MAX_M47_CRATES, pack_audit_latch,
    unpack_audit_latch, validate_audit_batch,
};
use crate::ram_gate::{RamBudgetTier, RamGateDecision, effective_ceiling_kib, evaluate_ram_budget};

#[kani::proof]
fn kani_audit_latch_roundtrip_and_absorbing() {
    let faulted: bool = kani::any();
    let epoch: u32 = kani::any();
    let count: u32 = kani::any();
    let word = pack_audit_latch(faulted, epoch, count);
    let (f2, e2, c2) = unpack_audit_latch(word);
    assert_eq!(f2, faulted);
    assert_eq!(e2, (epoch as u64 & AUDIT_EPOCH_MASK) as u32);
    assert_eq!(c2, (count as u64 & AUDIT_COUNT_MASK) as u32);
    let latched = word | crate::latch::AUDIT_FAULT_BIT;
    let (f3, _, _) = unpack_audit_latch(latched);
    assert!(f3);
}

#[kani::proof]
fn kani_audit_batch_bounds_checked() {
    let crates: usize = kani::any();
    let probes: usize = kani::any();
    let ok = validate_audit_batch(crates, probes);
    if ok {
        assert!(crates >= 1 && crates <= MAX_M47_CRATES);
        assert!(probes >= 1 && probes <= MAX_AUDIT_PROBES);
    } else {
        assert!(crates == 0 || crates > MAX_M47_CRATES || probes == 0 || probes > MAX_AUDIT_PROBES);
    }
}

#[kani::proof]
fn kani_ram_budget_gate_exact() {
    let tier_idx: u8 = kani::any();
    let tier = match tier_idx % 3 {
        0 => RamBudgetTier::Mb128,
        1 => RamBudgetTier::Mb256,
        _ => RamBudgetTier::Mb512,
    };
    let rss_kib: u64 = kani::any();
    let reserve_pct: u8 = kani::any();

    match evaluate_ram_budget(tier, rss_kib, reserve_pct) {
        RamGateDecision::InvalidInput => {
            assert!(rss_kib == 0 || reserve_pct >= 100);
        }
        RamGateDecision::Pass { headroom_kib } => {
            let limit = effective_ceiling_kib(tier, reserve_pct).unwrap();
            assert!(rss_kib > 0 && reserve_pct < 100);
            assert!(rss_kib <= limit);
            assert_eq!(rss_kib + headroom_kib, limit);
        }
        RamGateDecision::ExceedsBudget { excess_kib } => {
            let limit = effective_ceiling_kib(tier, reserve_pct).unwrap();
            assert!(rss_kib > 0 && reserve_pct < 100);
            assert!(rss_kib > limit);
            assert_eq!(limit + excess_kib, rss_kib);
        }
    }
}
