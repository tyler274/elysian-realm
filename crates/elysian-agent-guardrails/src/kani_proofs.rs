//! Zero-assume bounded model-checking proofs for `elysian-agent-guardrails`.

use crate::capability::{CapSet, Capability, HighStakesAction, check_action_permitted};
use crate::hitl::{ApprovalToken, TokenLedger};
use crate::zfs_tx::{DeployPhase, ZfsTxMachine};

#[kani::proof]
fn kani_capability_lattice_attenuate_never_escalates() {
    let a = CapSet::from_bits_truncate(kani::any());
    let b = CapSet::from_bits_truncate(kani::any());
    let attenuated = a.attenuate(b);
    assert!(attenuated.is_subset_of(a));
    assert!(attenuated.is_subset_of(b));
    assert_eq!(a.union(b).contains(a), true);
    assert_eq!(a.union(b).contains(b), true);
}

#[kani::proof]
fn kani_high_stakes_always_requires_hitl() {
    let granted = CapSet::from_bits_truncate(kani::any());
    let required = CapSet::from_bits_truncate(kani::any());
    let choice: u8 = kani::any();
    let action = match choice & 3 {
        0 => HighStakesAction::SystemConfigChange,
        1 => HighStakesAction::DiskPartitioning,
        2 => HighStakesAction::SecureBootEnrollment,
        _ => HighStakesAction::InputInjection,
    };
    assert!(check_action_permitted(granted, required, action, false).is_err());
}

#[kani::proof]
#[kani::unwind(4)]
fn kani_token_single_use_blocks_replay() {
    let id: u64 = kani::any();
    let digest: u64 = kani::any();
    let now: u64 = kani::any();
    let exp: u64 = kani::any();
    let caps = CapSet::singleton(Capability::SystemConfig);
    let tok = ApprovalToken {
        token_id: id,
        action_digest: digest,
        approved_caps: caps,
        expires_at_tick: exp,
    };
    let mut ledger = TokenLedger::new();
    let r1 = ledger.consume(tok, digest, caps, now);
    if r1.is_ok() {
        assert!(id != 0);
        assert!(now <= exp);
        assert!(ledger.is_consumed(id));
        assert!(ledger.consume(tok, digest, caps, now).is_err());
    }
}

#[kani::proof]
fn kani_zfs_tx_failed_health_forces_exact_rollback() {
    let snap_id: u64 = kani::any();
    let mut tx = ZfsTxMachine::new();
    let res = tx.snapshot(snap_id);
    if res.is_ok() {
        assert!(snap_id != 0);
        assert!(tx.apply().is_ok());
        assert!(tx.begin_health_check().is_ok());
        assert_eq!(tx.finish_health_check(false), Ok(DeployPhase::RollingBack));
        assert_eq!(tx.complete_rollback(), Ok(snap_id));
        assert_eq!(tx.restored_snapshot_id(), Some(snap_id));
    } else {
        assert_eq!(snap_id, 0);
        assert!(tx.apply().is_err());
    }
}
