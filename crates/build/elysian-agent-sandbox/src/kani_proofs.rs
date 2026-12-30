//! Zero-`kani::assume` CBMC harnesses for `elysian-agent-sandbox`.

use crate::config::{
    ContainmentTier, DROP_ONLY_SPOOL_MODE, is_valid_drop_only_spool_mode, is_valid_vsock_cid,
};
use crate::lease::{LeasePhase, MAX_CHECKPOINT_GEN, pack_lease, unpack_lease};
use crate::validate::is_valid_worker_id_bytes;

#[kani::proof]
fn kani_pack_unpack_lease_bijection() {
    let phase_raw: u8 = kani::any();
    let tier_raw: u8 = kani::any();
    let cp_gen: u32 = kani::any();
    let slot_gen: u32 = kani::any();

    let Some(phase) = LeasePhase::from_u8(phase_raw) else {
        return;
    };
    let Some(tier) = ContainmentTier::from_u8(tier_raw) else {
        return;
    };
    let bounded_gen = cp_gen & MAX_CHECKPOINT_GEN;
    let packed = pack_lease(phase, tier, bounded_gen, slot_gen);
    let unpacked = unpack_lease(packed).expect("packed lease must always decode");
    assert_eq!(unpacked.phase, phase);
    assert_eq!(unpacked.tier, tier);
    assert_eq!(unpacked.checkpoint_gen, bounded_gen);
    assert_eq!(unpacked.slot_gen, slot_gen);
}

#[kani::proof]
fn kani_reaped_state_absorbing() {
    let target_raw: u8 = kani::any();
    if let Some(target) = LeasePhase::from_u8(target_raw) {
        assert!(!LeasePhase::Reaped.can_transition_to(target));
    }
}

#[kani::proof]
fn kani_tier_no_downgrade() {
    let from_raw: u8 = kani::any();
    let to_raw: u8 = kani::any();
    let Some(from) = ContainmentTier::from_u8(from_raw) else {
        return;
    };
    let Some(to) = ContainmentTier::from_u8(to_raw) else {
        return;
    };
    let ok = from.can_transition_to(to);
    assert_eq!(ok, (to as u8) >= (from as u8));
    if (to as u8) < (from as u8) {
        assert!(from.enforce_no_downgrade(to).is_err());
    }
}

#[kani::proof]
fn kani_spool_mode_and_cid_guards() {
    let mode: u16 = kani::any();
    if is_valid_drop_only_spool_mode(mode) {
        assert_eq!(mode & 0o7777, DROP_ONLY_SPOOL_MODE);
        assert_eq!(mode & 0o1000, 0o1000);
        assert_eq!(mode & 0o044, 0);
        assert_eq!(mode & 0o6000, 0);
    }

    let cid: u32 = kani::any();
    if is_valid_vsock_cid(cid) {
        assert!(cid >= 100);
        assert!(cid < u32::MAX);
    }
}

#[kani::proof]
fn kani_worker_id_rejects_forbidden_bytes() {
    let b0: u8 = kani::any();
    let b1: u8 = kani::any();
    let b2: u8 = kani::any();
    let buf = [b0, b1, b2];
    if is_valid_worker_id_bytes(&buf) {
        for &b in &buf {
            assert!(b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_');
            assert_ne!(b, b'/');
            assert_ne!(b, b'.');
            assert_ne!(b, b';');
            assert_ne!(b, 0);
        }
        assert!(buf[0].is_ascii_lowercase() || buf[0].is_ascii_digit());
        assert!(buf[2].is_ascii_lowercase() || buf[2].is_ascii_digit());
        assert!(!(buf[1] == b'-' && buf[2] == b'-'));
    }
}
