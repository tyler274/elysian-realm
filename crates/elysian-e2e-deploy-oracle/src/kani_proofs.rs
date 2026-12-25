//! Zero-`kani::assume` bounded model-checking proofs for `elysian-e2e-deploy-oracle`.

use elysian_agent_guardrails::{DeployPhase, ZfsTxMachine};

use crate::latch::{LatchPhase, pack_latch, unpack_latch};
use crate::report::escape_json_ascii_byte;
use crate::stages::{STAGE_COUNT, stage_transition_valid};

#[kani::proof]
fn kani_stage_transition_strictly_monotonic() {
    let from: u8 = kani::any();
    let to: u8 = kani::any();
    if stage_transition_valid(from, to) {
        assert!(from < STAGE_COUNT - 1);
        assert!(to == from + 1);
        assert!(to < STAGE_COUNT);
    }
}

#[kani::proof]
fn kani_pack_unpack_latch_roundtrip() {
    let raw_phase: u8 = kani::any();
    let phase = LatchPhase::from_u8(raw_phase % 6);
    let snapshot_id: u32 = kani::any();
    let fault_injected: bool = kani::any();
    let sealed: bool = kani::any();

    let packed = pack_latch(phase, snapshot_id, fault_injected, sealed);
    let unpacked = unpack_latch(packed);
    assert_eq!(unpacked.phase, phase);
    assert_eq!(unpacked.snapshot_id, snapshot_id);
    assert_eq!(unpacked.fault_injected, fault_injected);
    assert_eq!(unpacked.sealed, sealed);
}

#[kani::proof]
fn kani_fault_blocks_commit_in_tx_machine() {
    let snap: u64 = kani::any();
    let non_zero = snap | 1;
    let mut tx = ZfsTxMachine::new();
    assert!(tx.snapshot(non_zero).is_ok());
    assert!(tx.apply().is_ok());
    assert!(tx.begin_health_check().is_ok());
    let next = tx.finish_health_check(false).unwrap();
    assert_eq!(next, DeployPhase::RollingBack);
    assert_ne!(tx.phase(), DeployPhase::Committed);
}

#[kani::proof]
fn kani_rollback_restores_exact_snapshot() {
    let snap: u64 = kani::any();
    let non_zero = snap | 1;
    let mut tx = ZfsTxMachine::new();
    assert!(tx.snapshot(non_zero).is_ok());
    assert!(tx.apply().is_ok());
    assert!(tx.begin_health_check().is_ok());
    assert!(tx.finish_health_check(false).is_ok());
    let restored = tx.complete_rollback().unwrap();
    assert_eq!(restored, non_zero);
    assert_eq!(tx.restored_snapshot_id(), Some(non_zero));
    assert_eq!(tx.phase(), DeployPhase::RolledBack);
}

#[kani::proof]
fn kani_escape_json_eliminates_raw_controls() {
    let b0: u8 = kani::any();
    let b = b0 & 0x7f;
    let (buf, len) = escape_json_ascii_byte(b);
    assert!(len >= 1 && len <= 6);
    if len == 1 {
        assert!(buf[0] >= 0x20);
        assert!(buf[0] != b'"' && buf[0] != b'\\');
    } else {
        assert_eq!(buf[0], b'\\');
        let mut i = 0usize;
        while i < len {
            assert!(buf[i] >= 0x20);
            i += 1;
        }
    }
}
