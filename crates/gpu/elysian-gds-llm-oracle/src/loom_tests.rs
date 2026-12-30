//! Loom DPOR concurrency proofs for [`AtomicOracleBatchLatch`].

use loom::sync::Arc;
use loom::thread;

use crate::{AtomicOracleBatchLatch, BatchOracleState};

#[test]
fn loom_oracle_batch_latch_failure_dominates_verified() {
    loom::model(|| {
        let latch = Arc::new(AtomicOracleBatchLatch::new());
        let l1 = Arc::clone(&latch);
        let l2 = Arc::clone(&latch);
        let t_pass = thread::spawn(move || l1.record_pass());
        let t_fail = thread::spawn(move || l2.record_fail());
        let r_pass = t_pass.join().unwrap();
        let r_fail = t_fail.join().unwrap();
        assert!((r_pass as u8) >= (BatchOracleState::Verified as u8));
        assert_eq!(r_fail, BatchOracleState::FailedLatched);
        assert_eq!(latch.state(), BatchOracleState::FailedLatched);
    });
}

#[test]
fn loom_oracle_batch_latch_single_terminal_state() {
    loom::model(|| {
        let latch = Arc::new(AtomicOracleBatchLatch::new());
        let l1 = Arc::clone(&latch);
        let l2 = Arc::clone(&latch);
        let t1 = thread::spawn(move || l1.record_fail());
        let t2 = thread::spawn(move || {
            let _ = l2.record_fail();
            l2.record_pass()
        });
        assert_eq!(t1.join().unwrap(), BatchOracleState::FailedLatched);
        assert_eq!(t2.join().unwrap(), BatchOracleState::FailedLatched);
        assert!(latch.is_failed());
    });
}

#[test]
fn loom_shard_prefetch_eviction_dominates_resident() {
    use crate::qwen_prefetch::{AtomicShardPrefetchState, ShardPrefetchState};

    loom::model(|| {
        let slot = Arc::new(AtomicShardPrefetchState::new());
        let s1 = Arc::clone(&slot);
        let s2 = Arc::clone(&slot);
        let t_res = thread::spawn(move || s1.advance_to(ShardPrefetchState::Resident));
        let t_evict = thread::spawn(move || s2.fault_or_evict());
        let r_res = t_res.join().unwrap();
        let r_evict = t_evict.join().unwrap();
        assert!((r_res as u8) >= (ShardPrefetchState::Resident as u8));
        assert_eq!(r_evict, ShardPrefetchState::FaultedOrEvicted);
        assert_eq!(slot.state(), ShardPrefetchState::FaultedOrEvicted);
    });
}
