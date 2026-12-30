//! Loom DPOR concurrency tests for mirror epoch claiming and
//! [`MirrorSyncCounters`].

use loom::sync::Arc;
use loom::sync::atomic::{AtomicU64, Ordering};
use loom::thread;

use elysian_forge_schema::reconcile::next_epoch;

use crate::engine::MirrorSyncCounters;

#[test]
fn loom_mirror_fence_single_winner_and_exact_counters() {
    loom::model(|| {
        let epoch = Arc::new(AtomicU64::new(1));
        let counters = Arc::new(MirrorSyncCounters::new());

        let e1 = Arc::clone(&epoch);
        let c1 = Arc::clone(&counters);
        let t1 = thread::spawn(move || {
            let next = next_epoch(1).unwrap();
            if e1
                .compare_exchange(1, next, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
            {
                c1.record_push();
                1u64
            } else {
                c1.record_suppressed();
                0u64
            }
        });

        let e2 = Arc::clone(&epoch);
        let c2 = Arc::clone(&counters);
        let t2 = thread::spawn(move || {
            let next = next_epoch(1).unwrap();
            if e2
                .compare_exchange(1, next, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
            {
                c2.record_push();
                1u64
            } else {
                c2.record_suppressed();
                0u64
            }
        });

        let w1 = t1.join().unwrap();
        let w2 = t2.join().unwrap();
        assert_eq!(w1 + w2, 1);
        assert_eq!(epoch.load(Ordering::Acquire), 2);
        let (pushed, ingested, suppressed, redacted, retries) = counters.snapshot();
        assert_eq!(pushed, 1);
        assert_eq!(suppressed, 1);
        assert_eq!(ingested, 0);
        assert_eq!(redacted, 0);
        assert_eq!(retries, 0);
    });
}

#[test]
fn loom_concurrent_counter_updates_are_linearizable() {
    loom::model(|| {
        let counters = Arc::new(MirrorSyncCounters::new());
        let c1 = Arc::clone(&counters);
        let c2 = Arc::clone(&counters);

        let t1 = thread::spawn(move || {
            c1.record_ingest();
            c1.record_redacted_block();
        });
        let t2 = thread::spawn(move || {
            c2.record_retry();
            c2.record_ingest();
        });

        t1.join().unwrap();
        t2.join().unwrap();
        assert_eq!(counters.snapshot(), (0, 2, 0, 1, 1));
    });
}

#[test]
fn loom_shadow_kill_switch_permanently_blocks_disable() {
    loom::model(|| {
        let gate = Arc::new(crate::shadow::AtomicShadowGate::new_shadow_only());
        let g1 = Arc::clone(&gate);
        let g2 = Arc::clone(&gate);

        let t1 = thread::spawn(move || g1.latch_shadow_only());
        let t2 = thread::spawn(move || g2.try_disable_shadow_mode());

        let _ = t1.join().unwrap();
        let _ = t2.join().unwrap();
        assert!(gate.is_kill_switch_latched());
        assert!(gate.is_shadow_enforced());
        assert!(!gate.try_disable_shadow_mode());
    });
}
