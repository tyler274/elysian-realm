//! Loom DPOR concurrency tests for `AtomicHotswapLatch` and `elysian-fault-lab`
//! campaign abort coordination (`DAB-1430`).

use loom::sync::Arc;
use loom::thread;

use crate::latch::AtomicHotswapLatch;

#[test]
fn loom_poison_latch_is_absorbing_and_blocks_dma() {
    loom::model(|| {
        let latch = Arc::new(AtomicHotswapLatch::new());
        let l1 = latch.clone();
        let l2 = latch.clone();

        let t1 = thread::spawn(move || {
            l1.latch_poison();
        });
        let t2 = thread::spawn(move || {
            let started = l2.try_begin_dma();
            if started {
                l2.complete_dma();
            }
        });

        t1.join().unwrap();
        t2.join().unwrap();

        assert!(latch.is_poisoned());
        assert!(!latch.try_begin_dma());
        assert!(!latch.can_reuse_dma_buffer());
    });
}

#[test]
fn loom_iommu_revoke_cannot_pass_while_dma_active() {
    loom::model(|| {
        let latch = Arc::new(AtomicHotswapLatch::new());
        assert!(latch.try_begin_dma());
        let l1 = latch.clone();
        let l2 = latch.clone();

        let t1 = thread::spawn(move || {
            l1.begin_quiesce();
            l1.try_mark_iommu_revoked()
        });
        let t2 = thread::spawn(move || {
            l2.complete_dma();
        });

        let revoked = t1.join().unwrap();
        t2.join().unwrap();

        // Reuse is allowed iff the revocation barrier actually succeeded.
        assert_eq!(latch.can_reuse_dma_buffer(), revoked);
    });
}
