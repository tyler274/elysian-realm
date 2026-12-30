//! Exhaustive Loom weak-memory DPOR concurrency tests for [`AtomicNvmeLifecycle`].

use loom::sync::Arc;
use loom::thread;

use crate::lifecycle::{AtomicNvmeLifecycle, LifecycleState};

#[test]
fn loom_surprise_pull_blocks_concurrent_dma_write() {
    loom::model(|| {
        let lc = Arc::new(AtomicNvmeLifecycle::new());
        let _ = lc.enable().expect("enable succeeds from reset");

        let lc_dma = Arc::clone(&lc);
        let t_dma = thread::spawn(move || {
            if let Ok(guard) = lc_dma.begin_dma() {
                let permitted = lc_dma.is_dma_write_permitted(&guard);
                // If permitted, snapshot must never observe detached at that epoch.
                if permitted {
                    let snap = lc_dma.snapshot();
                    assert!(
                        !snap.detached || snap.epoch != guard.epoch(),
                        "stale-epoch DMA write permitted after surprise pull"
                    );
                }
                lc_dma.end_dma(guard);
            }
        });

        let lc_pull = Arc::clone(&lc);
        let t_pull = thread::spawn(move || {
            let _ = lc_pull.surprise_pull();
            assert!(lc_pull.is_detached());
            assert!(lc_pull.is_poisoned());
            assert!(lc_pull.begin_dma().is_err());
            assert!(lc_pull.enable().is_err());
            assert!(lc_pull.clear_poison().is_err());
        });

        t_dma.join().unwrap();
        t_pull.join().unwrap();

        assert!(lc.try_drain());
        assert_eq!(lc.snapshot().state, LifecycleState::Detached);
    });
}

#[test]
fn loom_disable_and_surprise_pull_never_resurrect() {
    loom::model(|| {
        let lc = Arc::new(AtomicNvmeLifecycle::new());
        let ep0 = lc.enable().expect("enable");

        let lc1 = Arc::clone(&lc);
        let t1 = thread::spawn(move || {
            let _ = lc1.disable();
            let _ = lc1.enable();
        });

        let lc2 = Arc::clone(&lc);
        let t2 = thread::spawn(move || {
            let _ = lc2.surprise_pull();
        });

        t1.join().unwrap();
        t2.join().unwrap();

        let snap = lc.snapshot();
        assert!(snap.detached);
        assert!(snap.poisoned);
        assert!(snap.epoch > ep0);
        assert!(!snap.dma_write_permitted(ep0));
        assert!(!snap.dma_write_permitted(snap.epoch));
    });
}
