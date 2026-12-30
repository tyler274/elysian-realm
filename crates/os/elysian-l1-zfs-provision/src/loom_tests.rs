//! Exhaustive Loom DPOR concurrency tests for [`AtomicProvisionLatch`]
//! (`DAB-1489`, `M30.3`).

use crate::state::{AtomicProvisionLatch, ProvisionPhase};
use loom::sync::Arc;
use loom::thread;

#[test]
fn loom_double_begin_provisioning_single_winner() {
    loom::model(|| {
        let latch = Arc::new(AtomicProvisionLatch::new());
        let val_ep = latch.mark_validated().unwrap();

        let l1 = Arc::clone(&latch);
        let l2 = Arc::clone(&latch);

        let t1 = thread::spawn(move || l1.begin_provisioning(val_ep));
        let t2 = thread::spawn(move || l2.begin_provisioning(val_ep));

        let r1 = t1.join().unwrap();
        let r2 = t2.join().unwrap();

        assert_ne!(r1.is_ok(), r2.is_ok());
        assert_eq!(latch.snapshot(), (ProvisionPhase::Provisioning, val_ep + 1));
    });
}

#[test]
fn loom_ready_vs_abort_preserves_monotonic_epoch() {
    loom::model(|| {
        let latch = Arc::new(AtomicProvisionLatch::new());
        let val_ep = latch.mark_validated().unwrap();
        let prov_ep = latch.begin_provisioning(val_ep).unwrap();

        let l_ready = Arc::clone(&latch);
        let l_abort = Arc::clone(&latch);
        let l_obs = Arc::clone(&latch);

        let t_ready = thread::spawn(move || l_ready.mark_ready(prov_ep));
        let t_abort = thread::spawn(move || l_abort.abort());
        let t_obs = thread::spawn(move || l_obs.snapshot());

        let r_ready = t_ready.join().unwrap();
        let r_abort = t_abort.join().unwrap();
        let (_seen_st, seen_ep) = t_obs.join().unwrap();

        assert!(r_abort.is_ok());
        let (final_st, final_ep) = latch.snapshot();
        assert_eq!(final_st, ProvisionPhase::Aborted);
        assert!(seen_ep <= final_ep);
        if r_ready.is_ok() {
            assert_eq!(final_ep, prov_ep + 2);
        } else {
            assert_eq!(final_ep, prov_ep + 1);
        }
    });
}
