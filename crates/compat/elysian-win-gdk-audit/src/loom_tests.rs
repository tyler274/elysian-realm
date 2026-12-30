use super::latch::AtomicWinGdkAuditLatch;
use loom::sync::Arc;
use loom::thread;

#[test]
fn loom_m39_fault_is_absorbing() {
    loom::model(|| {
        let latch = Arc::new(AtomicWinGdkAuditLatch::new());
        let l1 = Arc::clone(&latch);
        let l2 = Arc::clone(&latch);
        let t1 = thread::spawn(move || l1.latch_fault());
        let t2 = thread::spawn(move || l2.record_pass());
        let (_, f1) = t1.join().unwrap();
        let _ = t2.join().unwrap();
        assert!(f1);
        let (ep, f_final) = latch.snapshot();
        assert!(f_final);
        assert!(ep <= 1);
    });
}

#[test]
fn loom_m39_epochs_strictly_monotonic() {
    loom::model(|| {
        let latch = Arc::new(AtomicWinGdkAuditLatch::new());
        let l1 = Arc::clone(&latch);
        let l2 = Arc::clone(&latch);
        let t1 = thread::spawn(move || l1.record_pass().0);
        let t2 = thread::spawn(move || l2.record_pass().0);
        let e1 = t1.join().unwrap();
        let e2 = t2.join().unwrap();
        assert!(e1 >= 1 && e2 >= 1);
        assert_ne!(e1, e2);
        assert_eq!(latch.snapshot(), (2, false));
    });
}
