//! Loom DPOR test for `AtomicM51AuditState`.

use loom::sync::Arc;
use loom::thread;

use crate::m51::AtomicM51AuditState;

#[test]
fn loom_m51_audit_latch_fail_absorbs_and_blocks_pass() {
    loom::model(|| {
        let latch = Arc::new(AtomicM51AuditState::new());
        let l1 = Arc::clone(&latch);
        let l2 = Arc::clone(&latch);
        let t1 = thread::spawn(move || {
            let _ = l1.record_pass();
        });
        let t2 = thread::spawn(move || {
            l2.latch_fail();
        });
        t1.join().unwrap();
        t2.join().unwrap();
        let (failed, _checks) = latch.snapshot();
        assert!(failed);
        assert!(!latch.record_pass());
    });
}
