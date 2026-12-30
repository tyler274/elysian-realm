//! Exhaustive Loom DPOR tests for [`AtomicForgeAuditGate`].

use crate::ForgeAuditError;
use crate::audit_gate::AtomicForgeAuditGate;
use loom::sync::Arc;
use loom::thread;

#[test]
fn loom_finding_vs_seal_ready_mutually_exclusive() {
    loom::model(|| {
        let gate = Arc::new(AtomicForgeAuditGate::new());
        let g1 = Arc::clone(&gate);
        let g2 = Arc::clone(&gate);
        let go = Arc::clone(&gate);

        let t1 = thread::spawn(move || g1.record_blocking_finding());
        let t2 = thread::spawn(move || g2.seal_cutover_ready());
        let to = thread::spawn(move || go.snapshot());

        let r_find = t1.join().unwrap();
        let r_seal = t2.join().unwrap();
        let obs = to.join().unwrap();

        assert!(!(obs.blocked && obs.cutover_ready));
        let fin = gate.snapshot();
        assert!(!(fin.blocked && fin.cutover_ready));
        match (r_find, r_seal) {
            (Ok(1), Err(ForgeAuditError::CutoverBlocked)) => {
                assert!(fin.blocked && !fin.cutover_ready && fin.p0_p1_findings == 1);
            }
            (Err(ForgeAuditError::GateAlreadySealed), Ok(())) => {
                assert!(!fin.blocked && fin.cutover_ready && fin.p0_p1_findings == 0);
            }
            other => panic!("unexpected outcome: {other:?}"),
        }
    });
}

#[test]
fn loom_concurrent_findings_count_monotonically() {
    loom::model(|| {
        let gate = Arc::new(AtomicForgeAuditGate::new());
        let g1 = Arc::clone(&gate);
        let g2 = Arc::clone(&gate);

        let t1 = thread::spawn(move || g1.record_blocking_finding().unwrap());
        let t2 = thread::spawn(move || g2.record_blocking_finding().unwrap());

        let c1 = t1.join().unwrap();
        let c2 = t2.join().unwrap();
        assert!((c1 == 1 && c2 == 2) || (c1 == 2 && c2 == 1));
        assert_eq!(gate.snapshot().p0_p1_findings, 2);
    });
}

#[test]
fn loom_double_seal_ready_is_idempotent() {
    loom::model(|| {
        let gate = Arc::new(AtomicForgeAuditGate::new());
        let g1 = Arc::clone(&gate);
        let g2 = Arc::clone(&gate);

        let t1 = thread::spawn(move || g1.seal_cutover_ready());
        let t2 = thread::spawn(move || g2.seal_cutover_ready());

        assert_eq!(t1.join().unwrap(), Ok(()));
        assert_eq!(t2.join().unwrap(), Ok(()));
        assert!(gate.snapshot().cutover_ready);
    });
}
