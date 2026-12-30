//! Loom DPOR concurrency tests for [`SuiteRunLedger`].

use loom::sync::Arc;
use loom::thread;

use crate::ledger::SuiteRunLedger;
use crate::registry::SuiteStatus;

#[test]
fn loom_concurrent_record_and_finalize_is_linearizable() {
    loom::model(|| {
        let ledger = Arc::new(SuiteRunLedger::new());

        let l1 = Arc::clone(&ledger);
        let t1 = thread::spawn(move || u64::from(l1.record(SuiteStatus::Pass)));

        let l2 = Arc::clone(&ledger);
        let t2 = thread::spawn(move || u64::from(l2.record(SuiteStatus::Xfail)));

        let frozen = ledger.finalize();
        let after_finalize_ok = ledger.record(SuiteStatus::Fail);

        let accepted_pass = t1.join().unwrap();
        let accepted_xfail = t2.join().unwrap();

        assert!(!after_finalize_ok);
        assert!(frozen.finalized);
        assert_eq!(frozen.fail, 0);
        assert_eq!(frozen.skipped, 0);

        let post = ledger.snapshot();
        assert!(post.finalized);
        assert_eq!(post.pass, accepted_pass);
        assert_eq!(post.xfail, accepted_xfail);
        assert_eq!(post.fail, 0);
        assert_eq!(post.skipped, 0);
        assert!(frozen.pass <= accepted_pass);
        assert!(frozen.xfail <= accepted_xfail);
    });
}

#[test]
fn loom_double_finalize_returns_identical_snapshot() {
    loom::model(|| {
        let ledger = Arc::new(SuiteRunLedger::new());

        let l1 = Arc::clone(&ledger);
        let t1 = thread::spawn(move || l1.record(SuiteStatus::Pass));

        let l2 = Arc::clone(&ledger);
        let t2 = thread::spawn(move || l2.finalize());

        let snap_main = ledger.finalize();
        let accepted = u64::from(t1.join().unwrap());
        let snap_t2 = t2.join().unwrap();

        assert!(snap_main.finalized);
        assert!(snap_t2.finalized);
        assert_eq!(snap_main, snap_t2);
        assert_eq!(snap_main.pass, accepted);
        assert_eq!(snap_main.total(), accepted);
    });
}

#[test]
fn loom_concurrent_recorders_preserve_exact_counts() {
    loom::model(|| {
        let ledger = Arc::new(SuiteRunLedger::new());

        let l1 = Arc::clone(&ledger);
        let t1 = thread::spawn(move || {
            let a = u64::from(l1.record(SuiteStatus::Pass));
            let b = u64::from(l1.record(SuiteStatus::Fail));
            (a, b)
        });

        let l2 = Arc::clone(&ledger);
        let t2 = thread::spawn(move || {
            let a = u64::from(l2.record(SuiteStatus::Xfail));
            let b = u64::from(l2.record(SuiteStatus::Skipped));
            (a, b)
        });

        let (p, f) = t1.join().unwrap();
        let (x, s) = t2.join().unwrap();
        let snap = ledger.finalize();

        assert_eq!(snap.pass, p);
        assert_eq!(snap.fail, f);
        assert_eq!(snap.xfail, x);
        assert_eq!(snap.skipped, s);
        assert_eq!(snap.total(), p + f + x + s);
        assert!(!ledger.record(SuiteStatus::Pass));
    });
}

#[test]
fn loom_fixpoint_latch_strictly_monotonic() {
    use crate::selfhost_fixpoint::{AtomicFixpointLatch, FixpointStage};

    loom::model(|| {
        let latch = Arc::new(AtomicFixpointLatch::new());

        let l1 = Arc::clone(&latch);
        let t1 = thread::spawn(move || l1.advance_to(FixpointStage::Stage2SelfRebuild));

        let l2 = Arc::clone(&latch);
        let t2 = thread::spawn(move || l2.advance_to(FixpointStage::Stage1TargetBuild));

        let r1 = t1.join().unwrap();
        let _r2 = t2.join().unwrap();
        assert!(r1 >= 2);
        assert!(latch.current_stage() >= 2);
        assert_eq!(
            latch.advance_to(FixpointStage::Stage0HostBootstrap),
            latch.current_stage()
        );
    });
}

#[test]
fn loom_gpu_health_gate_fault_absorbing() {
    use crate::abi_dispatch::{AtomicGpuHealthGate, GPU_HEALTH_FAULT_BIT, GpuFaultKind};

    loom::model(|| {
        let gate = Arc::new(AtomicGpuHealthGate::new_ready());

        let g1 = Arc::clone(&gate);
        let faulter = thread::spawn(move || {
            g1.latch_fault();
        });

        let g2 = Arc::clone(&gate);
        let launcher = thread::spawn(move || g2.try_admit_launch());

        faulter.join().unwrap();
        let _ = launcher.join().unwrap();
        assert_ne!(gate.raw_state() & GPU_HEALTH_FAULT_BIT, 0);
        assert_eq!(gate.try_admit_launch(), Err(GpuFaultKind::DeviceLost));
    });
}
