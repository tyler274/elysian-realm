//! Loom DPOR concurrency proofs for `AtomicBenchTelemetry`.

use loom::sync::Arc;
use loom::thread;

use crate::stats::AtomicBenchTelemetry;

#[test]
fn loom_telemetry_fault_bit_is_absorbing() {
    loom::model(|| {
        let tel = Arc::new(AtomicBenchTelemetry::new());
        let t1 = Arc::clone(&tel);
        let t2 = Arc::clone(&tel);
        let h1 = thread::spawn(move || {
            t1.record_run();
            t1.record_fault();
        });
        let h2 = thread::spawn(move || {
            t2.record_run();
        });
        h1.join().expect("h1");
        h2.join().expect("h2");
        let snap = tel.snapshot();
        assert_eq!(snap.completed, 2);
        assert!(snap.faulted);
    });
}
