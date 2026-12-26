//! Loom DPOR concurrency proofs for [`AtomicDogfoodCounters`] (`DAB-1484`).

use loom::sync::Arc;
use loom::thread;

use crate::event::AtomicDogfoodCounters;

#[test]
fn loom_dogfood_counters_monotonic_and_lossless() {
    loom::model(|| {
        let counters = Arc::new(AtomicDogfoodCounters::new());

        let c1 = Arc::clone(&counters);
        let t1 = thread::spawn(move || {
            c1.record_event(true, 2);
        });

        let c2 = Arc::clone(&counters);
        let t2 = thread::spawn(move || {
            c2.record_event(false, 1);
            c2.record_outbound_blocked();
        });

        t1.join().unwrap();
        t2.join().unwrap();

        let snap = counters.snapshot();
        assert_eq!(snap.total_events, 2);
        assert_eq!(snap.parity_mismatches, 1);
        assert_eq!(snap.outbound_blocked, 1);
        assert_eq!(snap.redactions_applied, 3);
    });
}
