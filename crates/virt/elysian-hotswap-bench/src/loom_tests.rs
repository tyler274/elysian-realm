//! Loom DPOR concurrency proof for [`AtomicBenchCounters`] (`DAB-1431`).

use loom::sync::Arc;
use loom::thread;

use crate::quiesce::{AtomicBenchCounters, SUB_MS_BUDGET_NS};

#[test]
fn loom_bench_counters_lossless() {
    loom::model(|| {
        let counters = Arc::new(AtomicBenchCounters::new());

        let c1 = Arc::clone(&counters);
        let t1 = thread::spawn(move || {
            c1.record_sample(500);
        });

        let c2 = Arc::clone(&counters);
        let t2 = thread::spawn(move || {
            c2.record_sample(SUB_MS_BUDGET_NS + 1);
        });

        t1.join().unwrap();
        t2.join().unwrap();

        assert_eq!(counters.snapshot(), (2, 1));
    });
}
