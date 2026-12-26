//! Loom DPOR concurrency models for `AtomicSynthStats`.

use loom::sync::Arc;
use loom::thread;

use crate::aig::AtomicSynthStats;

#[test]
fn loom_synth_stats_concurrent_jobs_exact() {
    loom::model(|| {
        let stats = Arc::new(AtomicSynthStats::new());
        let s1 = Arc::clone(&stats);
        let s2 = Arc::clone(&stats);

        let t1 = thread::spawn(move || {
            s1.record_job_ok();
        });
        let t2 = thread::spawn(move || {
            s2.record_job_ok();
        });

        t1.join().unwrap();
        t2.join().unwrap();
        assert_eq!(stats.snapshot(), (false, 2));
    });
}

#[test]
fn loom_synth_stats_equiv_fail_is_absorbing() {
    loom::model(|| {
        let stats = Arc::new(AtomicSynthStats::new());
        let s1 = Arc::clone(&stats);
        let s2 = Arc::clone(&stats);

        let failer = thread::spawn(move || {
            s1.latch_equiv_failure();
        });
        let worker = thread::spawn(move || {
            s2.record_job_ok();
        });

        failer.join().unwrap();
        worker.join().unwrap();
        assert_eq!(stats.snapshot(), (true, 1));
    });
}
