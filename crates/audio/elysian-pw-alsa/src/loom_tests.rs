use super::pcm::AtomicAlsaLatch;
use loom::sync::Arc;
use loom::thread;

#[test]
fn loom_alsa_latch_xrun_sticky_across_period() {
    loom::model(|| {
        let latch = Arc::new(AtomicAlsaLatch::new());
        let l1 = Arc::clone(&latch);
        let l2 = Arc::clone(&latch);
        let t1 = thread::spawn(move || l1.latch_xrun());
        let t2 = thread::spawn(move || l2.record_period());
        t1.join().unwrap();
        t2.join().unwrap();
        assert_eq!(latch.snapshot(), (1, true));
    });
}
