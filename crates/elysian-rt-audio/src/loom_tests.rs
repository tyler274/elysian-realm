//! Loom DPOR concurrency tests for `SpscAudioRing` and `AtomicAudioLatch`.

use loom::sync::Arc;
use loom::thread;

use crate::latch::AtomicAudioLatch;
use crate::ring::SpscAudioRing;

#[test]
fn loom_audio_latch_fault_absorbing() {
    loom::model(|| {
        let latch = Arc::new(AtomicAudioLatch::new());
        let l1 = Arc::clone(&latch);
        let l2 = Arc::clone(&latch);

        let t1 = thread::spawn(move || {
            l1.record_xrun();
            l1.latch_fault();
        });
        let t2 = thread::spawn(move || {
            l2.record_xrun();
            l2.record_xrun();
        });

        t1.join().unwrap();
        t2.join().unwrap();

        let (faulted, xruns) = latch.snapshot();
        assert!(faulted);
        assert_eq!(xruns, 3);
    });
}

#[test]
fn loom_spsc_ring_single_frame_handoff() {
    loom::model(|| {
        let ring = Arc::new(SpscAudioRing::new(2).unwrap());
        let prod = Arc::clone(&ring);
        let cons = Arc::clone(&ring);

        let t1 = thread::spawn(move || {
            assert_eq!(prod.push(0x1234), Ok(()));
        });
        let t2 = thread::spawn(move || {
            if let Ok(v) = cons.pop() {
                assert_eq!(v, 0x1234);
                true
            } else {
                false
            }
        });

        t1.join().unwrap();
        let popped = t2.join().unwrap();
        if !popped {
            assert_eq!(ring.pop(), Ok(0x1234));
        }
        assert!(ring.is_empty());
    });
}
