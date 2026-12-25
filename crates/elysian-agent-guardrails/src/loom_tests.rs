//! Loom DPOR concurrency proofs for [`crate::kill_switch::KillSwitch`].

use loom::sync::Arc;
use loom::thread;

use crate::GuardrailError;
use crate::kill_switch::KillSwitch;

#[test]
fn loom_kill_switch_trip_is_absorbing_under_concurrency() {
    loom::model(|| {
        let ks = Arc::new(KillSwitch::new());
        let k1 = Arc::clone(&ks);
        let k2 = Arc::clone(&ks);

        let t1 = thread::spawn(move || {
            k1.trip();
        });
        let t2 = thread::spawn(move || {
            let _ = k2.check_fence(0);
        });

        t1.join().unwrap();
        t2.join().unwrap();

        assert!(ks.snapshot().killed);
        assert_eq!(ks.check_fence(0), Err(GuardrailError::KillSwitchEngaged));
    });
}

#[test]
fn loom_voice_interrupt_epochs_strictly_monotonic() {
    loom::model(|| {
        let ks = Arc::new(KillSwitch::new());
        let k1 = Arc::clone(&ks);
        let k2 = Arc::clone(&ks);

        let t1 = thread::spawn(move || k1.voice_interrupt());
        let t2 = thread::spawn(move || k2.voice_interrupt());

        let e1 = t1.join().unwrap();
        let e2 = t2.join().unwrap();

        assert_ne!(e1, e2);
        assert!(e1 >= 1 && e1 <= 2);
        assert!(e2 >= 1 && e2 <= 2);
        assert_eq!(ks.snapshot().interrupt_epoch, 2);
        assert!(matches!(
            ks.check_fence(0),
            Err(GuardrailError::VoiceInterrupted {
                expected: 0,
                observed: 2
            })
        ));
    });
}
