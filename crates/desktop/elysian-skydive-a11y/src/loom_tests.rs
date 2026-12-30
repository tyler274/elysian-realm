//! Exhaustive Loom DPOR concurrency tests for `VoiceTurnCoordinator` (`DAB-721`).

use std::sync::Arc;

use loom::model;
use loom::thread;

use crate::voice_turn::VoiceTurnCoordinator;

#[test]
fn barge_in_prevents_stale_epoch_audio_emit() {
    model(|| {
        let coord = Arc::new(VoiceTurnCoordinator::new());
        let t1 = coord.begin_turn();

        let c_emit = Arc::clone(&coord);
        let c_barge = Arc::clone(&coord);

        let h_barge = thread::spawn(move || {
            let _ = c_barge.request_barge_in(t1);
        });
        let h_emit = thread::spawn(move || {
            let _ = c_emit.try_emit_audio(t1);
        });

        h_barge.join().unwrap();
        h_emit.join().unwrap();

        // Once barge-in has completed, no stale frame for t1 may ever emit.
        assert!(!coord.try_emit_audio(t1));
        assert!(coord.current_epoch() > t1);
    });
}

#[test]
fn mute_prevents_concurrent_turn_speech() {
    model(|| {
        let coord = Arc::new(VoiceTurnCoordinator::new());
        let c_turn = Arc::clone(&coord);
        let c_mute = Arc::clone(&coord);

        let h_mute = thread::spawn(move || {
            c_mute.mute();
        });
        let h_turn = thread::spawn(move || c_turn.begin_turn());

        h_mute.join().unwrap();
        let t = h_turn.join().unwrap();

        // After global mute completes, no turn may emit audio.
        assert!(!coord.try_emit_audio(t));
    });
}
