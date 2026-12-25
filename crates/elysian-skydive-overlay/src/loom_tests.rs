//! Loom DPOR concurrency tests for `elysian-skydive-overlay`.

use loom::sync::Arc;
use loom::thread;

use elysian_agent_guardrails::KillSwitch;

use crate::stream::{StreamCoordinator, TtsChunk};

#[test]
fn loom_barge_in_epoch_monotonic_and_stale_chunk_rejected() {
    loom::model(|| {
        let ks = Arc::new(KillSwitch::new());
        let coord = Arc::new(StreamCoordinator::new());

        let t1 = {
            let ks = Arc::clone(&ks);
            let coord = Arc::clone(&coord);
            thread::spawn(move || coord.barge_in(&ks, 25).unwrap())
        };
        let obs1 = coord.current_epoch();
        let obs2 = coord.current_epoch();
        let e_new = t1.join().unwrap();

        assert!(obs2 >= obs1);
        assert!(e_new >= 1);
        assert!(coord.current_epoch() >= e_new);
        assert!(
            coord
                .accept_tts_chunk(
                    TtsChunk {
                        turn_id: 1,
                        chunk_seq: 0,
                        duration_ms: 20,
                        epoch: 0,
                    },
                    &ks
                )
                .is_err()
        );
    });
}

#[test]
fn loom_kill_switch_preempts_concurrent_tts_admission() {
    loom::model(|| {
        let ks = Arc::new(KillSwitch::new());
        let coord = Arc::new(StreamCoordinator::new());

        let killer = {
            let ks = Arc::clone(&ks);
            thread::spawn(move || ks.trip())
        };
        let _ = coord.accept_tts_chunk(
            TtsChunk {
                turn_id: 1,
                chunk_seq: 0,
                duration_ms: 20,
                epoch: 0,
            },
            &ks,
        );
        killer.join().unwrap();
        assert!(
            coord
                .accept_tts_chunk(
                    TtsChunk {
                        turn_id: 1,
                        chunk_seq: 1,
                        duration_ms: 20,
                        epoch: 0,
                    },
                    &ks
                )
                .is_err()
        );
    });
}
