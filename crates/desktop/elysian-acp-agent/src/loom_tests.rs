//! Loom DPOR concurrency tests for voice-dictation barge-in preemption and
//! mid-thread provider hot-swap metrics (`DAB-1058`, `DAB-1055`).

use loom::sync::Arc;
use loom::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use loom::thread;

use elysian_llm_router::{pack_route_slot, unpack_route_slot};

use crate::runtime::{AcpRuntimeMetrics, stream_allowed};
use crate::skydive_harness::{HARNESS_ACTIVE_TURN, is_voice_action_authorized};

#[test]
fn loom_voice_barge_in_vs_stream_emit_fence() {
    loom::model(|| {
        let killed = Arc::new(AtomicBool::new(false));
        let epoch = Arc::new(AtomicU64::new(0));
        let metrics = Arc::new(AcpRuntimeMetrics::new());

        let k1 = Arc::clone(&killed);
        let e1 = Arc::clone(&epoch);
        let m1 = Arc::clone(&metrics);
        let emitter = thread::spawn(move || {
            let obs_k = k1.load(Ordering::Acquire);
            let obs_e = e1.load(Ordering::Acquire);
            if stream_allowed(obs_k, 0, obs_e) {
                m1.record_chunk();
                true
            } else {
                m1.record_barge_in();
                false
            }
        });

        let e2 = Arc::clone(&epoch);
        let m2 = Arc::clone(&metrics);
        let interrupter = thread::spawn(move || {
            let next = e2.fetch_add(1, Ordering::AcqRel) + 1;
            m2.record_barge_in();
            next
        });

        let emitted = emitter.join().unwrap();
        let next_epoch = interrupter.join().unwrap();
        assert_eq!(next_epoch, 1);
        let (chunks, cancels, swaps, approvals) = metrics.snapshot();
        assert_eq!(swaps, 0);
        assert_eq!(approvals, 0);
        if emitted {
            assert_eq!(chunks, 1);
            assert_eq!(cancels, 1);
        } else {
            assert_eq!(chunks, 0);
            assert_eq!(cancels, 2);
        }
    });
}

#[test]
fn loom_hotswap_route_slot_is_tear_free() {
    loom::model(|| {
        let slot = Arc::new(AtomicU64::new(pack_route_slot(1, 0)));
        let metrics = Arc::new(AcpRuntimeMetrics::new());

        let s1 = Arc::clone(&slot);
        let m1 = Arc::clone(&metrics);
        let writer = thread::spawn(move || {
            let next = pack_route_slot(2, 1);
            s1.store(next, Ordering::Release);
            m1.record_swap();
        });

        let s2 = Arc::clone(&slot);
        let reader = thread::spawn(move || unpack_route_slot(s2.load(Ordering::Acquire)));

        writer.join().unwrap();
        let observed = reader.join().unwrap();
        assert!(observed == (1, 0) || observed == (2, 1));
        assert_eq!(metrics.snapshot().2, 1);
    });
}

#[test]
fn loom_voice_action_blocked_by_concurrent_kill_or_barge_in() {
    loom::model(|| {
        let killed = Arc::new(AtomicBool::new(false));
        let epoch = Arc::new(AtomicU64::new(0));

        let k1 = Arc::clone(&killed);
        let e1 = Arc::clone(&epoch);
        let actor = thread::spawn(move || {
            let obs_k = k1.load(Ordering::Acquire);
            let obs_e = e1.load(Ordering::Acquire);
            is_voice_action_authorized(HARNESS_ACTIVE_TURN, obs_k, 0, obs_e, true, true)
        });

        let k2 = Arc::clone(&killed);
        let e2 = Arc::clone(&epoch);
        let stopper = thread::spawn(move || {
            e2.fetch_add(1, Ordering::AcqRel);
            k2.store(true, Ordering::Release);
        });

        let allowed = actor.join().unwrap();
        stopper.join().unwrap();
        assert!(killed.load(Ordering::Acquire));
        assert_eq!(epoch.load(Ordering::Acquire), 1);
        // After stopper completes, any subsequent check MUST fail closed.
        assert!(!is_voice_action_authorized(
            HARNESS_ACTIVE_TURN,
            killed.load(Ordering::Acquire),
            0,
            epoch.load(Ordering::Acquire),
            true,
            true,
        ));
        let _ = allowed;
    });
}
