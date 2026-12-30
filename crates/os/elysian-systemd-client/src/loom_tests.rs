//! Loom DPOR concurrency verification for [`AtomicClientState`].

use std::sync::Arc;

use loom::thread;

use crate::latch::AtomicClientState;

#[test]
fn loom_client_state_handle_epoch_and_absorbing_fault() {
    loom::model(|| {
        let state = Arc::new(AtomicClientState::new(0, 0));
        let s1 = Arc::clone(&state);
        let s2 = Arc::clone(&state);
        let t1 = thread::spawn(move || {
            let _ = s1.acquire_handle();
            let _ = s1.tick_epoch();
        });
        let t2 = thread::spawn(move || {
            let _ = s2.acquire_handle();
            let _ = s2.latch_fault();
        });
        t1.join().expect("t1");
        t2.join().expect("t2");
        let (handles, epoch, faulted) = state.snapshot();
        assert_eq!(handles, 2);
        assert_eq!(epoch, 1);
        assert!(faulted);
        assert!(state.is_faulted());
    });
}
