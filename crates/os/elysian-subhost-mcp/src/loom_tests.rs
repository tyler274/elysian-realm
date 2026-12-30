//! Exhaustive Loom DPOR concurrency tests for [`BridgeKillSwitch`].

use loom::sync::Arc;
use loom::thread;

use crate::auth::BridgeKillSwitch;
use crate::protocol::BridgeError;

#[test]
fn loom_kill_switch_blocks_new_sessions_after_trip() {
    loom::model(|| {
        let ks = Arc::new(BridgeKillSwitch::new());
        let ks_trip = Arc::clone(&ks);
        let ks_enter = Arc::clone(&ks);

        let t_trip = thread::spawn(move || {
            ks_trip.trip();
            assert!(ks_trip.is_tripped());
        });
        let t_enter = thread::spawn(move || match ks_enter.try_begin_session() {
            Ok(()) => {
                ks_enter.end_session();
                true
            }
            Err(BridgeError::KillSwitchTripped) => false,
            Err(other) => panic!("unexpected error: {other:?}"),
        });

        t_trip.join().unwrap();
        let _entered = t_enter.join().unwrap();
        assert!(ks.is_tripped());
        assert_eq!(ks.active_sessions(), 0);
        assert_eq!(ks.try_begin_session(), Err(BridgeError::KillSwitchTripped));
    });
}

#[test]
fn loom_concurrent_sessions_preserve_count_and_kill_bit() {
    loom::model(|| {
        let ks = Arc::new(BridgeKillSwitch::new());
        let k1 = Arc::clone(&ks);
        let k2 = Arc::clone(&ks);

        let t1 = thread::spawn(move || {
            if k1.try_begin_session().is_ok() {
                k1.end_session();
            }
        });
        let t2 = thread::spawn(move || {
            if k2.try_begin_session().is_ok() {
                k2.end_session();
            }
        });

        t1.join().unwrap();
        t2.join().unwrap();
        assert_eq!(ks.active_sessions(), 0);
        assert!(!ks.is_tripped());
    });
}
