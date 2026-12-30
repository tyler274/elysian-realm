//! Loom DPOR concurrency tests for [`crate::registry::PublicationRegistry`].

use loom::sync::Arc;
use loom::thread;

use crate::registry::PublicationRegistry;

#[test]
fn loom_registry_ids_are_unique() {
    loom::model(|| {
        let reg = Arc::new(PublicationRegistry::new(2));
        let r1 = Arc::clone(&reg);
        let t1 = thread::spawn(move || r1.next_artifact_id());
        let r2 = Arc::clone(&reg);
        let t2 = thread::spawn(move || r2.next_artifact_id());

        let id1 = t1.join().unwrap();
        let id2 = t2.join().unwrap();
        assert_ne!(id1, id2);
        assert!((id1 == 1 && id2 == 2) || (id1 == 2 && id2 == 1));
    });
}

#[test]
fn loom_registry_slot_bound_never_exceeded() {
    loom::model(|| {
        let reg = Arc::new(PublicationRegistry::new(1));
        let r1 = Arc::clone(&reg);
        let t1 = thread::spawn(move || {
            let got = r1.try_acquire_slot();
            if got {
                assert!(r1.active_count() <= 1);
                r1.release_slot();
            }
            got
        });
        let r2 = Arc::clone(&reg);
        let t2 = thread::spawn(move || {
            let got = r2.try_acquire_slot();
            if got {
                assert!(r2.active_count() <= 1);
                r2.release_slot();
            }
            got
        });

        let g1 = t1.join().unwrap();
        let g2 = t2.join().unwrap();
        assert!(g1 || g2);
        assert_eq!(reg.active_count(), 0);
    });
}
