// SPDX-License-Identifier: MIT OR Apache-2.0
//! Loom DPOR concurrency proofs for `ActiveRouteSlot`.

use crate::hotswap::ActiveRouteSlot;
use loom::sync::Arc;
use loom::thread;

#[test]
fn loom_concurrent_hotswap_strictly_monotonic_generation() {
    loom::model(|| {
        let slot = Arc::new(ActiveRouteSlot::new(1));
        let s1 = Arc::clone(&slot);
        let s2 = Arc::clone(&slot);
        let reader = Arc::clone(&slot);

        let t1 = thread::spawn(move || s1.swap_active(10));
        let t2 = thread::spawn(move || s2.swap_active(20));
        let (obs_id, obs_gen) = reader.load_active();

        let (id1, g1) = t1.join().unwrap();
        let (id2, g2) = t2.join().unwrap();

        // Observed pair is always one of the three valid committed states (no tearing).
        assert!(
            matches!((obs_id, obs_gen), (1, 0) | (10, 1 | 2) | (20, 1 | 2)),
            "unexpected torn route slot ({obs_id}, {obs_gen})"
        );
        assert_eq!((id1, id2), (10, 20));
        assert!(g1 != g2);
        assert!((1..=2).contains(&g1) && (1..=2).contains(&g2));
        let (final_id, final_gen) = slot.load_active();
        assert_eq!(final_gen, 2);
        assert!(final_id == 10 || final_id == 20);
    });
}
