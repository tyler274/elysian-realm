// SPDX-FileCopyrightText: Copyright 2026 Tyler Port
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Exhaustive Loom DPOR concurrency tests for [`AtomicCongestionCell`] and
//! [`AtomicRouterLatch`] (`DAB-1442`).

use alloc::sync::Arc;
use loom::thread;

use crate::congestion::{AtomicCongestionCell, AtomicRouterLatch};

#[test]
fn loom_congestion_cell_concurrent_inc_dec_conserves_zero() {
    loom::model(|| {
        let cell = Arc::new(AtomicCongestionCell::new(0, 0));
        let c1 = Arc::clone(&cell);
        let c2 = Arc::clone(&cell);

        let t1 = thread::spawn(move || {
            assert!(c1.try_increment_occupancy(4).is_ok());
            assert!(c1.try_decrement_occupancy().is_some());
        });
        let t2 = thread::spawn(move || {
            assert!(c2.try_increment_occupancy(4).is_ok());
            assert!(c2.try_decrement_occupancy().is_some());
        });

        t1.join().unwrap();
        t2.join().unwrap();
        assert_eq!(cell.snapshot().occupancy, 0);
    });
}

#[test]
fn loom_router_latch_single_completion_winner() {
    loom::model(|| {
        let latch = Arc::new(AtomicRouterLatch::new(0));
        let l1 = Arc::clone(&latch);
        let l2 = Arc::clone(&latch);

        let t1 = thread::spawn(move || l1.try_mark_complete());
        let t2 = thread::spawn(move || l2.try_mark_complete());

        let w1 = t1.join().unwrap();
        let w2 = t2.join().unwrap();
        assert_eq!(u8::from(w1) + u8::from(w2), 1);
        assert!(latch.snapshot().completed);
    });
}

#[test]
fn loom_router_latch_fault_is_absorbing() {
    loom::model(|| {
        let latch = Arc::new(AtomicRouterLatch::new(0));
        let l1 = Arc::clone(&latch);
        let l2 = Arc::clone(&latch);

        let t1 = thread::spawn(move || {
            let _ = l1.trip_fault();
        });
        let t2 = thread::spawn(move || l2.try_advance_iteration());

        t1.join().unwrap();
        let _ = t2.join().unwrap();
        assert!(latch.snapshot().faulted);
        assert!(latch.try_advance_iteration().is_none());
        assert!(!latch.try_mark_complete());
    });
}
