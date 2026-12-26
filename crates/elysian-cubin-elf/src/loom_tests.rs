// SPDX-FileCopyrightText: Copyright 2026 Tyler Port
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Exhaustive Loom DPOR concurrency tests for [`AtomicCubinCacheLatch`] (`DAB-1603`).

use alloc::sync::Arc;
use loom::thread;

use crate::router::{AtomicCubinCacheLatch, RouteTier};

#[test]
fn loom_cache_latch_concurrent_route_counts() {
    loom::model(|| {
        let latch = Arc::new(AtomicCubinCacheLatch::new());
        let l1 = Arc::clone(&latch);
        let l2 = Arc::clone(&latch);

        let t1 = thread::spawn(move || {
            l1.record_route(RouteTier::NativeLibFastPath).unwrap();
        });
        let t2 = thread::spawn(move || {
            l2.record_route(RouteTier::FatbinPtx).unwrap();
        });

        t1.join().unwrap();
        t2.join().unwrap();
        let snap = latch.snapshot();
        assert!(!snap.faulted);
        assert_eq!(snap.native_hits, 1);
        assert_eq!(snap.ptx_hits, 1);
        assert_eq!(snap.sass_hits, 0);
    });
}

#[test]
fn loom_cache_latch_fault_absorbing() {
    loom::model(|| {
        let latch = Arc::new(AtomicCubinCacheLatch::new());
        let l1 = Arc::clone(&latch);
        let l2 = Arc::clone(&latch);

        let t1 = thread::spawn(move || {
            l1.trip_fault();
        });
        let t2 = thread::spawn(move || {
            let _ = l2.record_route(RouteTier::StrippedSass);
        });

        t1.join().unwrap();
        t2.join().unwrap();
        assert!(latch.snapshot().faulted);
        assert!(latch.record_route(RouteTier::FatbinPtx).is_err());
    });
}
