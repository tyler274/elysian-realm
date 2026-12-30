// SPDX-FileCopyrightText: Copyright 2026 Tyler Port
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Exhaustive Loom DPOR concurrency tests for [`AtomicL1SelfhostLatch`] (`DAB-1631`).

use alloc::sync::Arc;
use loom::thread;

use crate::state::AtomicL1SelfhostLatch;

#[test]
fn loom_selfhost_latch_fault_is_absorbing() {
    loom::model(|| {
        let latch = Arc::new(AtomicL1SelfhostLatch::new());
        let l1 = Arc::clone(&latch);
        let l2 = Arc::clone(&latch);

        let t1 = thread::spawn(move || {
            l1.trip_fault();
        });
        let t2 = thread::spawn(move || {
            let _ = l2.mark_philia_verified();
        });

        t1.join().unwrap();
        t2.join().unwrap();
        assert!(latch.snapshot().faulted);
        assert!(latch.mark_zfs_mounted().is_err());
        assert!(latch.mark_ready().is_err());
    });
}
