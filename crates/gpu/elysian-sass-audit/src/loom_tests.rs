// SPDX-FileCopyrightText: Copyright 2026 Tyler Port
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Loom DPOR concurrency tests for `AtomicM33AuditLatch`.

use loom::sync::Arc;
use loom::thread;

use crate::latch::AtomicM33AuditLatch;

#[test]
fn loom_finding_races_with_clean_seal() {
    loom::model(|| {
        let latch = Arc::new(AtomicM33AuditLatch::new());
        let l1 = Arc::clone(&latch);
        let l2 = Arc::clone(&latch);

        let t1 = thread::spawn(move || l1.record_finding());
        let t2 = thread::spawn(move || l2.try_seal_clean());

        let _ = t1.join().unwrap();
        let _ = t2.join().unwrap();

        let (findings, tripped, sealed) = latch.snapshot();
        assert_eq!(findings, 1);
        assert!(tripped);
        assert!(!sealed);
    });
}

#[test]
fn loom_two_concurrent_findings_exact_count() {
    loom::model(|| {
        let latch = Arc::new(AtomicM33AuditLatch::new());
        let l1 = Arc::clone(&latch);
        let l2 = Arc::clone(&latch);

        let t1 = thread::spawn(move || l1.record_finding());
        let t2 = thread::spawn(move || l2.record_finding());

        let _ = t1.join().unwrap();
        let _ = t2.join().unwrap();

        let (findings, tripped, sealed) = latch.snapshot();
        assert_eq!(findings, 2);
        assert!(tripped);
        assert!(!sealed);
    });
}
