// SPDX-FileCopyrightText: Copyright 2026 Tyler Port
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Loom DPOR concurrency proofs for `AtomicM36AuditLatch`.

use loom::sync::Arc;
use loom::thread;

use crate::m36::latch::{AtomicM36AuditLatch, M36_SEALED_CLEAN_BIT, M36_VIOLATION_TRIPPED_BIT};

#[test]
fn loom_violation_always_clears_clean_seal() {
    loom::model(|| {
        let latch = Arc::new(AtomicM36AuditLatch::new());
        let l1 = Arc::clone(&latch);
        let l2 = Arc::clone(&latch);
        let t1 = thread::spawn(move || {
            let _ = l1.seal_clean();
        });
        let t2 = thread::spawn(move || {
            l2.record_violation();
        });
        t1.join().expect("t1");
        t2.join().expect("t2");
        let snap = latch.snapshot();
        assert_ne!(snap & M36_VIOLATION_TRIPPED_BIT, 0);
        assert_eq!(snap & M36_SEALED_CLEAN_BIT, 0);
        assert!(!latch.seal_clean());
    });
}

#[test]
fn loom_seal_after_violation_rejected() {
    loom::model(|| {
        let latch = Arc::new(AtomicM36AuditLatch::new());
        let l1 = Arc::clone(&latch);
        let t1 = thread::spawn(move || {
            l1.record_violation();
        });
        t1.join().expect("t1");
        assert!(!latch.seal_clean());
    });
}
