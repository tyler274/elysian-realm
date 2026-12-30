// SPDX-FileCopyrightText: Copyright 2026 Tyler Port
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Loom DPOR concurrency proofs for `AtomicM34AuditLatch`.

use loom::sync::Arc;
use loom::thread;

use crate::m34::latch::{AtomicM34AuditLatch, M34_SEALED_CLEAN_BIT, M34_VIOLATION_TRIPPED_BIT};

#[test]
fn loom_violation_always_clears_clean_seal() {
    loom::model(|| {
        let latch = Arc::new(AtomicM34AuditLatch::new());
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
        assert_ne!(snap & M34_VIOLATION_TRIPPED_BIT, 0);
        assert_eq!(snap & M34_SEALED_CLEAN_BIT, 0);
        assert!(!latch.seal_clean());
    });
}

#[test]
fn loom_seal_after_violation_rejected() {
    loom::model(|| {
        let latch = Arc::new(AtomicM34AuditLatch::new());
        let l1 = Arc::clone(&latch);
        let t1 = thread::spawn(move || {
            l1.record_violation();
        });
        t1.join().expect("t1");
        assert!(!latch.seal_clean());
    });
}
