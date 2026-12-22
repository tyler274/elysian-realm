//! Exhaustive Loom concurrency tests modeling CAS dedup insert vs lease-aware
//! GC mark-and-sweep (`DAB-759`).
//!
//! Note: `storage.rs` coordinates across processes via atomic filesystem
//! renames (outside Loom's shared-memory model). These tests exhaustively check
//! a race-free atomic pin/eviction state word paired with
//! `lease::is_lease_protected` and `lease::can_evict_blob`.

use crate::lease::{can_evict_blob, is_lease_protected};
use loom::sync::Arc;
use loom::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use loom::thread;

const EVICTED_BIT: usize = 1;
const PIN_INC: usize = 2;

struct CasSlot {
    /// Bit 0 = evicted; bits 1.. = active lease/insert pin count.
    /// Packing both in one atomic word prevents the load(pins)/store(evicted) TOCTOU.
    state: AtomicUsize,
    present: AtomicBool,
}

impl CasSlot {
    fn new(present: bool) -> Self {
        Self {
            state: AtomicUsize::new(0),
            present: AtomicBool::new(present),
        }
    }

    fn try_pin(&self) -> bool {
        let mut cur = self.state.load(Ordering::Acquire);
        loop {
            if (cur & EVICTED_BIT) != 0 {
                return false;
            }
            match self.state.compare_exchange_weak(
                cur,
                cur + PIN_INC,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => return true,
                Err(next) => cur = next,
            }
        }
    }

    fn unpin(&self) {
        self.state.fetch_sub(PIN_INC, Ordering::AcqRel);
    }

    fn try_evict(&self) -> bool {
        let active_lease = (self.state.load(Ordering::Acquire) & !EVICTED_BIT) != 0;
        let protected = is_lease_protected(false, if active_lease { 200 } else { 50 }, 100);
        if !can_evict_blob(protected, false) {
            return false;
        }
        // Only transition live-and-unpinned (0) -> EVICTED_BIT atomically.
        if self
            .state
            .compare_exchange(0, EVICTED_BIT, Ordering::AcqRel, Ordering::Acquire)
            .is_ok()
        {
            self.present.store(false, Ordering::Release);
            true
        } else {
            false
        }
    }
}

#[test]
fn loom_cas_pin_vs_gc_never_evicts_live_blob() {
    loom::model(|| {
        let slot = Arc::new(CasSlot::new(true));

        let s_w = Arc::clone(&slot);
        let writer = thread::spawn(move || {
            if s_w.try_pin() {
                assert!(s_w.present.load(Ordering::Acquire));
                s_w.unpin();
            }
        });

        let s_gc = Arc::clone(&slot);
        let gc = thread::spawn(move || {
            if s_gc.try_evict() {
                assert_eq!(s_gc.state.load(Ordering::Acquire), EVICTED_BIT);
                assert!(!s_gc.present.load(Ordering::Acquire));
            }
        });

        writer.join().unwrap();
        gc.join().unwrap();
    });
}

#[test]
fn loom_cas_concurrent_double_insert_deduplicates() {
    loom::model(|| {
        let published = Arc::new(AtomicBool::new(false));
        let writes_won = Arc::new(AtomicUsize::new(0));
        let slot = Arc::new(CasSlot::new(true));

        let mut handles = Vec::new();
        for _ in 0..2 {
            let pub_c = Arc::clone(&published);
            let win_c = Arc::clone(&writes_won);
            let s_c = Arc::clone(&slot);
            handles.push(thread::spawn(move || {
                assert!(s_c.try_pin());
                if pub_c
                    .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
                    .is_ok()
                {
                    win_c.fetch_add(1, Ordering::Relaxed);
                }
                assert!(pub_c.load(Ordering::Acquire));
                s_c.unpin();
            }));
        }
        for h in handles {
            h.join().unwrap();
        }
        assert!(published.load(Ordering::Acquire));
        assert_eq!(writes_won.load(Ordering::Relaxed), 1);
        assert_eq!(slot.state.load(Ordering::Acquire), 0);
    });
}

#[test]
fn loom_cas_expired_unpinned_blob_reclaimed() {
    loom::model(|| {
        let slot = Arc::new(CasSlot::new(true));
        let s_gc = Arc::clone(&slot);
        let gc = thread::spawn(move || assert!(s_gc.try_evict()));
        gc.join().unwrap();
        assert!(!slot.present.load(Ordering::Acquire));
        assert_eq!(slot.state.load(Ordering::Acquire), EVICTED_BIT);
    });
}
