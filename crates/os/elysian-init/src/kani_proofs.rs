//! Unconstrained (assume-free) Kani harnesses for `elysian-init`.

use crate::notify::{NotifyTracker, validate_fd_name};
use crate::supervisor::backoff_delay_ms;
use crate::{MAX_BACKOFF_MS, MAX_FDSTORE};

#[kani::proof]
fn kani_backoff_bounded_and_monotonic() {
    let base: u64 = kani::any();
    let a: u32 = kani::any();
    let d1 = backoff_delay_ms(base, a);
    let d2 = backoff_delay_ms(base, a.saturating_add(1));
    assert!(d1 <= MAX_BACKOFF_MS);
    assert!(d2 <= MAX_BACKOFF_MS);
    assert!(d2 >= d1);
}

#[kani::proof]
fn kani_watchdog_expiry_no_underflow() {
    let last: u64 = kani::any();
    let now: u64 = kani::any();
    let interval: u64 = kani::any();
    let tracker = NotifyTracker::new(Some(interval), last);
    let expired = tracker.is_watchdog_expired(now);
    if interval == 0 || now <= last {
        assert!(!expired);
    }
}

#[kani::proof]
#[kani::unwind(3)]
fn kani_validate_fd_name_rejects_colon_slash_ctrl() {
    let b: u8 = kani::any();
    let buf = [b & 0x7f];
    if let Ok(s) = core::str::from_utf8(&buf) {
        let ok = validate_fd_name(s).is_ok();
        let b7 = buf[0];
        if b7 < 0x21 || b7 == 0x7f || b7 == b':' || b7 == b'/' {
            assert!(!ok);
        } else {
            assert!(ok);
        }
    }
}

#[kani::proof]
fn kani_fdstore_cap_constant_positive() {
    let tracker = NotifyTracker::default();
    assert!(tracker.fdstore_len() <= MAX_FDSTORE);
    assert!(MAX_FDSTORE > 0);
}
