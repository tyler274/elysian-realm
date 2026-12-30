//! Non-vacuous Kani formal verification harnesses (zero `kani::assume`).

use crate::key::canonical_bounded_frame;
use crate::lease::{can_evict_blob, is_lease_protected};
use crate::storage::{DmabufNvmeDesc, PublishDecision, validate_publish};

/// 1. Cache-key determinism & injectivity over ALL symbolic field values,
///    plus a concrete non-vacuity sensitivity witness on the canonical frame.
///    (Full FIPS 180-4 SHA-256 sensitivity is checked in unit tests against NIST vectors.)
#[kani::proof]
fn kani_cache_key_deterministic_and_witness() {
    let v1: u32 = kani::any();
    let t1: u16 = kani::any();
    let a1: u8 = kani::any();
    let s1: u64 = kani::any();
    let d1: u64 = kani::any();
    let e1: u32 = kani::any();

    let v2: u32 = kani::any();
    let t2: u16 = kani::any();
    let a2: u8 = kani::any();
    let s2: u64 = kani::any();
    let d2: u64 = kani::any();
    let e2: u32 = kani::any();

    let f1 = canonical_bounded_frame(v1, t1, a1, s1, d1, e1);
    let f1_repeat = canonical_bounded_frame(v1, t1, a1, s1, d1, e1);
    assert!(f1 == f1_repeat);

    let f2 = canonical_bounded_frame(v2, t2, a2, s2, d2, e2);
    let same_inputs = v1 == v2 && t1 == t2 && a1 == a2 && s1 == s2 && d1 == d2 && e1 == e2;
    assert!((f1 == f2) == same_inputs);

    // Non-vacuity witness: distinct concrete source digests produce distinct canonical frames.
    let w1 = canonical_bounded_frame(1, 1, 0, 100, 200, 0);
    let w2 = canonical_bounded_frame(1, 1, 0, 101, 200, 0);
    assert!(w1 != w2);
}

/// 2. Crash-safe atomic publish: poisoned or truncated blobs are NEVER promoted.
#[kani::proof]
fn kani_atomic_publish_never_promotes_corrupt_or_truncated() {
    let expected_len: u64 = kani::any();
    let actual_len: u64 = kani::any();
    let expected_tag: u64 = kani::any();
    let actual_tag: u64 = kani::any();

    let decision = validate_publish(expected_len, actual_len, expected_tag, actual_tag);

    if actual_len != expected_len {
        assert!(decision == PublishDecision::RejectTruncated);
    } else if actual_tag != expected_tag {
        assert!(decision == PublishDecision::RejectDigestMismatch);
    } else {
        assert!(decision == PublishDecision::Promote);
    }
}

/// 3. Non-vacuity witness proving corrupted and truncated blobs ARE rejected.
#[kani::proof]
fn kani_atomic_publish_corruption_witness() {
    assert!(validate_publish(1024, 512, 0xaa, 0xaa) == PublishDecision::RejectTruncated);
    assert!(validate_publish(1024, 1024, 0xaa, 0xbb) == PublishDecision::RejectDigestMismatch);
    assert!(validate_publish(1024, 1024, 0xaa, 0xaa) == PublishDecision::Promote);
}

/// 4. Worktree lease and GC safety: live leased or pinned blobs are NEVER evicted.
#[kani::proof]
fn kani_lease_and_gc_never_evict_live_or_pinned() {
    let pinned: bool = kani::any();
    let expires_at: u64 = kani::any();
    let now: u64 = kani::any();

    let protected = is_lease_protected(pinned, expires_at, now);
    if pinned || expires_at >= now {
        assert!(protected);
    } else {
        assert!(!protected);
    }

    let active_ref: bool = kani::any();
    let pinned_ref: bool = kani::any();
    let evict = can_evict_blob(active_ref, pinned_ref);
    if active_ref || pinned_ref {
        assert!(!evict);
    } else {
        assert!(evict);
    }
}

/// 5. NVMe DMA-BUF descriptor validation: rejects unaligned, zero-len, and overflowing transfers.
#[kani::proof]
fn kani_dmabuf_desc_safety() {
    let offset: u64 = kani::any();
    let len: u64 = kani::any();
    let align: u64 = kani::any();
    let buf_index: u16 = kani::any();
    let d = DmabufNvmeDesc {
        offset,
        len,
        align,
        buf_index,
    };
    if d.is_valid() {
        assert!(len > 0);
        assert!(align >= 4096);
        assert!(align.is_power_of_two());
        assert!(offset % align == 0);
        assert!(offset.checked_add(len).is_some());
    }
}
