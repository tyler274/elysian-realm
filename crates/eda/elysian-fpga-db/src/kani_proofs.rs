//! Zero-`kani::assume` Kani harnesses for `elysian-fpga-db`.

use crate::backend::{pack_db_latch, unpack_db_latch};
use crate::schema::{FrameRange, is_frame_addr_allowed};

#[kani::proof]
fn kani_db_latch_pack_roundtrip() {
    let faulted: bool = kani::any();
    let commits: u32 = kani::any();
    let word = pack_db_latch(faulted, commits);
    let (f2, c2) = unpack_db_latch(word);
    assert_eq!(f2, faulted);
    assert_eq!(c2, commits);
}

#[kani::proof]
fn kani_frame_range_overlap_and_protected_gate() {
    let s1: u32 = kani::any();
    let c1: u32 = kani::any();
    let s2: u32 = kani::any();
    let c2: u32 = kani::any();
    let r1 = FrameRange {
        start_addr: s1,
        frame_count: c1,
        is_static_protected: false,
    };
    let r2 = FrameRange {
        start_addr: s2,
        frame_count: c2,
        is_static_protected: false,
    };
    assert_eq!(r1.overlaps(r2), r2.overlaps(r1));
    let addr: u32 = kani::any();
    assert!(!is_frame_addr_allowed(addr, s1, c1, true));
    if is_frame_addr_allowed(addr, s1, c1, false) {
        assert!(c1 > 0);
        assert!(r1.contains(addr));
    }
}
