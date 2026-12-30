//! Zero-`kani::assume` Kani harnesses for `elysian-win-gdk-oracle`.

use crate::latch::{pack_oracle_latch, unpack_oracle_latch};
use crate::pe64::parse_pe64_header;

#[kani::proof]
fn kani_oracle_latch_fault_absorbing() {
    let faulted: bool = kani::any();
    let runs: u32 = kani::any();
    let word = pack_oracle_latch(faulted, runs);
    assert_eq!(unpack_oracle_latch(word), (faulted, runs));
    if faulted {
        let next = pack_oracle_latch(true, runs.saturating_add(1));
        assert!(unpack_oracle_latch(next).0);
    }
}

#[kani::proof]
fn kani_pe64_rejects_short_buffer() {
    let buf: [u8; 64] = kani::any();
    assert!(parse_pe64_header(&buf).is_err());
}
