//! Zero-`assume` Kani bounded model-checking proofs for `elysian-systemd-oracle`.

use crate::elf_oracle::{
    ErrnoExpectation, StructAbiExpectation, compare_errno, compare_struct_layout,
};
use crate::latch::{ORACLE_EPOCH_MASK, pack_oracle_latch, unpack_oracle_latch};

#[kani::proof]
fn kani_struct_layout_comparator_exact() {
    let es: usize = kani::any();
    let ea: usize = kani::any();
    let asz: usize = kani::any();
    let aal: usize = kani::any();
    let exp = StructAbiExpectation {
        name: "test",
        expected_size: es,
        expected_align: ea,
    };
    let ok = compare_struct_layout(exp, asz, aal).is_ok();
    assert_eq!(ok, es == asz && ea == aal);
}

#[kani::proof]
fn kani_errno_comparator_exact() {
    let exp: i32 = kani::any();
    let act: i32 = kani::any();
    let ok = compare_errno(
        ErrnoExpectation {
            symbol: "sd_notify",
            expected: exp,
        },
        act,
    )
    .is_ok();
    assert_eq!(ok, exp == act);
}

#[kani::proof]
fn kani_oracle_latch_roundtrip_and_absorbing_fault() {
    let epoch: u32 = kani::any();
    let count: u32 = kani::any();
    let faulted: bool = kani::any();
    let word = pack_oracle_latch(epoch, count, faulted);
    let (e2, c2, f2) = unpack_oracle_latch(word);
    assert_eq!(e2, epoch & ORACLE_EPOCH_MASK);
    assert_eq!(c2, count);
    assert_eq!(f2, faulted);
    let (_, _, f3) = unpack_oracle_latch(pack_oracle_latch(epoch, count, true));
    assert!(f3);
}
