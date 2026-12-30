//! Unconstrained (assume-free) Kani harnesses for `elysian-journald`.

use crate::{Priority, is_valid_field_key, within_retention};

#[kani::proof]
fn kani_priority_roundtrip() {
    let raw: u8 = kani::any();
    match Priority::from_u8(raw) {
        Some(p) => assert_eq!(p as u8, raw),
        None => {
            assert!(raw > 7);
        }
    }
}

#[kani::proof]
fn kani_retention_predicate_exact() {
    let e: usize = kani::any();
    let me: usize = kani::any();
    let b: usize = kani::any();
    let mb: usize = kani::any();
    let ok = within_retention(e, me, b, mb);
    assert_eq!(ok, e <= me && b <= mb);
}

#[kani::proof]
#[kani::unwind(3)]
fn kani_field_key_rejects_lowercase_and_ctrl() {
    let b: u8 = kani::any();
    let byte = b & 0x7f;
    let buf = [byte];
    if let Ok(s) = core::str::from_utf8(&buf) {
        let valid = is_valid_field_key(s);
        let expected = byte.is_ascii_uppercase() || byte.is_ascii_digit() || byte == b'_';
        assert_eq!(valid, expected);
    }
}
