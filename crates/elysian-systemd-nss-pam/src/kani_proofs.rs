//! Unconstrained (assume-free) Kani harnesses for `elysian-systemd-nss-pam`.

use crate::{is_safe_field_byte, pack_nss_pam_state, unpack_nss_pam_state};

#[kani::proof]
fn kani_nss_pam_latch_roundtrip() {
    let faulted: bool = kani::any();
    let sessions: u32 = kani::any();
    let word = pack_nss_pam_state(faulted, sessions);
    let (f2, s2) = unpack_nss_pam_state(word);
    assert_eq!(f2, faulted);
    assert_eq!(s2, sessions);
}

#[kani::proof]
fn kani_nss_field_byte_rejects_colon_and_ctrl() {
    let b: u8 = kani::any();
    let ok = is_safe_field_byte(b);
    assert_eq!(ok, b >= 0x20 && b != 0x7f && b != b':');
}
