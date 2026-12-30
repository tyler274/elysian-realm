//! Unconstrained (assume-free) Kani harnesses for `elysian-sysdaemons`.

use crate::{SYS_ID_MAX, SYS_ID_MIN, is_system_id, is_valid_account_name, is_valid_hostname};

#[kani::proof]
fn kani_system_id_range_exact() {
    let id: u32 = kani::any();
    assert_eq!(is_system_id(id), id >= SYS_ID_MIN && id <= SYS_ID_MAX);
}

#[kani::proof]
#[kani::unwind(3)]
fn kani_account_name_single_byte_exact() {
    let b: u8 = kani::any();
    let byte = b & 0x7f;
    let buf = [byte];
    if let Ok(s) = core::str::from_utf8(&buf) {
        assert_eq!(
            is_valid_account_name(s),
            byte.is_ascii_lowercase() || byte == b'_'
        );
    }
}

#[kani::proof]
#[kani::unwind(3)]
fn kani_hostname_single_byte_rejects_hyphen_and_ctrl() {
    let b: u8 = kani::any();
    let byte = b & 0x7f;
    let buf = [byte];
    if let Ok(s) = core::str::from_utf8(&buf) {
        assert_eq!(is_valid_hostname(s), byte.is_ascii_alphanumeric());
    }
}
