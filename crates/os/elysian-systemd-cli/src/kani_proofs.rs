//! Unconstrained (assume-free) Kani harnesses for `elysian-systemd-cli`.

use crate::{
    CLI_EPOCH_MASK, is_canonical_exit_code, pack_cli_state, unpack_cli_state,
    varlink::is_valid_varlink_byte,
};

#[kani::proof]
fn kani_cli_latch_roundtrip() {
    let faulted: bool = kani::any();
    let epoch_raw: u32 = kani::any();
    let epoch = epoch_raw & (CLI_EPOCH_MASK as u32);
    let active: u32 = kani::any();
    let word = pack_cli_state(faulted, epoch, active);
    let (f2, e2, a2) = unpack_cli_state(word);
    assert_eq!(f2, faulted);
    assert_eq!(e2, epoch);
    assert_eq!(a2, active);
}

#[kani::proof]
fn kani_varlink_byte_rejects_ctrl_and_del() {
    let b: u8 = kani::any();
    let ok = is_valid_varlink_byte(b);
    assert_eq!(ok, b >= 0x20 && b != 0x7f);
}

#[kani::proof]
fn kani_canonical_exit_code_bounded() {
    let code: i32 = kani::any();
    let ok = is_canonical_exit_code(code);
    assert_eq!(ok, (0..=5).contains(&code));
}
