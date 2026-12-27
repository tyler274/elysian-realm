//! Unconstrained (assume-free) bounded model-checking harnesses for `elysian-dev-env`.

use crate::latch::{M45_FAULT_BIT, M45_MAX_EPOCH, decode_state, encode_state};
use crate::policy::{
    AskpassMode, M45_MAX_KDF_ROUNDS, M45_MIN_KDF_ROUNDS, M45_MIN_MEMORY_MIB, M45_MIN_UNPRIV_PORT,
    M45_MIN_VCPUS, M45_MIN_VSOCK_CID, M45_PRIVKEY_MODE, M45_PUBKEY_MODE, is_valid_existing_keypair,
    select_askpass_mode, validate_kdf_rounds, validate_key_modes, validate_ssh_port,
    validate_vm_sizing,
};

#[kani::proof]
fn kani_kdf_rounds_bounded() {
    let rounds: u32 = kani::any();
    let ok = validate_kdf_rounds(rounds).is_ok();
    assert_eq!(
        ok,
        (M45_MIN_KDF_ROUNDS..=M45_MAX_KDF_ROUNDS).contains(&rounds)
    );
}

#[kani::proof]
fn kani_ssh_port_unprivileged() {
    let port: u16 = kani::any();
    let ok = validate_ssh_port(port).is_ok();
    assert_eq!(ok, port >= M45_MIN_UNPRIV_PORT);
}

#[kani::proof]
fn kani_key_modes_strict() {
    let priv_mode: u32 = kani::any();
    let pub_mode: u32 = kani::any();
    let ok = validate_key_modes(priv_mode, pub_mode).is_ok();
    assert_eq!(
        ok,
        (priv_mode & 0o777) == M45_PRIVKEY_MODE && (pub_mode & 0o777) == M45_PUBKEY_MODE
    );
}

#[kani::proof]
fn kani_vm_sizing_bounds() {
    let vcpus: u32 = kani::any();
    let memory_mib: u64 = kani::any();
    let vsock_cid: u32 = kani::any();
    let ok = validate_vm_sizing(vcpus, memory_mib, vsock_cid).is_ok();
    assert_eq!(
        ok,
        vcpus >= M45_MIN_VCPUS
            && memory_mib >= M45_MIN_MEMORY_MIB
            && vsock_cid >= M45_MIN_VSOCK_CID
    );
}

#[kani::proof]
fn kani_askpass_mode_desktop_requires_both() {
    let has_display: bool = kani::any();
    let has_bin: bool = kani::any();
    let mode = select_askpass_mode(has_display, has_bin);
    assert_eq!(mode == AskpassMode::Desktop, has_display && has_bin);
}

#[kani::proof]
fn kani_latch_encode_decode_preserves_fault_and_clamps_epoch() {
    let epoch: u64 = kani::any();
    let faulted: bool = kani::any();
    let raw = encode_state(epoch, faulted);
    let snap = decode_state(raw);
    assert_eq!(snap.faulted, faulted);
    assert_eq!((raw & M45_FAULT_BIT) != 0, faulted);
    assert!(snap.epoch <= M45_MAX_EPOCH);
    if epoch <= M45_MAX_EPOCH {
        assert_eq!(snap.epoch, epoch);
    } else {
        assert_eq!(snap.epoch, M45_MAX_EPOCH);
    }
}

#[kani::proof]
fn kani_idempotent_keypair_requires_both_and_exact_modes() {
    let priv_exists: bool = kani::any();
    let pub_exists: bool = kani::any();
    let priv_mode: u32 = kani::any();
    let pub_mode: u32 = kani::any();
    let ok = is_valid_existing_keypair(priv_exists, pub_exists, priv_mode, pub_mode);
    assert_eq!(
        ok,
        priv_exists
            && pub_exists
            && (priv_mode & 0o777) == M45_PRIVKEY_MODE
            && (pub_mode & 0o777) == M45_PUBKEY_MODE
    );
}
