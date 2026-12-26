//! Zero-assumption Kani formal proofs for `elysian-sovereign-ssh` (`DAB-522`).

use crate::policy::{
    ct_eq_bytes, is_allowed_cipher, is_allowed_host_key, is_allowed_kex,
    validate_ed25519_auth_method,
};
use crate::wire::{SSH_MAX_PACKET_LEN, SSH_MIN_PADDING_LEN, is_valid_packet_bounds};

#[kani::proof]
fn kani_packet_bounds_no_overflow_and_aligned() {
    let packet_len: usize = kani::any();
    let pad_len: u8 = kani::any();
    let block_size: usize = kani::any();
    let max_packet: usize = kani::any();

    if is_valid_packet_bounds(packet_len, pad_len, block_size, max_packet) {
        assert!(block_size >= 8 && block_size.is_power_of_two());
        assert!(max_packet <= SSH_MAX_PACKET_LEN);
        assert!(pad_len >= SSH_MIN_PADDING_LEN);
        assert!(packet_len.checked_add(4).is_some());
        assert!(packet_len + 4 <= max_packet);
        assert_eq!((packet_len + 4) % block_size, 0);
        assert!(packet_len >= 1 + (pad_len as usize));
    }
}

#[kani::proof]
fn kani_password_and_kbd_interactive_always_rejected() {
    assert!(validate_ed25519_auth_method("password").is_err());
    assert!(validate_ed25519_auth_method("keyboard-interactive").is_err());
    assert!(validate_ed25519_auth_method("none").is_err());
    assert!(validate_ed25519_auth_method("hostbased").is_err());
    assert!(validate_ed25519_auth_method("publickey").is_ok());
}

#[kani::proof]
fn kani_allowlists_reject_legacy_algorithms() {
    assert!(!is_allowed_kex("diffie-hellman-group1-sha1"));
    assert!(!is_allowed_kex("diffie-hellman-group14-sha1"));
    assert!(!is_allowed_host_key("ssh-rsa"));
    assert!(!is_allowed_host_key("ssh-dss"));
    assert!(!is_allowed_host_key("ecdsa-sha2-nistp256"));
    assert!(!is_allowed_cipher("aes128-cbc"));
    assert!(!is_allowed_cipher("3des-cbc"));
    assert!(!is_allowed_cipher("none"));
    assert!(is_allowed_host_key("ssh-ed25519"));
    assert!(is_allowed_kex("curve25519-sha256"));
    assert!(is_allowed_cipher("chacha20-poly1305@openssh.com"));
}

#[kani::proof]
fn kani_ct_eq_bytes_exact_equivalence() {
    let a: [u8; 8] = kani::any();
    let b: [u8; 8] = kani::any();
    assert_eq!(ct_eq_bytes(&a, &b), a == b);
}

#[kani::proof]
fn kani_ct_eq_bytes_different_len_false() {
    let a: [u8; 4] = kani::any();
    let b: [u8; 5] = kani::any();
    assert!(!ct_eq_bytes(&a, &b));
}
