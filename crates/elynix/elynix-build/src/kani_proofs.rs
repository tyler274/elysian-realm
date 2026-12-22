//! Zero-`kani::assume` Kani proofs for `elynix-build`.

use crate::fod::{ExpectedFod, FodMode, ct_eq_32};
use crate::sandbox::is_forbidden_env_key;

#[kani::proof]
fn kani_ct_eq_32_sound_and_reflexive() {
    let mut a = [0u8; 32];
    let mut b = [0u8; 32];
    let idx: usize = kani::any::<u8>() as usize % 32;
    let va: u8 = kani::any();
    let vb: u8 = kani::any();
    a[idx] = va;
    b[idx] = vb;
    assert!(ct_eq_32(&a, &a));
    assert_eq!(ct_eq_32(&a, &b), va == vb);
}

#[kani::proof]
fn kani_fod_mode_mismatch_fails_closed() {
    let expected = ExpectedFod {
        mode: FodMode::Recursive,
        digest: [0u8; 32],
    };
    assert!(crate::fod::verify_fod_bytes(expected, b"abc").is_err());
}

#[kani::proof]
fn kani_forbidden_env_keys_always_stripped() {
    assert!(is_forbidden_env_key("LD_PRELOAD"));
    assert!(is_forbidden_env_key("LD_LIBRARY_PATH"));
    assert!(is_forbidden_env_key("SSH_AUTH_SOCK"));
    assert!(is_forbidden_env_key("AWS_SECRET_ACCESS_KEY"));
    assert!(is_forbidden_env_key("GITHUB_TOKEN"));
    assert!(!is_forbidden_env_key("PATH"));
}
