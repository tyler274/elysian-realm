//! Integration tests for split `elysian-pam-systemd-abi`.

use core::ptr;

use elysian_pam_systemd_abi::core::{PAM_IGNORE, PAM_SESSION_ERR};
use elysian_pam_systemd_abi::{
    pam_sm_acct_mgmt, pam_sm_close_session, pam_sm_open_session, pam_sm_setcred,
};

#[test]
fn pam_split_exports_and_null_safety() {
    assert_eq!(
        pam_sm_open_session(ptr::null_mut(), 0, 0, ptr::null()),
        PAM_SESSION_ERR
    );
    assert_eq!(
        pam_sm_close_session(ptr::null_mut(), 0, 0, ptr::null()),
        PAM_SESSION_ERR
    );
    assert_eq!(
        pam_sm_setcred(ptr::null_mut(), 0, 0, ptr::null()),
        PAM_IGNORE
    );
    assert_eq!(
        pam_sm_acct_mgmt(ptr::null_mut(), 0, 0, ptr::null()),
        PAM_IGNORE
    );
}

#[test]
fn pam_arg_validation_and_version_map_parity() {
    use elysian_pam_systemd_abi::{PamHandle, validate_pam_session_args};
    let fake_h: *mut PamHandle = ptr::without_provenance_mut(1);
    assert!(!validate_pam_session_args(false, 0, true));
    assert!(!validate_pam_session_args(true, -1, false));
    assert!(!validate_pam_session_args(true, 1, true));
    assert!(validate_pam_session_args(true, 0, true));
    assert!(validate_pam_session_args(true, 2, false));
    assert_eq!(
        pam_sm_open_session(fake_h, 0, -1, ptr::null()),
        PAM_SESSION_ERR
    );
    assert_eq!(
        pam_sm_open_session(fake_h, 0, 1, ptr::null()),
        PAM_SESSION_ERR
    );
    assert_eq!(
        pam_sm_close_session(fake_h, 0, -1, ptr::null()),
        PAM_SESSION_ERR
    );
    assert_eq!(
        pam_sm_close_session(fake_h, 0, 1, ptr::null()),
        PAM_SESSION_ERR
    );

    let map = include_str!("../pam_systemd.map");
    let lib = include_str!("../src/lib.rs");
    for sym in map.lines().filter_map(|l| {
        let t = l.trim();
        t.starts_with("pam_sm_").then(|| t.trim_end_matches(';'))
    }) {
        let needle = format!("fn {sym}(");
        assert!(lib.contains(&needle), "missing export {sym} in src/lib.rs");
    }
}
