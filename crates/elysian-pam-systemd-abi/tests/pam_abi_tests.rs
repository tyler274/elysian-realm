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
