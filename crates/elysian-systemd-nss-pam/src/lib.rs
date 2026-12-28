//! Clean-room `libnss_systemd.so.2` and `pam_systemd.so` C-ABI facades
//! (`DAB-2005`, Milestone `M47.5`).

#![deny(unsafe_code)]
#![warn(missing_docs)]

pub mod core;

#[allow(unsafe_code)]
pub mod ffi;

#[cfg(kani)]
mod kani_proofs;

#[cfg(all(test, loom))]
mod loom_tests;

pub use core::{
    AtomicNssPamState, DYNAMIC_UID_MAX, DYNAMIC_UID_MIN, ERRNO_INVAL, ERRNO_RANGE, GroupRecord,
    MAX_GROUP_MEMBERS, MAX_NSS_ACCOUNTS, MAX_NSS_FIELD_BYTES, MAX_PAM_HANDLES, NSS_PAM_FAULT_BIT,
    NSS_PAM_SESSIONS_MASK, NSS_STATUS_NOTFOUND, NSS_STATUS_RETURN, NSS_STATUS_SUCCESS,
    NSS_STATUS_TRYAGAIN, NSS_STATUS_UNAVAIL, NssPamRuntime, PAM_IGNORE, PAM_SERVICE_ERR,
    PAM_SESSION_ERR, PAM_SUCCESS, PAM_USER_UNKNOWN, PamHandleState, PasswdRecord,
    format_runtime_dir, is_safe_field_byte, is_safe_nss_field, pack_nss_pam_state,
    unpack_nss_pam_state,
};
