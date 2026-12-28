//! Dedicated `pam_systemd.so` `cdylib` facade (`DAB-3409`, `M49.2`).
//!
//! Reuses `elysian-systemd-nss-pam`'s `#![forbid(unsafe_code)]` core runtime
//! via module path (avoiding Cargo's `rustc-cdylib-link-arg` propagation of
//! `nss_pam.map`) and exposes exclusively `pam_sm_*` symbols with
//! `SONAME: pam_systemd.so`. Contains zero `unsafe` blocks or `unsafe` functions;
//! `#![deny(unsafe_code)]` allows only `#[unsafe(no_mangle)]` on the 4 C exports.

#![deny(unsafe_code)]
#![warn(missing_docs)]

use ::core::ffi::{c_char, c_int};
use std::panic::{AssertUnwindSafe, catch_unwind};

#[path = "../../elysian-systemd-nss-pam/src/core.rs"]
pub mod core;

use crate::core::{NssPamRuntime, PAM_IGNORE, PAM_SESSION_ERR, global_runtime};

/// Opaque PAM handle representing an integer slot ID.
#[repr(C)]
pub struct PamHandle {
    _private: [u8; 0],
}

fn with_rt<F: FnOnce(&mut NssPamRuntime) -> c_int>(fail: c_int, f: F) -> c_int {
    catch_unwind(AssertUnwindSafe(|| match global_runtime().lock() {
        Ok(mut guard) => f(&mut guard),
        Err(_) => fail,
    }))
    .unwrap_or(fail)
}

fn handle_id(pamh: *mut PamHandle) -> Option<usize> {
    let id = pamh.addr();
    if id == 0 { None } else { Some(id) }
}

/// Exports `pam_sm_open_session`.
#[allow(unsafe_code)]
#[unsafe(no_mangle)]
pub extern "C" fn pam_sm_open_session(
    pamh: *mut PamHandle,
    _flags: c_int,
    _argc: c_int,
    _argv: *const *const c_char,
) -> c_int {
    let Some(id) = handle_id(pamh) else {
        return PAM_SESSION_ERR;
    };
    with_rt(PAM_SESSION_ERR, |rt| rt.open_pam_session(id))
}

/// Exports `pam_sm_close_session`.
#[allow(unsafe_code)]
#[unsafe(no_mangle)]
pub extern "C" fn pam_sm_close_session(
    pamh: *mut PamHandle,
    _flags: c_int,
    _argc: c_int,
    _argv: *const *const c_char,
) -> c_int {
    let Some(id) = handle_id(pamh) else {
        return PAM_SESSION_ERR;
    };
    with_rt(PAM_SESSION_ERR, |rt| rt.close_pam_session(id))
}

/// Exports `pam_sm_setcred` (returns `PAM_IGNORE`).
#[allow(unsafe_code)]
#[unsafe(no_mangle)]
pub extern "C" fn pam_sm_setcred(
    _pamh: *mut PamHandle,
    _flags: c_int,
    _argc: c_int,
    _argv: *const *const c_char,
) -> c_int {
    PAM_IGNORE
}

/// Exports `pam_sm_acct_mgmt` (returns `PAM_IGNORE`).
#[allow(unsafe_code)]
#[unsafe(no_mangle)]
pub extern "C" fn pam_sm_acct_mgmt(
    _pamh: *mut PamHandle,
    _flags: c_int,
    _argc: c_int,
    _argv: *const *const c_char,
) -> c_int {
    PAM_IGNORE
}
