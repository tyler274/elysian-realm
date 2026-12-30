//! Dedicated `libnss_systemd.so.2` `cdylib` facade (`DAB-3409`, `M49.2`).
//!
//! Reuses `elysian-systemd-nss-pam`'s `#![forbid(unsafe_code)]` core runtime
//! via module path (avoiding Cargo's `rustc-cdylib-link-arg` propagation of
//! `nss_pam.map`) and exposes exclusively `_nss_systemd_*` symbols with
//! `SONAME: libnss_systemd.so.2`.

#![deny(unsafe_code)]
#![warn(missing_docs)]

#[path = "../../elysian-systemd-nss-pam/src/core.rs"]
pub mod core;

pub mod iter;

#[allow(unsafe_code)]
pub mod ffi;
