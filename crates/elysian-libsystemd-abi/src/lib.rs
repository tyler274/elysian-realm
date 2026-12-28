//! Clean-room version-scripted `libsystemd.so.0` C-ABI facade (`cdylib` + `rlib`)
//! wrapping [`elysian_systemd_client`] (`DAB-2004`, Milestone M47.4).

#![deny(unsafe_code)]
#![warn(missing_docs)]

pub mod core;
#[allow(unsafe_code)]
pub mod ffi;
