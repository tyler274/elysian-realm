//! Pure-safe `#![no_std]` models for Cyrene A/V hardware (`DAB-228`).

#![no_std]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod hda;
mod sync;
pub mod uac2;
pub mod uvc;
pub mod v4l2loopback;

#[cfg(kani)]
mod kani_proofs;
