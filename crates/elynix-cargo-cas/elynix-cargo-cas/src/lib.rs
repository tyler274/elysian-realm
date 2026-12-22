//! Pure-safe content-addressed Cargo `RUSTC_WRAPPER`, OpenZFS CoW / reflink /
//! NVMe DMA-BUF target deduplication engine, and lease-aware GC manager.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod json;
pub mod key;
pub mod lease;
pub mod sha256;
pub mod storage;
pub mod wrapper;

#[cfg(kani)]
mod kani_proofs;

#[cfg(all(test, loom))]
mod loom_tests;
