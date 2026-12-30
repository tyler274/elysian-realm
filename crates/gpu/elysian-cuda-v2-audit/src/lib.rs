//! Independent Purple-Team security auditor for Milestone M31
//! CUDA-over-Vulkan v2, BDA, Dark-API, shader cache, and ZLUDA isolation
//! (`DAB-1561`, `DAB-1213`).

#![cfg_attr(not(any(test, loom)), no_std)]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

extern crate alloc;

pub mod bda_audit;
pub mod dark_api_audit;
pub mod latch;
pub mod shader_cache_audit;
pub mod zluda_isolation;

#[cfg(kani)]
mod kani_proofs;

#[cfg(all(test, loom))]
mod loom_tests;
