//! Pure-safe `#![no_std]` GPU conformance suite covering SPIR-V validation,
//! Vulkan CTS compute/sync rules, IGT atomic KMS/HDCP vectors, CUDA SDK
//! kernel/stream/event rules, and Linux 7.4 DMA-BUF/NVMe benchmark schemas.

#![no_std]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod bench_schema;
pub mod cuda_sdk;
pub mod igt_kms;
pub mod spirv_val;
pub mod vk_cts;

#[cfg(kani)]
mod kani_proofs;

#[cfg(loom)]
mod loom_tests;
