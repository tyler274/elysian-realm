//! Pure-safe `#![no_std]` dual-ABI Darwin syscall personality and
//! Metal-over-Vulkan command buffer bridge (`DAB-269`).

#![no_std]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod darwin_abi;
pub mod metal_vk;

#[cfg(kani)]
mod kani_proofs;

#[cfg(loom)]
mod loom_tests;
