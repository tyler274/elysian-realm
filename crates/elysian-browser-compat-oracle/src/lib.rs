#![forbid(unsafe_code)]
#![warn(missing_docs)]

//! Pure-safe Windows PE/Wine/`ntsync`/SUD/DXVK (`DAB-262`) and macOS
//! Mach-O/Darwin/Metal-over-Vulkan (`DAB-257`) browser and Electron usability
//! oracle.

pub mod ipc_gate;
pub mod macos_macho;
pub mod windows_pe;

#[cfg(kani)]
mod kani_proofs;

#[cfg(all(test, loom))]
mod loom_tests;
