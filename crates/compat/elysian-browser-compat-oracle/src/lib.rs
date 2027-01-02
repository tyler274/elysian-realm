#![forbid(unsafe_code)]
#![warn(missing_docs)]

//! Pure-safe Windows PE/Wine/`ntsync`/SUD/DXVK (`DAB-262`), macOS
//! Mach-O/Darwin/Metal-over-Vulkan (`DAB-257`), and multi-process browser /
//! Electron sandbox, JIT W^X, Wayland/DMABUF, CDP, and `zswap` pressure oracle
//! (`DAB-273`, `DAB-268`, `DAB-253`).

pub mod firefox_golden;
pub mod ipc_gate;
pub mod macos_macho;
pub mod sandbox_jit;
pub mod wayland_cdp;
pub mod windows_pe;
pub mod zswap_pressure;

#[cfg(kani)]
mod kani_proofs;

#[cfg(all(test, loom))]
mod loom_tests;
