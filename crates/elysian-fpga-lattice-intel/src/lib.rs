//! Clean-room Lattice (`iCE40`, `ECP5`, `CrossLink-NX`, `Avant`) and
//! Intel/Altera (`Cyclone V`, `Cyclone 10`, `Agilex`) backends implementing
//! [`elysian_fpga_db::backend::FpgaVendorBackend`] (`DAB-1446`, Milestone M27.2).

#![no_std]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

extern crate alloc;

pub mod bitstream;
pub mod devices;
pub mod frame_addr;
pub mod latch;

#[cfg(kani)]
mod kani_proofs;

#[cfg(all(test, loom))]
mod loom_tests;
