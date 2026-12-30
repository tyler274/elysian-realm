//! Clean-room AMD/Xilinx 7-Series, Zynq-7000, UltraScale+ (`xczu3eg` /
//! Ultra96-V2), and Versal (`xcvc1902`) backend implementing
//! [`elysian_fpga_db::backend::FpgaVendorBackend`] (`DAB-1445`, Milestone M27.1).

#![no_std]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

extern crate alloc;

pub mod bitstream;
pub mod devices;
pub mod far;

#[cfg(kani)]
mod kani_proofs;
