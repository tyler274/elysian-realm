//! Clean-room Gowin, Anlogic, Efinix, Cologne Chip GateMate, and Pango Micro
//! FPGA backend implementing [`elysian_fpga_db::backend::FpgaVendorBackend`]
//! (`DAB-1447`, Milestone M27.3).

#![no_std]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

extern crate alloc;

pub mod bitstream;
pub mod devices;
pub mod far;

#[cfg(kani)]
mod kani_proofs;

pub use bitstream::{
    CMD_DESYNC, CMD_RCRC, CMD_START, EMERGING_SYNC_WORD, EmergingBitstreamPacket, REG_CMD, REG_CRC,
    REG_FAR, REG_FDRI, REG_FRAME_ECC, REG_IDCODE, assemble_emerging_bitstream,
    verify_emerging_bitstream,
};
pub use devices::{
    ANLOGIC_PARTS, COLOGNE_CHIP_PARTS, EFINIX_PARTS, EmergingBackend, GOWIN_PARTS, PANGO_PARTS,
    SUPPORTED_EMERGING_PARTS, build_device_spec,
};
pub use far::{FAR_RESERVED_BIT, decode_emerging_far, encode_emerging_far};
