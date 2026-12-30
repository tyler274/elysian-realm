//! Clean-room 32-bit Frame Address Register (`FAR`) codec for emerging FPGA
//! families (`DAB-1447`).
//!
//! Bit layout (MSB reserved to keep addresses canonical and non-negative):
//! - `[31]`: reserved (must be `0`)
//! - `[30:28]`: `block_type` (`0..=7`)
//! - `[27]`: `top_bottom` (`0` = top, `1` = bottom)
//! - `[26:21]`: `row` (`0..=63`)
//! - `[20:10]`: `col` (`0..=2047`)
//! - `[9:0]`: `minor` (`0..=255` accepted for `FrameAddrParts::minor: u8`)

use elysian_fpga_db::{backend::FrameAddrParts, schema::FpgaDbError};

/// Reserved MSB in canonical 32-bit emerging frame addresses (must be `0`).
pub const FAR_RESERVED_BIT: u32 = 1 << 31;
/// Maximum encodable `block_type` (3 bits).
pub const FAR_MAX_BLOCK_TYPE: u8 = 0x7;
/// Maximum encodable `row` (6 bits).
pub const FAR_MAX_ROW: u8 = 0x3F;
/// Maximum encodable `col` (11 bits).
pub const FAR_MAX_COL: u16 = 0x7FF;

/// Encodes structured [`FrameAddrParts`] into a canonical 32-bit `FAR` word.
pub const fn encode_emerging_far(parts: FrameAddrParts) -> Result<u32, FpgaDbError> {
    if parts.block_type > FAR_MAX_BLOCK_TYPE || parts.row > FAR_MAX_ROW || parts.col > FAR_MAX_COL {
        return Err(FpgaDbError::InvalidFrameAddr);
    }
    let raw = ((parts.block_type as u32) << 28)
        | (if parts.top_bottom { 1u32 << 27 } else { 0 })
        | ((parts.row as u32) << 21)
        | ((parts.col as u32) << 10)
        | (parts.minor as u32);
    Ok(raw)
}

/// Decodes a canonical 32-bit `FAR` word into [`FrameAddrParts`], rejecting
/// reserved bit 31 and unused upper bits in the `minor` field (`[9:8]`).
pub const fn decode_emerging_far(raw: u32) -> Result<FrameAddrParts, FpgaDbError> {
    if (raw & FAR_RESERVED_BIT) != 0 || (raw & 0x0000_0300) != 0 {
        return Err(FpgaDbError::InvalidFrameAddr);
    }
    Ok(FrameAddrParts {
        block_type: ((raw >> 28) & 0x7) as u8,
        top_bottom: (raw & (1u32 << 27)) != 0,
        row: ((raw >> 21) & 0x3F) as u8,
        col: ((raw >> 10) & 0x7FF) as u16,
        minor: (raw & 0xFF) as u8,
    })
}
