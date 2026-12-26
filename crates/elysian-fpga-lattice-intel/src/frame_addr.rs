//! Strict reserved-bit-rejecting frame-address codecs for Lattice and
//! Intel/Altera FPGA families.

use elysian_fpga_db::backend::FrameAddrParts;
use elysian_fpga_db::schema::FpgaDbError;

/// Maximum valid block type index (`0` = logic, `1` = config, `2` = BRAM).
pub const MAX_BLOCK_TYPE: u8 = 2;

/// Reserved mask for Lattice frame addresses (`[31:24]` must be `0`).
pub const LATTICE_FAR_RESERVED_MASK: u32 = 0xFF00_0000;
/// Reserved mask for Intel/Altera frame addresses (`[31:26]` must be `0`).
pub const INTEL_FAR_RESERVED_MASK: u32 = 0xFC00_0000;

/// Encodes structured fields into a 32-bit Lattice frame address.
///
/// Layout: `block_type[23:22] | top_bottom[21] | row[20:16] | col[15:8] | minor[7:0]`.
pub const fn encode_lattice_far(parts: FrameAddrParts) -> Result<u32, FpgaDbError> {
    if parts.block_type > MAX_BLOCK_TYPE || parts.row > 0x1F || parts.col > 0xFF {
        return Err(FpgaDbError::InvalidFrameAddr);
    }
    let tb = if parts.top_bottom { 1u32 } else { 0u32 };
    Ok(((parts.block_type as u32) << 22)
        | (tb << 21)
        | ((parts.row as u32) << 16)
        | ((parts.col as u32) << 8)
        | (parts.minor as u32))
}

/// Decodes a 32-bit Lattice frame address, rejecting reserved bits and invalid block types.
pub const fn decode_lattice_far(raw: u32) -> Result<FrameAddrParts, FpgaDbError> {
    if (raw & LATTICE_FAR_RESERVED_MASK) != 0 {
        return Err(FpgaDbError::InvalidFrameAddr);
    }
    let block_type = ((raw >> 22) & 0x3) as u8;
    if block_type > MAX_BLOCK_TYPE {
        return Err(FpgaDbError::InvalidFrameAddr);
    }
    Ok(FrameAddrParts {
        block_type,
        top_bottom: ((raw >> 21) & 1) != 0,
        row: ((raw >> 16) & 0x1F) as u8,
        col: ((raw >> 8) & 0xFF) as u16,
        minor: (raw & 0xFF) as u8,
    })
}

/// Encodes structured fields into a 32-bit Intel/Altera frame address.
///
/// Layout: `block_type[25:22] | top_bottom[21] | row[20:15] | col[14:6] | minor[5:0]`.
pub const fn encode_intel_far(parts: FrameAddrParts) -> Result<u32, FpgaDbError> {
    if parts.block_type > MAX_BLOCK_TYPE
        || parts.row > 0x3F
        || parts.col > 0x1FF
        || parts.minor > 0x3F
    {
        return Err(FpgaDbError::InvalidFrameAddr);
    }
    let tb = if parts.top_bottom { 1u32 } else { 0u32 };
    Ok(((parts.block_type as u32) << 22)
        | (tb << 21)
        | ((parts.row as u32) << 15)
        | ((parts.col as u32) << 6)
        | (parts.minor as u32))
}

/// Decodes a 32-bit Intel/Altera frame address, rejecting reserved bits and invalid block types.
pub const fn decode_intel_far(raw: u32) -> Result<FrameAddrParts, FpgaDbError> {
    if (raw & INTEL_FAR_RESERVED_MASK) != 0 {
        return Err(FpgaDbError::InvalidFrameAddr);
    }
    let block_type = ((raw >> 22) & 0xF) as u8;
    if block_type > MAX_BLOCK_TYPE {
        return Err(FpgaDbError::InvalidFrameAddr);
    }
    Ok(FrameAddrParts {
        block_type,
        top_bottom: ((raw >> 21) & 1) != 0,
        row: ((raw >> 15) & 0x3F) as u8,
        col: ((raw >> 6) & 0x1FF) as u16,
        minor: (raw & 0x3F) as u8,
    })
}
