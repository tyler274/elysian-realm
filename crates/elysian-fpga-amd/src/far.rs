//! AMD/Xilinx Frame Address Register (`FAR`) codecs matching public UG470
//! (7-Series / Zynq-7000), UG570 (UltraScale+), and AM011 (Versal CFI) layouts.

use elysian_fpga_db::backend::FrameAddrParts;
use elysian_fpga_db::schema::FpgaDbError;

/// Reserved high-bit mask for 7-Series / Zynq-7000 FAR (`[31:26]`).
pub const FAR_7SERIES_RESERVED_MASK: u32 = 0xFC00_0000;
/// Reserved high-bit mask for UltraScale+ FAR (`[31:26]`).
pub const FAR_USPLUS_RESERVED_MASK: u32 = 0xFC00_0000;
/// Reserved high-bit mask for Versal FAR (`[31:27]`).
pub const FAR_VERSAL_RESERVED_MASK: u32 = 0xF800_0000;

/// Encodes a 7-Series / Zynq-7000 FAR word:
/// `block[25:23] | top_bottom[22] | row[21:17] | col[16:7] | minor[6:0]`.
pub const fn encode_7series_far(parts: FrameAddrParts) -> Result<u32, FpgaDbError> {
    if parts.block_type > 0x7 || parts.row > 0x1F || parts.col > 0x3FF || parts.minor > 0x7F {
        return Err(FpgaDbError::InvalidFrameAddr);
    }
    let tb = if parts.top_bottom { 1u32 } else { 0u32 };
    Ok(((parts.block_type as u32) << 23)
        | (tb << 22)
        | ((parts.row as u32) << 17)
        | ((parts.col as u32) << 7)
        | (parts.minor as u32))
}

/// Decodes a 7-Series / Zynq-7000 FAR word, rejecting reserved bits `[31:26]`.
pub const fn decode_7series_far(raw: u32) -> Result<FrameAddrParts, FpgaDbError> {
    if (raw & FAR_7SERIES_RESERVED_MASK) != 0 {
        return Err(FpgaDbError::InvalidFrameAddr);
    }
    Ok(FrameAddrParts {
        block_type: ((raw >> 23) & 0x7) as u8,
        top_bottom: ((raw >> 22) & 0x1) != 0,
        row: ((raw >> 17) & 0x1F) as u8,
        col: ((raw >> 7) & 0x3FF) as u16,
        minor: (raw & 0x7F) as u8,
    })
}

/// Encodes an UltraScale+ (`xczu3eg` / Ultra96-V2) FAR word:
/// `block[25:23] | row[22:18] | col[17:8] | minor[7:0]`.
pub const fn encode_usplus_far(parts: FrameAddrParts) -> Result<u32, FpgaDbError> {
    if parts.block_type > 0x7 || parts.top_bottom || parts.row > 0x1F || parts.col > 0x3FF {
        return Err(FpgaDbError::InvalidFrameAddr);
    }
    Ok(((parts.block_type as u32) << 23)
        | ((parts.row as u32) << 18)
        | ((parts.col as u32) << 8)
        | (parts.minor as u32))
}

/// Decodes an UltraScale+ FAR word, rejecting reserved bits `[31:26]`.
pub const fn decode_usplus_far(raw: u32) -> Result<FrameAddrParts, FpgaDbError> {
    if (raw & FAR_USPLUS_RESERVED_MASK) != 0 {
        return Err(FpgaDbError::InvalidFrameAddr);
    }
    Ok(FrameAddrParts {
        block_type: ((raw >> 23) & 0x7) as u8,
        top_bottom: false,
        row: ((raw >> 18) & 0x1F) as u8,
        col: ((raw >> 8) & 0x3FF) as u16,
        minor: (raw & 0xFF) as u8,
    })
}

/// Encodes a Versal CFI FAR word:
/// `block[26:24] | row[23:18] | col[17:8] | minor[7:0]`.
pub const fn encode_versal_far(parts: FrameAddrParts) -> Result<u32, FpgaDbError> {
    if parts.block_type > 0x7 || parts.top_bottom || parts.row > 0x3F || parts.col > 0x3FF {
        return Err(FpgaDbError::InvalidFrameAddr);
    }
    Ok(((parts.block_type as u32) << 24)
        | ((parts.row as u32) << 18)
        | ((parts.col as u32) << 8)
        | (parts.minor as u32))
}

/// Decodes a Versal CFI FAR word, rejecting reserved bits `[31:27]`.
pub const fn decode_versal_far(raw: u32) -> Result<FrameAddrParts, FpgaDbError> {
    if (raw & FAR_VERSAL_RESERVED_MASK) != 0 {
        return Err(FpgaDbError::InvalidFrameAddr);
    }
    Ok(FrameAddrParts {
        block_type: ((raw >> 24) & 0x7) as u8,
        top_bottom: false,
        row: ((raw >> 18) & 0x3F) as u8,
        col: ((raw >> 8) & 0x3FF) as u16,
        minor: (raw & 0xFF) as u8,
    })
}
