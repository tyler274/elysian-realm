//! Built-in clean-room device database specifications for Lattice (`iCE40`,
//! `ECP5`, `CrossLink-NX`, `Avant`) and Intel/Altera (`Cyclone V`,
//! `Cyclone 10`, `Agilex`).

use alloc::vec;

use elysian_fpga_db::schema::{
    DeviceSpec, FpgaDbError, FpgaVendor, FrameRange, SiteKind, TileDesc, validate_device_spec,
};

/// Mask ignoring the top 4-bit silicon stepping revision nibble.
pub const IDCODE_MASK_STEPPING: u32 = 0x0FFF_FFFF;

/// Base frame address for writable logic / DSP / IO tiles.
pub const LOGIC_BASE_FRAME_ADDR: u32 = 0x0000_0000;
/// Base frame address for static / config / security frames (protected).
pub const CONFIG_BASE_FRAME_ADDR: u32 = 0x0040_0000;
/// Base frame address for writable block RAM tiles.
pub const BRAM_BASE_FRAME_ADDR: u32 = 0x0080_0000;

/// Model identifier for Lattice `iCE40UP5K` (iCE40 lacks JTAG `IDCODE`).
pub const IDCODE_ICE40UP5K: u32 = 0x0040_005B;
/// Public JTAG `IDCODE` for Lattice `ECP5-85F`.
pub const IDCODE_ECP5_85F: u32 = 0x4111_3043;
/// Public JTAG `IDCODE` for Lattice `CrossLink-NX` `LIFCL-40`.
pub const IDCODE_LIFCL_40: u32 = 0x010F_1043;
/// Model identifier for Lattice `Avant` `LAV-AT-500`.
pub const IDCODE_LAV_AT_500: u32 = 0x0110_0043;

/// Public JTAG `IDCODE` for Intel/Altera `Cyclone V` `5CEBA4`.
pub const IDCODE_CYCLONE5_5CEBA4: u32 = 0x02B1_50DD;
/// Public JTAG `IDCODE` for Intel/Altera `Cyclone 10` `10CL025`.
pub const IDCODE_CYCLONE10_10CL025: u32 = 0x020F_30DD;
/// Public JTAG `IDCODE` for Intel/Altera `Agilex` `AGFB014`.
pub const IDCODE_AGILEX_AGFB014: u32 = 0x0341_A0DD;

/// Canonical list of built-in Lattice parts.
pub const LATTICE_SUPPORTED_PARTS: &[&str] = &["ice40up5k", "ecp5_85f", "lifcl_40", "lav_at_500"];

/// Canonical list of built-in Intel/Altera parts.
pub const INTEL_SUPPORTED_PARTS: &[&str] = &["5ceba4", "10cl025", "agfb014"];

#[allow(clippy::too_many_arguments)]
fn build_spec(
    vendor: FpgaVendor,
    family: &'static str,
    part_name: &'static str,
    idcode: u32,
    grid_w: u16,
    grid_h: u16,
    words_per_frame: u16,
    lut_k: u8,
) -> Result<DeviceSpec, FpgaDbError> {
    let tiles = vec![
        TileDesc {
            x: 0,
            y: 0,
            kind: SiteKind::Config,
            base_frame_addr: CONFIG_BASE_FRAME_ADDR,
            frame_count: 4,
            bit_offset: 0,
            bit_width: 64,
        },
        TileDesc {
            x: 1,
            y: 0,
            kind: SiteKind::SliceL,
            base_frame_addr: LOGIC_BASE_FRAME_ADDR,
            frame_count: 32,
            bit_offset: 0,
            bit_width: 64,
        },
        TileDesc {
            x: 2,
            y: 0,
            kind: SiteKind::Dsp48,
            base_frame_addr: LOGIC_BASE_FRAME_ADDR + 32,
            frame_count: 16,
            bit_offset: 0,
            bit_width: 64,
        },
        TileDesc {
            x: 3,
            y: 0,
            kind: SiteKind::Bram18,
            base_frame_addr: BRAM_BASE_FRAME_ADDR,
            frame_count: 16,
            bit_offset: 0,
            bit_width: 64,
        },
    ];

    let frame_ranges = vec![
        FrameRange {
            start_addr: LOGIC_BASE_FRAME_ADDR,
            frame_count: 64,
            is_static_protected: false,
        },
        FrameRange {
            start_addr: CONFIG_BASE_FRAME_ADDR,
            frame_count: 4,
            is_static_protected: true,
        },
        FrameRange {
            start_addr: BRAM_BASE_FRAME_ADDR,
            frame_count: 16,
            is_static_protected: false,
        },
    ];

    let spec = DeviceSpec {
        vendor,
        family,
        part_name,
        idcode,
        idcode_mask: IDCODE_MASK_STEPPING,
        grid_w,
        grid_h,
        words_per_frame,
        lut_k,
        tiles,
        frame_ranges,
    };
    validate_device_spec(&spec)?;
    Ok(spec)
}

/// Returns the validated [`DeviceSpec`] for a built-in Lattice part.
pub fn lattice_device_spec(part: &str) -> Result<DeviceSpec, FpgaDbError> {
    match part {
        "ice40up5k" => build_spec(
            FpgaVendor::Lattice,
            "ice40",
            "ice40up5k",
            IDCODE_ICE40UP5K,
            26,
            32,
            32,
            4,
        ),
        "ecp5_85f" => build_spec(
            FpgaVendor::Lattice,
            "ecp5",
            "ecp5_85f",
            IDCODE_ECP5_85F,
            126,
            95,
            48,
            4,
        ),
        "lifcl_40" => build_spec(
            FpgaVendor::Lattice,
            "crosslink-nx",
            "lifcl_40",
            IDCODE_LIFCL_40,
            88,
            56,
            64,
            4,
        ),
        "lav_at_500" => build_spec(
            FpgaVendor::Lattice,
            "avant",
            "lav_at_500",
            IDCODE_LAV_AT_500,
            192,
            144,
            64,
            4,
        ),
        _ => Err(FpgaDbError::UnknownPart),
    }
}

/// Returns the validated [`DeviceSpec`] for a built-in Intel/Altera part.
pub fn intel_device_spec(part: &str) -> Result<DeviceSpec, FpgaDbError> {
    match part {
        "5ceba4" => build_spec(
            FpgaVendor::AlteraIntel,
            "cyclone-v",
            "5ceba4",
            IDCODE_CYCLONE5_5CEBA4,
            68,
            52,
            64,
            6,
        ),
        "10cl025" => build_spec(
            FpgaVendor::AlteraIntel,
            "cyclone-10",
            "10cl025",
            IDCODE_CYCLONE10_10CL025,
            52,
            34,
            48,
            4,
        ),
        "agfb014" => build_spec(
            FpgaVendor::AlteraIntel,
            "agilex",
            "agfb014",
            IDCODE_AGILEX_AGFB014,
            240,
            180,
            96,
            6,
        ),
        _ => Err(FpgaDbError::UnknownPart),
    }
}
