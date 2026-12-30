//! Built-in clean-room AMD/Xilinx device database specifications for 7-Series,
//! Zynq-7000, UltraScale+ (Ultra96-V2 `xczu3eg`), and Versal (`xcvc1902`).

use alloc::vec;

use elysian_fpga_db::schema::{
    DeviceSpec, FpgaDbError, FpgaVendor, FrameRange, SiteKind, TileDesc, validate_device_spec,
};

/// Mask ignoring the top 4-bit silicon stepping revision in JTAG `IDCODE`.
pub const AMD_IDCODE_MASK: u32 = 0x0FFF_FFFF;
/// Public JTAG `IDCODE` for Artix-7 `xc7a35t`.
pub const IDCODE_XC7A35T: u32 = 0x0362_D093;
/// Public JTAG `IDCODE` for Artix-7 `xc7a100t`.
pub const IDCODE_XC7A100T: u32 = 0x0363_1093;
/// Public JTAG `IDCODE` for Zynq-7000 `xc7z020`.
pub const IDCODE_XC7Z020: u32 = 0x0372_7093;
/// Public JTAG `IDCODE` for Zynq UltraScale+ `xczu3eg` (Ultra96-V2).
pub const IDCODE_XCZU3EG: u32 = 0x0471_0093;
/// Public JTAG `IDCODE` for Versal AI Core `xcvc1902`.
pub const IDCODE_XCVC1902: u32 = 0x04CA_8093;

/// Words per configuration frame in 7-Series / Zynq-7000 (`UG470`).
pub const WORDS_PER_FRAME_7SERIES: u16 = 101;
/// Words per configuration frame in UltraScale+ (`UG570`).
pub const WORDS_PER_FRAME_USPLUS: u16 = 93;
/// Words per configuration frame in Versal CFI model (`AM011`).
pub const WORDS_PER_FRAME_VERSAL: u16 = 101;

/// Canonical list of built-in AMD/Xilinx parts.
pub const AMD_SUPPORTED_PARTS: &[&str] = &["xc7a35t", "xc7a100t", "xc7z020", "xczu3eg", "xcvc1902"];

fn build_spec(
    family: &'static str,
    part_name: &'static str,
    idcode: u32,
    grid_w: u16,
    grid_h: u16,
    words_per_frame: u16,
    include_ps: bool,
) -> Result<DeviceSpec, FpgaDbError> {
    let mut tiles = vec![
        TileDesc {
            x: 0,
            y: 0,
            kind: SiteKind::Config,
            base_frame_addr: 0x0040_0000,
            frame_count: 2,
            bit_offset: 0,
            bit_width: 64,
        },
        TileDesc {
            x: 1,
            y: 0,
            kind: SiteKind::SliceL,
            base_frame_addr: 0x0000_0000,
            frame_count: 36,
            bit_offset: 0,
            bit_width: 64,
        },
        TileDesc {
            x: 2,
            y: 0,
            kind: SiteKind::SliceM,
            base_frame_addr: 0x0000_0100,
            frame_count: 36,
            bit_offset: 64,
            bit_width: 64,
        },
        TileDesc {
            x: 3,
            y: 0,
            kind: SiteKind::Dsp48,
            base_frame_addr: 0x0000_0200,
            frame_count: 28,
            bit_offset: 128,
            bit_width: 64,
        },
        TileDesc {
            x: 4,
            y: 0,
            kind: SiteKind::Bram36,
            base_frame_addr: 0x0080_0000,
            frame_count: 16,
            bit_offset: 0,
            bit_width: 128,
        },
        TileDesc {
            x: 5,
            y: 0,
            kind: SiteKind::Io,
            base_frame_addr: 0x0000_0300,
            frame_count: 16,
            bit_offset: 192,
            bit_width: 64,
        },
    ];
    if include_ps {
        tiles.push(TileDesc {
            x: 0,
            y: 1,
            kind: SiteKind::Ps,
            base_frame_addr: 0x0040_0010,
            frame_count: 4,
            bit_offset: 64,
            bit_width: 64,
        });
    }
    let spec = DeviceSpec {
        vendor: FpgaVendor::AmdXilinx,
        family,
        part_name,
        idcode,
        idcode_mask: AMD_IDCODE_MASK,
        grid_w,
        grid_h,
        words_per_frame,
        lut_k: 6,
        tiles,
        frame_ranges: vec![
            // CLB / Slice / DSP / IO reconfigurable fabric frames.
            FrameRange {
                start_addr: 0x0000_0000,
                frame_count: 0x0000_1000,
                is_static_protected: false,
            },
            // Protected configuration / PS static frames.
            FrameRange {
                start_addr: 0x0040_0000,
                frame_count: 0x0000_0100,
                is_static_protected: true,
            },
            // BRAM content frames.
            FrameRange {
                start_addr: 0x0080_0000,
                frame_count: 0x0000_0200,
                is_static_protected: false,
            },
        ],
    };
    validate_device_spec(&spec)?;
    Ok(spec)
}

/// Returns the validated built-in [`DeviceSpec`] for a supported AMD/Xilinx part.
pub fn amd_device_spec(part: &str) -> Result<DeviceSpec, FpgaDbError> {
    match part {
        "xc7a35t" => build_spec(
            "7-series",
            "xc7a35t",
            IDCODE_XC7A35T,
            64,
            100,
            WORDS_PER_FRAME_7SERIES,
            false,
        ),
        "xc7a100t" => build_spec(
            "7-series",
            "xc7a100t",
            IDCODE_XC7A100T,
            80,
            150,
            WORDS_PER_FRAME_7SERIES,
            false,
        ),
        "xc7z020" => build_spec(
            "zynq-7000",
            "xc7z020",
            IDCODE_XC7Z020,
            64,
            150,
            WORDS_PER_FRAME_7SERIES,
            true,
        ),
        "xczu3eg" => build_spec(
            "ultrascale-plus",
            "xczu3eg",
            IDCODE_XCZU3EG,
            64,
            180,
            WORDS_PER_FRAME_USPLUS,
            true,
        ),
        "xcvc1902" => build_spec(
            "versal",
            "xcvc1902",
            IDCODE_XCVC1902,
            128,
            300,
            WORDS_PER_FRAME_VERSAL,
            true,
        ),
        _ => Err(FpgaDbError::UnknownPart),
    }
}
