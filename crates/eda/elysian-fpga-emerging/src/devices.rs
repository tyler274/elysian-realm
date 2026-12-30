//! Device database definitions and [`FpgaVendorBackend`] implementation for
//! Gowin, Anlogic, Efinix, Cologne Chip GateMate, and Pango Micro FPGAs.

use alloc::{vec, vec::Vec};

use elysian_fpga_db::{
    backend::{BitstreamReport, FpgaVendorBackend, FrameAddrParts},
    fasm::FasmFeature,
    schema::{DeviceSpec, FpgaDbError, FpgaVendor, FrameRange, SiteKind, TileDesc},
};

use crate::{
    bitstream::{assemble_emerging_bitstream, verify_emerging_bitstream},
    far::{decode_emerging_far, encode_emerging_far},
};

/// Gowin part names supported by [`EmergingBackend`].
pub const GOWIN_PARTS: &[&str] = &["gw1n-9", "gw2a-18", "gw5a-25"];
/// Anlogic part names supported by [`EmergingBackend`].
pub const ANLOGIC_PARTS: &[&str] = &["eg4s20", "ph1a90"];
/// Efinix part names supported by [`EmergingBackend`].
pub const EFINIX_PARTS: &[&str] = &["trion-t20", "titanium-ti60"];
/// Cologne Chip GateMate part names supported by [`EmergingBackend`].
pub const COLOGNE_CHIP_PARTS: &[&str] = &["gatemate-a1"];
/// Pango Micro part names supported by [`EmergingBackend`].
pub const PANGO_PARTS: &[&str] = &["pg2l50h", "pgt30g"];

/// All canonical part names supported by [`EmergingBackend`].
pub const SUPPORTED_EMERGING_PARTS: &[&str] = &[
    "gw1n-9",
    "gw2a-18",
    "gw5a-25",
    "eg4s20",
    "ph1a90",
    "trion-t20",
    "titanium-ti60",
    "gatemate-a1",
    "pg2l50h",
    "pgt30g",
];

struct PartMeta {
    vendor: FpgaVendor,
    family: &'static str,
    part_name: &'static str,
    idcode: u32,
    grid_w: u16,
    grid_h: u16,
    words_per_frame: u16,
    lut_k: u8,
    user_frames: u32,
}

const PART_TABLE: &[PartMeta] = &[
    PartMeta {
        vendor: FpgaVendor::Gowin,
        family: "gowin-gw1n",
        part_name: "gw1n-9",
        idcode: 0x0100_481B,
        grid_w: 24,
        grid_h: 18,
        words_per_frame: 32,
        lut_k: 4,
        user_frames: 64,
    },
    PartMeta {
        vendor: FpgaVendor::Gowin,
        family: "gowin-gw2a",
        part_name: "gw2a-18",
        idcode: 0x0000_081B,
        grid_w: 36,
        grid_h: 28,
        words_per_frame: 48,
        lut_k: 4,
        user_frames: 96,
    },
    PartMeta {
        vendor: FpgaVendor::Gowin,
        family: "gowin-gw5a",
        part_name: "gw5a-25",
        idcode: 0x0001_281B,
        grid_w: 44,
        grid_h: 32,
        words_per_frame: 64,
        lut_k: 4,
        user_frames: 128,
    },
    PartMeta {
        vendor: FpgaVendor::OpenSilicon,
        family: "anlogic-eg4s",
        part_name: "eg4s20",
        idcode: 0x0020_107D,
        grid_w: 32,
        grid_h: 24,
        words_per_frame: 40,
        lut_k: 4,
        user_frames: 64,
    },
    PartMeta {
        vendor: FpgaVendor::OpenSilicon,
        family: "anlogic-ph1a",
        part_name: "ph1a90",
        idcode: 0x0090_107D,
        grid_w: 64,
        grid_h: 48,
        words_per_frame: 64,
        lut_k: 6,
        user_frames: 128,
    },
    PartMeta {
        vendor: FpgaVendor::Efinix,
        family: "efinix-trion",
        part_name: "trion-t20",
        idcode: 0x0020_0EF1,
        grid_w: 30,
        grid_h: 22,
        words_per_frame: 32,
        lut_k: 4,
        user_frames: 64,
    },
    PartMeta {
        vendor: FpgaVendor::Efinix,
        family: "efinix-titanium",
        part_name: "titanium-ti60",
        idcode: 0x0060_0EF1,
        grid_w: 56,
        grid_h: 40,
        words_per_frame: 64,
        lut_k: 4,
        user_frames: 128,
    },
    PartMeta {
        vendor: FpgaVendor::OpenSilicon,
        family: "colognechip-gatemate",
        part_name: "gatemate-a1",
        idcode: 0x0000_0CC1,
        grid_w: 40,
        grid_h: 40,
        words_per_frame: 40,
        lut_k: 4,
        user_frames: 96,
    },
    PartMeta {
        vendor: FpgaVendor::OpenSilicon,
        family: "pango-logos",
        part_name: "pg2l50h",
        idcode: 0x0050_5067,
        grid_w: 48,
        grid_h: 36,
        words_per_frame: 64,
        lut_k: 6,
        user_frames: 96,
    },
    PartMeta {
        vendor: FpgaVendor::OpenSilicon,
        family: "pango-titan",
        part_name: "pgt30g",
        idcode: 0x0030_5067,
        grid_w: 40,
        grid_h: 30,
        words_per_frame: 48,
        lut_k: 6,
        user_frames: 96,
    },
];

/// Builds a validated [`DeviceSpec`] for any part in [`SUPPORTED_EMERGING_PARTS`].
pub fn build_device_spec(part: &str) -> Result<DeviceSpec, FpgaDbError> {
    let meta = PART_TABLE
        .iter()
        .find(|m| m.part_name == part)
        .ok_or(FpgaDbError::UnknownPart)?;

    // Place user reconfigurable frames starting at FAR 0x0000_0400, and protect
    // configuration/security frames at FAR 0x2000_0000 (block_type = 2).
    let user_base = 0x0000_0400u32;
    let protected_base = 0x2000_0000u32;
    let spec = DeviceSpec {
        vendor: meta.vendor,
        family: meta.family,
        part_name: meta.part_name,
        idcode: meta.idcode,
        idcode_mask: 0x0FFF_FFFF,
        grid_w: meta.grid_w,
        grid_h: meta.grid_h,
        words_per_frame: meta.words_per_frame,
        lut_k: meta.lut_k,
        tiles: vec![
            TileDesc {
                x: 1,
                y: 1,
                kind: SiteKind::SliceL,
                base_frame_addr: user_base,
                frame_count: 8,
                bit_offset: 0,
                bit_width: 32,
            },
            TileDesc {
                x: 2,
                y: 1,
                kind: SiteKind::Dsp48,
                base_frame_addr: user_base + 8,
                frame_count: 4,
                bit_offset: 0,
                bit_width: 32,
            },
            TileDesc {
                x: 3,
                y: 1,
                kind: SiteKind::Bram18,
                base_frame_addr: user_base + 12,
                frame_count: 4,
                bit_offset: 0,
                bit_width: 32,
            },
            TileDesc {
                x: 0,
                y: 0,
                kind: SiteKind::Config,
                base_frame_addr: protected_base,
                frame_count: 8,
                bit_offset: 0,
                bit_width: 32,
            },
        ],
        frame_ranges: vec![
            FrameRange {
                start_addr: user_base,
                frame_count: meta.user_frames,
                is_static_protected: false,
            },
            FrameRange {
                start_addr: protected_base,
                frame_count: 16,
                is_static_protected: true,
            },
        ],
    };
    elysian_fpga_db::schema::validate_device_spec(&spec)?;
    Ok(spec)
}

/// Multi-vendor backend implementing [`FpgaVendorBackend`] for Gowin, Anlogic,
/// Efinix, Cologne Chip GateMate, and Pango Micro parts.
#[derive(Clone, Copy, Debug)]
pub struct EmergingBackend {
    vendor: FpgaVendor,
}

impl Default for EmergingBackend {
    fn default() -> Self {
        Self::new(FpgaVendor::Gowin)
    }
}

impl EmergingBackend {
    /// Creates a backend reporting `vendor` (supports lookup across all emerging parts).
    pub const fn new(vendor: FpgaVendor) -> Self {
        Self { vendor }
    }
}

impl FpgaVendorBackend for EmergingBackend {
    fn vendor(&self) -> FpgaVendor {
        self.vendor
    }

    fn supported_parts(&self) -> &'static [&'static str] {
        SUPPORTED_EMERGING_PARTS
    }

    fn device_spec(&self, part: &str) -> Result<DeviceSpec, FpgaDbError> {
        build_device_spec(part)
    }

    fn encode_frame_addr(&self, part: &str, parts: FrameAddrParts) -> Result<u32, FpgaDbError> {
        let _spec = build_device_spec(part)?;
        encode_emerging_far(parts)
    }

    fn decode_frame_addr(&self, part: &str, raw_far: u32) -> Result<FrameAddrParts, FpgaDbError> {
        let _spec = build_device_spec(part)?;
        decode_emerging_far(raw_far)
    }

    fn assemble_bitstream(
        &self,
        part: &str,
        features: &[FasmFeature],
    ) -> Result<Vec<u8>, FpgaDbError> {
        let spec = build_device_spec(part)?;
        assemble_emerging_bitstream(&spec, features)
    }

    fn verify_bitstream(
        &self,
        part: &str,
        bitstream: &[u8],
    ) -> Result<BitstreamReport, FpgaDbError> {
        let spec = build_device_spec(part)?;
        verify_emerging_bitstream(&spec, bitstream)
    }
}
