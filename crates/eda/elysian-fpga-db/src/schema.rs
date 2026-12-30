//! Clean-room FPGA device database schema and fail-closed structural validator.

use alloc::vec::Vec;

/// Maximum tiles permitted inside a single [`DeviceSpec`] (DoS cap).
pub const MAX_DEVICE_TILES: usize = 4096;
/// Maximum frame ranges permitted inside a single [`DeviceSpec`].
pub const MAX_FRAME_RANGES: usize = 1024;
/// Maximum FASM features permitted per assembly request.
pub const MAX_FASM_FEATURES: usize = 8192;
/// Maximum bitstream byte size accepted by verification (`16 MiB`).
pub const MAX_BITSTREAM_BYTES: usize = 16 * 1024 * 1024;
/// Maximum 32-bit words allowed per configuration frame.
pub const MAX_WORDS_PER_FRAME: u16 = 256;

/// Supported FPGA silicon vendor family identifier.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum FpgaVendor {
    /// AMD / Xilinx (7-Series, Zynq-7000, UltraScale+, Versal).
    AmdXilinx,
    /// Altera / Intel FPGA.
    AlteraIntel,
    /// Lattice Semiconductor.
    Lattice,
    /// Gowin Semiconductor.
    Gowin,
    /// Efinix.
    Efinix,
    /// Microchip / Microsemi.
    Microchip,
    /// NanoXplore.
    NanoXplore,
    /// Open-silicon / eFPGA targets.
    OpenSilicon,
}

/// Functional resource classification for a fabric tile.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum SiteKind {
    /// Logic slice (LUT + FF).
    SliceL,
    /// Memory/shift-capable logic slice (LUTRAM + SRL).
    SliceM,
    /// DSP / MAC slice (e.g. `DSP48E2`).
    Dsp48,
    /// 18 Kb Block RAM tile.
    Bram18,
    /// 36 Kb Block RAM tile.
    Bram36,
    /// UltraRAM tile.
    Uram,
    /// General-purpose I/O tile.
    Io,
    /// Global/regional clock buffer tile.
    ClockBuf,
    /// Configuration / security unit tile (protected).
    Config,
    /// PCIe hard block tile.
    Pcie,
    /// Hard processing system tile (e.g. Zynq PS).
    Ps,
}

/// Single tile descriptor within a fabric tilegrid.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TileDesc {
    /// Grid X column coordinate.
    pub x: u16,
    /// Grid Y row coordinate.
    pub y: u16,
    /// Tile resource kind.
    pub kind: SiteKind,
    /// Starting configuration frame address for this tile.
    pub base_frame_addr: u32,
    /// Number of configuration frames spanned by this tile.
    pub frame_count: u16,
    /// Bit offset inside each configuration frame.
    pub bit_offset: u16,
    /// Bit width of this tile's slice inside a frame.
    pub bit_width: u16,
}

/// Contiguous configuration frame address range belonging to a device.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FrameRange {
    /// Starting Frame Address Register (`FAR`) value.
    pub start_addr: u32,
    /// Number of frames in this range (`>= 1`).
    pub frame_count: u32,
    /// `true` for static/security/config frames that FASM writes must never touch.
    pub is_static_protected: bool,
}

impl FrameRange {
    /// Computes the exclusive end address, returning `None` on `u32` overflow.
    #[inline]
    #[must_use]
    pub const fn end_addr(self) -> Option<u32> {
        self.start_addr.checked_add(self.frame_count)
    }

    /// Returns `true` if `self` overlaps `other`, failing closed (`true`) on overflow.
    #[inline]
    #[must_use]
    pub const fn overlaps(self, other: Self) -> bool {
        if self.frame_count == 0 || other.frame_count == 0 {
            return false;
        }
        let (Some(a_end), Some(b_end)) = (self.end_addr(), other.end_addr()) else {
            return true;
        };
        self.start_addr < b_end && other.start_addr < a_end
    }

    /// Returns `true` if `addr` lies strictly within `[start_addr, start_addr + frame_count)`.
    #[inline]
    #[must_use]
    pub const fn contains(self, addr: u32) -> bool {
        let Some(end) = self.end_addr() else {
            return false;
        };
        addr >= self.start_addr && addr < end
    }
}

/// Complete device database record for a single FPGA part number.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeviceSpec {
    /// Vendor identifier.
    pub vendor: FpgaVendor,
    /// Family label (e.g. `"7-series"`, `"ultrascale-plus"`, `"versal"`).
    pub family: &'static str,
    /// Canonical lowercase part name (e.g. `"xczu3eg"`).
    pub part_name: &'static str,
    /// Expected JTAG/configuration `IDCODE`.
    pub idcode: u32,
    /// Mask applied when comparing `IDCODE` (ignores silicon stepping nibble).
    pub idcode_mask: u32,
    /// Fabric grid width in tile columns.
    pub grid_w: u16,
    /// Fabric grid height in tile rows.
    pub grid_h: u16,
    /// 32-bit words per configuration frame (`1..=MAX_WORDS_PER_FRAME`).
    pub words_per_frame: u16,
    /// Native LUT arity (`4` or `6`).
    pub lut_k: u8,
    /// Validated tile descriptors.
    pub tiles: Vec<TileDesc>,
    /// Disjoint valid configuration frame ranges.
    pub frame_ranges: Vec<FrameRange>,
}

/// Fail-closed error returned by `elysian-fpga-db` and vendor backends.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FpgaDbError {
    /// Part name is not registered in this backend.
    UnknownPart,
    /// Device specification failed structural or bounds validation.
    InvalidDeviceSpec,
    /// Configuration frame address is outside valid ranges or has reserved bits set.
    InvalidFrameAddr,
    /// FASM or packet attempted to write a protected static/config frame.
    ProtectedFrameWrite,
    /// Tile coordinates or bit slice are out of bounds.
    TileOutOfBounds,
    /// Two configuration frame ranges overlap or overflow.
    OverlappingFrames,
    /// FASM line syntax is malformed or contains disallowed characters.
    InvalidFasmSyntax,
    /// FASM feature references a tile unknown to the target part.
    UnknownFasmFeature,
    /// FASM bit index/width exceeds target frame word capacity.
    InvalidBitIndex,
    /// Bitstream exceeded [`MAX_BITSTREAM_BYTES`] or FASM cap.
    BitstreamTooLarge,
    /// Bitstream ended unexpectedly or is not 4-byte aligned.
    TruncatedBitstream,
    /// Missing configuration synchronization word (`0xAA99_5566`).
    BadSyncWord,
    /// Configuration `IDCODE` does not match the target part.
    BadIdcode,
    /// Configuration packet or frame CRC-32C mismatch.
    CrcMismatch,
    /// Frame ECC detected an uncorrectable multi-bit error.
    EccUncorrectable,
    /// Arithmetic overflow detected while computing offsets or sizes.
    Overflow,
}

/// Pure scalar check verifying frame range alignment and non-overlap.
#[inline]
#[must_use]
pub const fn is_frame_addr_allowed(
    addr: u32,
    range_start: u32,
    range_count: u32,
    is_protected: bool,
) -> bool {
    if is_protected || range_count == 0 {
        return false;
    }
    let Some(end) = range_start.checked_add(range_count) else {
        return false;
    };
    addr >= range_start && addr < end
}

/// Validates a [`DeviceSpec`] fail-closed: bounds, non-empty frame geometry,
/// tile containment, and pairwise disjointness of `frame_ranges`.
pub fn validate_device_spec(spec: &DeviceSpec) -> Result<(), FpgaDbError> {
    if spec.grid_w == 0
        || spec.grid_h == 0
        || spec.words_per_frame == 0
        || spec.words_per_frame > MAX_WORDS_PER_FRAME
        || !(spec.lut_k == 4 || spec.lut_k == 6)
        || spec.tiles.len() > MAX_DEVICE_TILES
        || spec.frame_ranges.is_empty()
        || spec.frame_ranges.len() > MAX_FRAME_RANGES
    {
        return Err(FpgaDbError::InvalidDeviceSpec);
    }

    for (i, r1) in spec.frame_ranges.iter().enumerate() {
        if r1.frame_count == 0 || r1.end_addr().is_none() {
            return Err(FpgaDbError::InvalidFrameAddr);
        }
        for r2 in &spec.frame_ranges[i + 1..] {
            if r1.overlaps(*r2) {
                return Err(FpgaDbError::OverlappingFrames);
            }
        }
    }

    let frame_bits = (spec.words_per_frame as u32)
        .checked_mul(32)
        .ok_or(FpgaDbError::Overflow)?;
    for tile in &spec.tiles {
        if tile.x >= spec.grid_w || tile.y >= spec.grid_h || tile.frame_count == 0 {
            return Err(FpgaDbError::TileOutOfBounds);
        }
        let bit_end = (tile.bit_offset as u32)
            .checked_add(tile.bit_width as u32)
            .ok_or(FpgaDbError::Overflow)?;
        if tile.bit_width == 0 || bit_end > frame_bits {
            return Err(FpgaDbError::InvalidBitIndex);
        }
        let covered = spec
            .frame_ranges
            .iter()
            .any(|r| r.contains(tile.base_frame_addr));
        if !covered {
            return Err(FpgaDbError::InvalidFrameAddr);
        }
    }

    Ok(())
}
