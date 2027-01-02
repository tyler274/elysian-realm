//! Multi-monitor EDID parser, DPI calculation, layout checks, and HDR10 PQ metadata.

use crate::{KmsError, MAX_EDID_BYTES};

const EDID_HEADER: [u8; 8] = [0x00, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x00];
const EDID_BLOCK_BYTES: usize = 128;
const CTA_EXT_TAG: u8 = 0x02;
const CTA_EXT_TAG_HDR_STATIC: u8 = 0x06;
const CTA_EOTF_PQ_BIT: u8 = 1 << 2;

/// Colorspace classification shared between framebuffers and outputs.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ColorSpace {
    /// Standard sRGB / Rec. 709 transfer.
    Srgb,
    /// Broadcast Rec. 709 YUV.
    Bt709,
    /// HDR10 BT.2020 gamut with SMPTE ST 2084 PQ EOTF.
    Bt2020Pq,
    /// BT.2020 gamut with Hybrid Log-Gamma EOTF.
    Bt2020Hlg,
}

/// Display timing mode expressed in pixels and millihertz.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DisplayMode {
    /// Active horizontal pixels (`> 0`).
    pub width: u32,
    /// Active vertical pixels (`> 0`).
    pub height: u32,
    /// Refresh rate in millihertz (for example `144_000` for 144 Hz).
    pub refresh_mhz: u32,
    /// Whether the timing mode is interlaced.
    pub interlaced: bool,
}

impl DisplayMode {
    /// Validates mode dimensions and refresh rate bounds.
    pub fn validate(&self) -> Result<(), KmsError> {
        if self.width == 0
            || self.height == 0
            || self.refresh_mhz == 0
            || self.refresh_mhz > 1_000_000
        {
            return Err(KmsError::InvalidMode);
        }
        if self.width.checked_mul(self.height).is_none() {
            return Err(KmsError::Overflow);
        }
        Ok(())
    }

    /// Returns the nominal single-frame duration in nanoseconds.
    #[must_use]
    pub const fn frame_duration_ns(&self) -> Option<u64> {
        if self.refresh_mhz == 0 {
            return None;
        }
        Some(1_000_000_000_000u64 / (self.refresh_mhz as u64))
    }

    /// Returns checked active pixel count (`width * height`).
    #[must_use]
    pub const fn pixel_count(&self) -> Option<u64> {
        (self.width as u64).checked_mul(self.height as u64)
    }
}

/// Parsed subset of a VESA EDID 1.3/1.4 descriptor block and CTA-861 extension.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EdidInfo {
    /// Three-letter PNP manufacturer identifier (uppercase ASCII).
    pub vendor_id: [u8; 3],
    /// Manufacturer product code (little-endian).
    pub product_code: u16,
    /// Optional 32-bit serial number.
    pub serial_number: u32,
    /// Physical panel width in millimeters (`0` if unspecified).
    pub width_mm: u16,
    /// Physical panel height in millimeters (`0` if unspecified).
    pub height_mm: u16,
    /// Preferred mode extracted from Detailed Timing Descriptor 0.
    pub preferred_mode: DisplayMode,
    /// Minimum VRR range limit in Hz when advertised in a range descriptor.
    pub vrr_min_hz: Option<u16>,
    /// Maximum VRR range limit in Hz when advertised in a range descriptor.
    pub vrr_max_hz: Option<u16>,
    /// Whether CTA-861 HDR Static Metadata advertises SMPTE ST 2084 PQ support.
    pub supports_hdr10: bool,
}

fn verify_checksum(block: &[u8]) -> bool {
    block.iter().fold(0u8, |acc, &b| acc.wrapping_add(b)) == 0
}

fn decode_vendor_id(b0: u8, b1: u8) -> [u8; 3] {
    let raw = u16::from_be_bytes([b0, b1]);
    let c0 = ((raw >> 10) & 0x1f) as u8;
    let c1 = ((raw >> 5) & 0x1f) as u8;
    let c2 = (raw & 0x1f) as u8;
    let to_ascii = |v: u8| {
        if (1..=26).contains(&v) {
            b'A' + (v - 1)
        } else {
            b'?'
        }
    };
    [to_ascii(c0), to_ascii(c1), to_ascii(c2)]
}

fn parse_dtd(dtd: &[u8]) -> Result<DisplayMode, KmsError> {
    if dtd.len() < 18 {
        return Err(KmsError::InvalidEdid);
    }
    let pixel_clock_10khz = u16::from_le_bytes([dtd[0], dtd[1]]);
    if pixel_clock_10khz == 0 {
        return Err(KmsError::InvalidEdid);
    }
    let h_active = u32::from(dtd[2]) | (u32::from(dtd[4] >> 4) << 8);
    let h_blank = u32::from(dtd[3]) | (u32::from(dtd[4] & 0x0f) << 8);
    let v_active = u32::from(dtd[5]) | (u32::from(dtd[7] >> 4) << 8);
    let v_blank = u32::from(dtd[6]) | (u32::from(dtd[7] & 0x0f) << 8);
    let interlaced = (dtd[17] & 0x80) != 0;

    let h_total = h_active.checked_add(h_blank).ok_or(KmsError::Overflow)?;
    let v_total = v_active.checked_add(v_blank).ok_or(KmsError::Overflow)?;
    let denom = u64::from(h_total)
        .checked_mul(u64::from(v_total))
        .ok_or(KmsError::Overflow)?;
    if h_active == 0 || v_active == 0 || denom == 0 {
        return Err(KmsError::InvalidEdid);
    }
    // pixel_clock_hz = pixel_clock_10khz * 10_000; refresh_mhz = pixel_clock_hz * 1000 / denom.
    let num = u64::from(pixel_clock_10khz)
        .checked_mul(10_000_000)
        .ok_or(KmsError::Overflow)?;
    let refresh_mhz = u32::try_from(num / denom).map_err(|_| KmsError::Overflow)?;
    let mode = DisplayMode {
        width: h_active,
        height: v_active,
        refresh_mhz,
        interlaced,
    };
    mode.validate()?;
    Ok(mode)
}

fn scan_cta_hdr10(ext: &[u8]) -> bool {
    if ext.len() != EDID_BLOCK_BYTES || ext[0] != CTA_EXT_TAG || !verify_checksum(ext) {
        return false;
    }
    let dtd_offset = usize::from(ext[2]);
    if dtd_offset <= 4 || dtd_offset > EDID_BLOCK_BYTES {
        return false;
    }
    let mut pos = 4usize;
    while pos < dtd_offset {
        let header = ext[pos];
        let tag = header >> 5;
        let len = usize::from(header & 0x1f);
        let next = match pos.checked_add(1).and_then(|s| s.checked_add(len)) {
            Some(n) if n <= dtd_offset => n,
            _ => break,
        };
        if tag == 7 && len >= 2 && ext[pos + 1] == CTA_EXT_TAG_HDR_STATIC {
            let eotf = ext[pos + 2];
            if (eotf & CTA_EOTF_PQ_BIT) != 0 {
                return true;
            }
        }
        pos = next;
    }
    false
}

/// Parses and checksum-verifies an EDID payload bounded by [`MAX_EDID_BYTES`].
pub fn parse_edid(raw: &[u8]) -> Result<EdidInfo, KmsError> {
    if raw.len() < EDID_BLOCK_BYTES
        || raw.len() > MAX_EDID_BYTES
        || !raw.len().is_multiple_of(EDID_BLOCK_BYTES)
    {
        return Err(KmsError::InvalidEdid);
    }
    let base = &raw[..EDID_BLOCK_BYTES];
    if base[..8] != EDID_HEADER || !verify_checksum(base) {
        return Err(KmsError::InvalidEdid);
    }
    let vendor_id = decode_vendor_id(base[8], base[9]);
    let product_code = u16::from_le_bytes([base[10], base[11]]);
    let serial_number = u32::from_le_bytes([base[12], base[13], base[14], base[15]]);
    let width_mm = u16::from(base[21]).saturating_mul(10);
    let height_mm = u16::from(base[22]).saturating_mul(10);
    let preferred_mode = parse_dtd(&base[54..72])?;

    let mut vrr_min_hz = None;
    let mut vrr_max_hz = None;
    for slot in 1..4 {
        let start = 54 + slot * 18;
        let desc = &base[start..start + 18];
        // Display Range Limits descriptor: 00 00 00 FD.
        if desc[0..4] == [0x00, 0x00, 0x00, 0xfd] {
            let min_v = u16::from(desc[5]);
            let max_v = u16::from(desc[6]);
            if min_v > 0 && max_v >= min_v {
                vrr_min_hz = Some(min_v);
                vrr_max_hz = Some(max_v);
            }
        }
    }

    let declared_exts = usize::from(base[126]);
    let available_exts = (raw.len() / EDID_BLOCK_BYTES) - 1;
    let mut supports_hdr10 = false;
    let exts_to_scan = declared_exts.min(available_exts);
    for idx in 0..exts_to_scan {
        let start = (idx + 1) * EDID_BLOCK_BYTES;
        if scan_cta_hdr10(&raw[start..start + EDID_BLOCK_BYTES]) {
            supports_hdr10 = true;
        }
    }

    Ok(EdidInfo {
        vendor_id,
        product_code,
        serial_number,
        width_mm,
        height_mm,
        preferred_mode,
        vrr_min_hz,
        vrr_max_hz,
        supports_hdr10,
    })
}

/// Computes horizontal and vertical integer DPI from active pixels and panel size in mm.
#[must_use]
pub const fn compute_dpi(
    mode_width: u32,
    mode_height: u32,
    width_mm: u16,
    height_mm: u16,
) -> Option<(u32, u32)> {
    if width_mm == 0 || height_mm == 0 {
        return None;
    }
    let Some(w_num) = (mode_width as u64).checked_mul(254) else {
        return None;
    };
    let Some(h_num) = (mode_height as u64).checked_mul(254) else {
        return None;
    };
    let w_den = (width_mm as u64) * 10;
    let h_den = (height_mm as u64) * 10;
    let dpi_x = w_num / w_den;
    let dpi_y = h_num / h_den;
    if dpi_x > u32::MAX as u64 || dpi_y > u32::MAX as u64 {
        return None;
    }
    Some((dpi_x as u32, dpi_y as u32))
}

/// CTA-861-G / DRM `hdr_output_metadata` payload for SMPTE ST 2084 PQ HDR10.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Hdr10Metadata {
    /// Red primary `(x, y)` in units of `0.00002` (`0..=50_000`).
    pub primaries_r: (u16, u16),
    /// Green primary `(x, y)` in units of `0.00002` (`0..=50_000`).
    pub primaries_g: (u16, u16),
    /// Blue primary `(x, y)` in units of `0.00002` (`0..=50_000`).
    pub primaries_b: (u16, u16),
    /// White point `(x, y)` in units of `0.00002` (`0..=50_000`).
    pub white_point: (u16, u16),
    /// Maximum mastering display luminance in nits (`1..=10_000`).
    pub max_mastering_nits: u16,
    /// Minimum mastering display luminance in units of `0.0001` nits.
    pub min_mastering_0_0001_nits: u16,
    /// Maximum Content Light Level (MaxCLL) in nits (`<= 10_000`).
    pub max_cll_nits: u16,
    /// Maximum Frame-Average Light Level (MaxFALL) in nits (`<= max_cll_nits`).
    pub max_fall_nits: u16,
}

impl Hdr10Metadata {
    /// Validates chromaticity coordinates and luminance bounds.
    pub fn validate(&self) -> Result<(), KmsError> {
        for &(x, y) in &[
            self.primaries_r,
            self.primaries_g,
            self.primaries_b,
            self.white_point,
        ] {
            if x > 50_000 || y > 50_000 {
                return Err(KmsError::InvalidHdrMetadata);
            }
        }
        if self.max_mastering_nits == 0 || self.max_mastering_nits > 10_000 {
            return Err(KmsError::InvalidHdrMetadata);
        }
        if self.max_cll_nits > 10_000 || self.max_fall_nits > self.max_cll_nits {
            return Err(KmsError::InvalidHdrMetadata);
        }
        Ok(())
    }

    /// Encodes the 24-byte little-endian DRM InfoFrame static metadata body.
    #[must_use]
    pub fn to_infoframe_bytes(&self) -> [u8; 24] {
        let mut out = [0u8; 24];
        out[0..2].copy_from_slice(&self.primaries_r.0.to_le_bytes());
        out[2..4].copy_from_slice(&self.primaries_r.1.to_le_bytes());
        out[4..6].copy_from_slice(&self.primaries_g.0.to_le_bytes());
        out[6..8].copy_from_slice(&self.primaries_g.1.to_le_bytes());
        out[8..10].copy_from_slice(&self.primaries_b.0.to_le_bytes());
        out[10..12].copy_from_slice(&self.primaries_b.1.to_le_bytes());
        out[12..14].copy_from_slice(&self.white_point.0.to_le_bytes());
        out[14..16].copy_from_slice(&self.white_point.1.to_le_bytes());
        out[16..18].copy_from_slice(&self.max_mastering_nits.to_le_bytes());
        out[18..20].copy_from_slice(&self.min_mastering_0_0001_nits.to_le_bytes());
        out[20..22].copy_from_slice(&self.max_cll_nits.to_le_bytes());
        out[22..24].copy_from_slice(&self.max_fall_nits.to_le_bytes());
        out
    }
}

/// Logical desktop placement for one active output monitor.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct OutputPlacement {
    /// Owning CRTC identifier.
    pub crtc_id: u32,
    /// Logical desktop X origin.
    pub x: i32,
    /// Logical desktop Y origin.
    pub y: i32,
    /// Active scanout mode.
    pub mode: DisplayMode,
    /// Scale factor in permille (`1000` = 1.0x, `2000` = 2.0x, `<= 4000`).
    pub scale_permille: u32,
    /// Optional HDR10 PQ metadata active on this output.
    pub hdr10: Option<Hdr10Metadata>,
}

/// Validates that all placed outputs have valid modes, scales, HDR10 metadata,
/// and non-overlapping logical desktop regions.
pub fn validate_monitor_layout(outputs: &[OutputPlacement]) -> Result<(), KmsError> {
    if outputs.len() > crate::MAX_KMS_CRTC {
        return Err(KmsError::LimitExceeded);
    }
    let mut rects: Vec<(i64, i64, i64, i64)> = Vec::with_capacity(outputs.len());
    for (idx, out) in outputs.iter().enumerate() {
        out.mode.validate()?;
        if !(1_000..=4_000).contains(&out.scale_permille) {
            return Err(KmsError::InvalidMode);
        }
        if let Some(hdr) = out.hdr10 {
            hdr.validate()?;
        }
        if outputs[..idx]
            .iter()
            .any(|prev| prev.crtc_id == out.crtc_id)
        {
            return Err(KmsError::DuplicateId);
        }
        let log_w = (i64::from(out.mode.width) * 1_000) / i64::from(out.scale_permille);
        let log_h = (i64::from(out.mode.height) * 1_000) / i64::from(out.scale_permille);
        if log_w <= 0 || log_h <= 0 {
            return Err(KmsError::InvalidMode);
        }
        let x0 = i64::from(out.x);
        let y0 = i64::from(out.y);
        let x1 = x0.checked_add(log_w).ok_or(KmsError::Overflow)?;
        let y1 = y0.checked_add(log_h).ok_or(KmsError::Overflow)?;
        for &(ax0, ay0, ax1, ay1) in &rects {
            let overlap_x = x0 < ax1 && ax0 < x1;
            let overlap_y = y0 < ay1 && ay0 < y1;
            if overlap_x && overlap_y {
                return Err(KmsError::OverlappingOutputs);
            }
        }
        rects.push((x0, y0, x1, y1));
    }
    Ok(())
}
