//! Bounded clean-room FASM feature parser and deterministic canonical emitter.

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use crate::schema::{FpgaDbError, MAX_FASM_FEATURES};

/// Maximum byte length allowed per FASM source line.
pub const MAX_FASM_LINE_LEN: usize = 256;

/// Single parsed FPGA Assembly (`FASM`) configuration feature entry.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FasmFeature {
    /// Tile identifier (e.g. `CLBLL_L_X2Y3`).
    pub tile: String,
    /// Feature name within the tile (e.g. `SLICEL_X0.ALUT.INIT`).
    pub feature: String,
    /// Starting bit index inside the tile feature.
    pub bit_pos: u16,
    /// Number of bits set (`1..=64`).
    pub width: u16,
    /// Bit pattern value to apply (lowest `width` bits).
    pub value: u64,
}

fn is_safe_ident_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-')
}

/// Parses a single FASM line (`TILE.FEATURE[bit] = val` or `TILE.FEATURE`).
pub fn parse_fasm_line(line: &str) -> Result<Option<FasmFeature>, FpgaDbError> {
    if line.len() > MAX_FASM_LINE_LEN {
        return Err(FpgaDbError::InvalidFasmSyntax);
    }
    if line
        .bytes()
        .any(|b| (b < 0x20 && b != b'\t') || b == 0x7F || b == b'\\')
    {
        return Err(FpgaDbError::InvalidFasmSyntax);
    }
    let trimmed = line.split('#').next().unwrap_or("").trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    let (lhs, rhs) = match trimmed.split_once('=') {
        Some((l, r)) => (l.trim(), r.trim()),
        None => (trimmed, "1"),
    };
    if lhs.contains("..") {
        return Err(FpgaDbError::InvalidFasmSyntax);
    }
    let (tile, rest) = lhs.split_once('.').ok_or(FpgaDbError::InvalidFasmSyntax)?;
    if tile.is_empty()
        || !tile.bytes().all(is_safe_ident_byte)
        || tile.ends_with('.')
        || rest.is_empty()
        || rest.starts_with('.')
    {
        return Err(FpgaDbError::InvalidFasmSyntax);
    }
    let (feature, bit_pos, width) = if let Some((feat, br)) = rest.split_once('[') {
        let inner = br.strip_suffix(']').ok_or(FpgaDbError::InvalidFasmSyntax)?;
        if let Some((hi_s, lo_s)) = inner.split_once(':') {
            let hi = hi_s
                .parse::<u16>()
                .map_err(|_| FpgaDbError::InvalidBitIndex)?;
            let lo = lo_s
                .parse::<u16>()
                .map_err(|_| FpgaDbError::InvalidBitIndex)?;
            if hi < lo || (hi - lo) >= 64 {
                return Err(FpgaDbError::InvalidBitIndex);
            }
            (feat, lo, (hi - lo) + 1)
        } else {
            let bit = inner
                .parse::<u16>()
                .map_err(|_| FpgaDbError::InvalidBitIndex)?;
            (feat, bit, 1u16)
        }
    } else {
        (rest, 0u16, 1u16)
    };
    if feature.is_empty()
        || !feature.bytes().all(is_safe_ident_byte)
        || feature.contains("..")
        || feature.starts_with('.')
        || feature.ends_with('.')
    {
        return Err(FpgaDbError::InvalidFasmSyntax);
    }
    let value = if let Some(hex) = rhs.strip_prefix("0x").or_else(|| rhs.strip_prefix("0X")) {
        u64::from_str_radix(hex, 16).map_err(|_| FpgaDbError::InvalidFasmSyntax)?
    } else {
        rhs.parse::<u64>()
            .map_err(|_| FpgaDbError::InvalidFasmSyntax)?
    };
    if width < 64 && value >= (1u64 << width) {
        return Err(FpgaDbError::InvalidBitIndex);
    }
    Ok(Some(FasmFeature {
        tile: String::from(tile),
        feature: String::from(feature),
        bit_pos,
        width,
        value,
    }))
}

/// Parses a complete bounded FASM document into [`FasmFeature`] entries.
pub fn parse_fasm(text: &str) -> Result<Vec<FasmFeature>, FpgaDbError> {
    let mut out = Vec::new();
    for line in text.lines() {
        if let Some(feat) = parse_fasm_line(line)? {
            if out.len() >= MAX_FASM_FEATURES {
                return Err(FpgaDbError::BitstreamTooLarge);
            }
            out.push(feat);
        }
    }
    Ok(out)
}

/// Emits a deterministic canonical FASM text representation.
#[must_use]
pub fn emit_fasm(features: &[FasmFeature]) -> String {
    let mut out = String::new();
    for f in features {
        if f.width == 1 && f.bit_pos == 0 {
            out.push_str(&format!("{}.{} = {}\n", f.tile, f.feature, f.value));
        } else if f.width == 1 {
            out.push_str(&format!(
                "{}.{}[{}] = {}\n",
                f.tile, f.feature, f.bit_pos, f.value
            ));
        } else {
            let hi = f.bit_pos.saturating_add(f.width - 1);
            out.push_str(&format!(
                "{}.{}[{}:{}] = 0x{:x}\n",
                f.tile, f.feature, hi, f.bit_pos, f.value
            ));
        }
    }
    out
}
