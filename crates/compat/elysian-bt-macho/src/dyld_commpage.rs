//! Bounds validation for `dyld` shared-cache headers and Darwin commpage layouts.

use crate::bt_planner::Arch;

/// Expected magic prefix at offset 0 of a `dyld` shared cache.
pub const DYLD_MAGIC_PREFIX: &[u8; 8] = b"dyld_v1 ";
/// Size of one `dyld_cache_mapping_info` entry (address, size, fileOffset, maxProt, initProt).
pub const DYLD_MAPPING_ENTRY_LEN: usize = 32;
/// Canonical Darwin 64-bit `x86_64` commpage base address.
pub const X86_64_COMMPAGE_BASE: u64 = 0x0000_7FFF_FFE0_0000;
/// Canonical Darwin 64-bit `arm64` commpage base address.
pub const ARM64_COMMPAGE_BASE: u64 = 0x0000_000F_FFFF_C000;
/// Fixed commpage window length (16 KiB).
pub const COMMPAGE_SIZE: u64 = 0x4000;

/// Errors returned while validating `dyld` caches or commpage layouts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DyldError {
    /// Header truncated or mapping table exceeded file length.
    Truncated,
    /// Magic prefix did not match `b"dyld_v1 "`.
    BadMagic,
    /// Computed offset+length overflowed or lay outside bounds.
    OutOfBounds,
    /// Mapping count was zero or exceeded safety limit.
    InvalidCount,
    /// Commpage address/alignment did not match architecture ABI.
    BadCommpage,
    /// Commpage overlapped user address range.
    CommpageOverlap,
}

/// Parsed `dyld` shared-cache header subset.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DyldCacheHeader {
    /// Byte offset to the mapping array.
    pub mapping_offset: u32,
    /// Number of mappings.
    pub mapping_count: u32,
    /// Byte offset to the images array.
    pub images_offset: u32,
    /// Number of images.
    pub images_count: u32,
}

/// Single `dyld_cache_mapping_info` entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DyldMapping {
    /// Virtual memory start address.
    pub address: u64,
    /// Mapping byte length.
    pub size: u64,
    /// File offset.
    pub file_offset: u64,
    /// Maximum protection flags.
    pub max_prot: u32,
    /// Initial protection flags.
    pub init_prot: u32,
}

/// Validated Darwin commpage layout descriptor.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CommpageLayout {
    /// Target architecture.
    pub arch: Arch,
    /// Base virtual address.
    pub base: u64,
    /// Window size in bytes.
    pub size: u64,
    /// Commpage ABI version.
    pub version: u16,
}

/// Parses and bounds-checks a `dyld` shared-cache header.
pub fn parse_dyld_header(data: &[u8]) -> Result<DyldCacheHeader, DyldError> {
    if data.len() < 32 {
        return Err(DyldError::Truncated);
    }
    if &data[0..8] != DYLD_MAGIC_PREFIX {
        return Err(DyldError::BadMagic);
    }
    let mapping_offset = read_le_u32(data, 16)?;
    let mapping_count = read_le_u32(data, 20)?;
    let images_offset = read_le_u32(data, 24)?;
    let images_count = read_le_u32(data, 28)?;

    if mapping_count == 0 || mapping_count > 64 {
        return Err(DyldError::InvalidCount);
    }
    let map_bytes = (mapping_count as usize)
        .checked_mul(DYLD_MAPPING_ENTRY_LEN)
        .ok_or(DyldError::OutOfBounds)?;
    let map_end = (mapping_offset as usize)
        .checked_add(map_bytes)
        .ok_or(DyldError::OutOfBounds)?;
    if map_end > data.len() {
        return Err(DyldError::OutOfBounds);
    }
    let img_bytes = (images_count as usize)
        .checked_mul(32)
        .ok_or(DyldError::OutOfBounds)?;
    let img_end = (images_offset as usize)
        .checked_add(img_bytes)
        .ok_or(DyldError::OutOfBounds)?;
    if img_end > data.len() {
        return Err(DyldError::OutOfBounds);
    }

    Ok(DyldCacheHeader {
        mapping_offset,
        mapping_count,
        images_offset,
        images_count,
    })
}

/// Validates a Darwin commpage layout and guarantees non-overlap with `[user_start, user_end)`.
pub const fn validate_commpage_layout(
    layout: CommpageLayout,
    user_start: u64,
    user_end: u64,
) -> Result<(), DyldError> {
    let expected_base = match layout.arch {
        Arch::X86_64 => X86_64_COMMPAGE_BASE,
        Arch::Arm64 => ARM64_COMMPAGE_BASE,
    };
    if layout.base != expected_base || layout.size != COMMPAGE_SIZE || layout.version == 0 {
        return Err(DyldError::BadCommpage);
    }
    let Some(cp_end) = layout.base.checked_add(layout.size) else {
        return Err(DyldError::OutOfBounds);
    };
    if user_start < cp_end && layout.base < user_end {
        return Err(DyldError::CommpageOverlap);
    }
    Ok(())
}

#[inline]
fn read_le_u32(buf: &[u8], off: usize) -> Result<u32, DyldError> {
    let end = off.checked_add(4).ok_or(DyldError::OutOfBounds)?;
    let s = buf.get(off..end).ok_or(DyldError::Truncated)?;
    Ok(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}
