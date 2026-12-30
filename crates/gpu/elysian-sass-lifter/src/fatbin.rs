//! Bounded NVIDIA fatbin (`0xBA55ED50`) container parser (`CWE-190`/`CWE-787` safe).

/// NVIDIA fatbin container header magic (little-endian).
pub const NV_FATBIN_MAGIC: u32 = 0xBA55_ED50;

/// Fatbin entry kind: PTX text payload.
pub const NV_FATBIN_KIND_PTX: u16 = 1;

/// Fatbin entry kind: ELF/cubin binary payload.
pub const NV_FATBIN_KIND_ELF: u16 = 2;

/// Minimum byte length of a fatbin container header.
pub const FATBIN_HEADER_LEN: usize = 16;

/// Minimum byte length of a fatbin entry header.
pub const FATBIN_ENTRY_HEADER_LEN: usize = 64;

/// Hard upper bound on fatbin entries parsed per container.
pub const MAX_FATBIN_ENTRIES: usize = 256;

/// Fatbin compression flag bits.
pub const FATBIN_COMPRESSED_MASK: u64 = 0x0002 | 0x1000 | 0x2000 | 0x4000 | 0x8000;

/// Parsed metadata slice for a single fatbin entry (zero-copy).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FatbinEntry {
    /// Entry kind (`1` = PTX, `2` = ELF/cubin).
    pub kind: u16,
    /// Target SM architecture number (e.g. `89` for `sm_89`).
    pub arch_sm: u32,
    /// Raw entry flags bitfield.
    pub flags: u64,
    /// `true` if any compression flag is set in `flags`.
    pub is_compressed: bool,
    /// Byte offset of payload within the container buffer.
    pub payload_offset: usize,
    /// Byte length of payload within the container buffer.
    pub payload_len: usize,
}

/// Fail-closed errors returned by the fatbin container parser.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FatbinError {
    /// Input buffer is shorter than the required header.
    Truncated,
    /// Leading magic does not equal [`NV_FATBIN_MAGIC`].
    BadMagic,
    /// Header or payload size overflows or exceeds container bounds.
    OutOfBounds,
    /// Container declares more than [`MAX_FATBIN_ENTRIES`] entries.
    TooManyEntries,
    /// Output slice could not hold all parsed entries.
    OutputBufferTooSmall,
}

#[inline]
fn read_u16_le(bytes: &[u8], off: usize) -> Option<u16> {
    let s = bytes.get(off..off.checked_add(2)?)?;
    Some(u16::from_le_bytes([s[0], s[1]]))
}

#[inline]
fn read_u32_le(bytes: &[u8], off: usize) -> Option<u32> {
    let s = bytes.get(off..off.checked_add(4)?)?;
    Some(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}

#[inline]
fn read_u64_le(bytes: &[u8], off: usize) -> Option<u64> {
    let s = bytes.get(off..off.checked_add(8)?)?;
    Some(u64::from_le_bytes([
        s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7],
    ]))
}

/// Parses an NVIDIA fatbin (`0xBA55ED50`) container into `out`, returning the
/// number of entries written without heap allocation.
pub fn parse_fatbin(bytes: &[u8], out: &mut [FatbinEntry]) -> Result<usize, FatbinError> {
    if bytes.len() < FATBIN_HEADER_LEN {
        return Err(FatbinError::Truncated);
    }
    let magic = read_u32_le(bytes, 0).ok_or(FatbinError::Truncated)?;
    if magic != NV_FATBIN_MAGIC {
        return Err(FatbinError::BadMagic);
    }
    let header_size = read_u16_le(bytes, 6).ok_or(FatbinError::Truncated)? as usize;
    let fat_size_u64 = read_u64_le(bytes, 8).ok_or(FatbinError::Truncated)?;
    if header_size < FATBIN_HEADER_LEN {
        return Err(FatbinError::OutOfBounds);
    }
    let fat_size = usize::try_from(fat_size_u64).map_err(|_| FatbinError::OutOfBounds)?;
    let container_end = header_size
        .checked_add(fat_size)
        .ok_or(FatbinError::OutOfBounds)?;
    if container_end > bytes.len() {
        return Err(FatbinError::OutOfBounds);
    }

    let mut pos = header_size;
    let mut count = 0usize;
    while pos < container_end {
        if count >= MAX_FATBIN_ENTRIES {
            return Err(FatbinError::TooManyEntries);
        }
        let kind = read_u16_le(bytes, pos).ok_or(FatbinError::Truncated)?;
        let entry_hdr_size = read_u32_le(bytes, pos.checked_add(4).ok_or(FatbinError::OutOfBounds)?)
            .ok_or(FatbinError::Truncated)? as usize;
        let payload_len_u64 =
            read_u64_le(bytes, pos.checked_add(8).ok_or(FatbinError::OutOfBounds)?)
                .ok_or(FatbinError::Truncated)?;
        let arch_sm = read_u32_le(bytes, pos.checked_add(28).ok_or(FatbinError::OutOfBounds)?)
            .ok_or(FatbinError::Truncated)?;
        let flags = read_u64_le(bytes, pos.checked_add(32).ok_or(FatbinError::OutOfBounds)?)
            .ok_or(FatbinError::Truncated)?;

        if entry_hdr_size < FATBIN_ENTRY_HEADER_LEN {
            return Err(FatbinError::OutOfBounds);
        }
        let payload_len = usize::try_from(payload_len_u64).map_err(|_| FatbinError::OutOfBounds)?;
        let payload_offset = pos
            .checked_add(entry_hdr_size)
            .ok_or(FatbinError::OutOfBounds)?;
        let next_pos = payload_offset
            .checked_add(payload_len)
            .ok_or(FatbinError::OutOfBounds)?;
        if next_pos > container_end {
            return Err(FatbinError::OutOfBounds);
        }
        if count >= out.len() {
            return Err(FatbinError::OutputBufferTooSmall);
        }

        out[count] = FatbinEntry {
            kind,
            arch_sm,
            flags,
            is_compressed: (flags & FATBIN_COMPRESSED_MASK) != 0,
            payload_offset,
            payload_len,
        };
        count += 1;
        pos = next_pos;
    }

    Ok(count)
}

/// Returns the zero-copy payload slice for a validated [`FatbinEntry`].
pub fn entry_payload<'a>(bytes: &'a [u8], entry: &FatbinEntry) -> Option<&'a [u8]> {
    let end = entry.payload_offset.checked_add(entry.payload_len)?;
    bytes.get(entry.payload_offset..end)
}
