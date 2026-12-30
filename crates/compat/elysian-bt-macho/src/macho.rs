//! Bounds-checked Mach-O 64 and Universal `FAT_MAGIC` / `FAT_MAGIC_64` slice parser.

/// Mach-O 64-bit little-endian magic (`MH_MAGIC_64`).
pub const MH_MAGIC_64: u32 = 0xFEED_FACF;
/// Universal binary 32-bit big-endian magic (`FAT_MAGIC`).
pub const FAT_MAGIC: u32 = 0xCAFE_BABE;
/// Universal binary 64-bit big-endian magic (`FAT_MAGIC_64`).
pub const FAT_MAGIC_64: u32 = 0xCAFE_BABF;

/// Mach-O `cputype` for `x86_64`.
pub const CPU_TYPE_X86_64: u32 = 0x0100_0007;
/// Mach-O `cputype` for `arm64`.
pub const CPU_TYPE_ARM64: u32 = 0x0100_000C;

/// Load command: `LC_LOAD_DYLIB`.
pub const LC_LOAD_DYLIB: u32 = 0x0000_000C;
/// Load command: `LC_SEGMENT_64`.
pub const LC_SEGMENT_64: u32 = 0x0000_0019;
/// Load command: `LC_CODE_SIGNATURE`.
pub const LC_CODE_SIGNATURE: u32 = 0x0000_001D;
/// Load command: `LC_MAIN` (`LC_REQ_DYLD | 0x28`).
pub const LC_MAIN: u32 = 0x8000_0028;

/// Maximum number of Universal FAT slices decoded into a fixed array.
pub const MAX_FAT_SLICES: usize = 8;
/// Size of `mach_header_64` in bytes.
pub const MACH_HEADER_64_LEN: usize = 32;

/// Errors returned by the Mach-O and Universal FAT parser.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MachoError {
    /// Input buffer is too short for the requested header or command table.
    Truncated,
    /// Magic bytes did not match Mach-O 64 or Universal FAT.
    BadMagic,
    /// Slice or segment offset+size overflowed or exceeded input length.
    OutOfBounds,
    /// Two Universal FAT slices overlap on disk.
    SliceOverlap,
    /// More Universal FAT slices than [`MAX_FAT_SLICES`].
    TooManySlices,
    /// Requested CPU architecture was not present in the Universal binary.
    ArchNotFound,
    /// Load command had `cmdsize < 8` or exceeded `sizeofcmds`.
    BadLoadCommand,
    /// Command count mismatch against `sizeofcmds`.
    CommandCountMismatch,
}

/// Validated Universal binary slice descriptor.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FatSlice {
    /// Target CPU type (`CPU_TYPE_X86_64` or `CPU_TYPE_ARM64`).
    pub cputype: u32,
    /// Target CPU subtype.
    pub cpusubtype: u32,
    /// Byte offset inside the container file.
    pub offset: u64,
    /// Slice byte length.
    pub size: u64,
    /// Log2 alignment exponent.
    pub align: u32,
}

impl FatSlice {
    /// Returns `true` if `self` and `other` overlap (half-open intervals).
    #[inline]
    #[must_use]
    pub const fn overlaps(self, other: Self) -> bool {
        let Some(end_a) = self.offset.checked_add(self.size) else {
            return true;
        };
        let Some(end_b) = other.offset.checked_add(other.size) else {
            return true;
        };
        self.offset < end_b && other.offset < end_a
    }
}

/// Parsed `mach_header_64`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MachHeader64 {
    /// CPU type.
    pub cputype: u32,
    /// CPU subtype.
    pub cpusubtype: u32,
    /// File type (`MH_EXECUTE`, `MH_DYLIB`, etc.).
    pub filetype: u32,
    /// Number of load commands.
    pub ncmds: u32,
    /// Total byte size of the load command table immediately after the header.
    pub sizeofcmds: u32,
    /// Header flags.
    pub flags: u32,
}

/// Summary of an `LC_SEGMENT_64` load command.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Segment64Summary {
    /// Virtual memory start address.
    pub vmaddr: u64,
    /// Virtual memory size.
    pub vmsize: u64,
    /// File offset.
    pub fileoff: u64,
    /// File byte size.
    pub filesize: u64,
    /// Initial protection bits.
    pub initprot: u32,
}

/// Summary emitted by [`validate_load_commands`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct LoadCommandSummary {
    /// Total load commands parsed.
    pub total_cmds: u32,
    /// Count of `LC_SEGMENT_64` commands.
    pub segments: u32,
    /// Count of `LC_LOAD_DYLIB` commands.
    pub dylibs: u32,
    /// Optional `LC_MAIN` entry offset.
    pub entry_offset: Option<u64>,
    /// Whether `LC_CODE_SIGNATURE` was observed.
    pub has_code_signature: bool,
}

/// Parses Universal `FAT_MAGIC` or `FAT_MAGIC_64` slices and verifies that all
/// slices lie within `data` and are pairwise non-overlapping.
pub fn parse_fat_slices(data: &[u8]) -> Result<([FatSlice; MAX_FAT_SLICES], usize), MachoError> {
    let magic = read_be_u32(data, 0)?;
    let nfat = usize::try_from(read_be_u32(data, 4)?).map_err(|_| MachoError::OutOfBounds)?;
    if nfat > MAX_FAT_SLICES {
        return Err(MachoError::TooManySlices);
    }
    let is_64 = match magic {
        FAT_MAGIC => false,
        FAT_MAGIC_64 => true,
        _ => return Err(MachoError::BadMagic),
    };
    let entry_len = if is_64 { 32usize } else { 20usize };
    let empty = FatSlice {
        cputype: 0,
        cpusubtype: 0,
        offset: 0,
        size: 0,
        align: 0,
    };
    let mut slices = [empty; MAX_FAT_SLICES];
    let file_len = data.len() as u64;

    for (i, slot) in slices.iter_mut().enumerate().take(nfat) {
        let base = 8usize
            .checked_add(i.checked_mul(entry_len).ok_or(MachoError::OutOfBounds)?)
            .ok_or(MachoError::OutOfBounds)?;
        let cputype = read_be_u32(data, base)?;
        let cpusubtype = read_be_u32(data, base + 4)?;
        let (offset, size, align) = if is_64 {
            (
                read_be_u64(data, base + 8)?,
                read_be_u64(data, base + 16)?,
                read_be_u32(data, base + 24)?,
            )
        } else {
            (
                u64::from(read_be_u32(data, base + 8)?),
                u64::from(read_be_u32(data, base + 12)?),
                read_be_u32(data, base + 16)?,
            )
        };
        let end = offset.checked_add(size).ok_or(MachoError::OutOfBounds)?;
        if size == 0 || end > file_len {
            return Err(MachoError::OutOfBounds);
        }
        *slot = FatSlice {
            cputype,
            cpusubtype,
            offset,
            size,
            align,
        };
    }

    for i in 0..nfat {
        for j in (i + 1)..nfat {
            if slices[i].overlaps(slices[j]) {
                return Err(MachoError::SliceOverlap);
            }
        }
    }
    Ok((slices, nfat))
}

/// Selects the byte subslice for `target_cputype` from a Universal FAT container.
pub fn select_fat_slice(data: &[u8], target_cputype: u32) -> Result<&[u8], MachoError> {
    let (slices, count) = parse_fat_slices(data)?;
    for s in slices.iter().take(count) {
        if s.cputype == target_cputype {
            let start = usize::try_from(s.offset).map_err(|_| MachoError::OutOfBounds)?;
            let len = usize::try_from(s.size).map_err(|_| MachoError::OutOfBounds)?;
            let end = start.checked_add(len).ok_or(MachoError::OutOfBounds)?;
            return data.get(start..end).ok_or(MachoError::OutOfBounds);
        }
    }
    Err(MachoError::ArchNotFound)
}

/// Parses a little-endian `mach_header_64` and validates command-table bounds.
pub fn parse_mach_header_64(data: &[u8]) -> Result<MachHeader64, MachoError> {
    if data.len() < MACH_HEADER_64_LEN {
        return Err(MachoError::Truncated);
    }
    let magic = read_le_u32(data, 0)?;
    if magic != MH_MAGIC_64 {
        return Err(MachoError::BadMagic);
    }
    let cputype = read_le_u32(data, 4)?;
    let cpusubtype = read_le_u32(data, 8)?;
    let filetype = read_le_u32(data, 12)?;
    let ncmds = read_le_u32(data, 16)?;
    let sizeofcmds = read_le_u32(data, 20)?;
    let flags = read_le_u32(data, 24)?;

    let table_end = MACH_HEADER_64_LEN
        .checked_add(usize::try_from(sizeofcmds).map_err(|_| MachoError::OutOfBounds)?)
        .ok_or(MachoError::OutOfBounds)?;
    if table_end > data.len() {
        return Err(MachoError::OutOfBounds);
    }

    Ok(MachHeader64 {
        cputype,
        cpusubtype,
        filetype,
        ncmds,
        sizeofcmds,
        flags,
    })
}

/// Iterates and bounds-checks every load command in a Mach-O 64 image.
pub fn validate_load_commands(data: &[u8]) -> Result<LoadCommandSummary, MachoError> {
    let hdr = parse_mach_header_64(data)?;
    let table_end = MACH_HEADER_64_LEN + hdr.sizeofcmds as usize;
    let mut pos = MACH_HEADER_64_LEN;
    let mut summary = LoadCommandSummary::default();

    for _ in 0..hdr.ncmds {
        if pos.checked_add(8).is_none_or(|e| e > table_end) {
            return Err(MachoError::BadLoadCommand);
        }
        let cmd = read_le_u32(data, pos)?;
        let cmdsize = read_le_u32(data, pos + 4)? as usize;
        if cmdsize < 8 {
            return Err(MachoError::BadLoadCommand);
        }
        let cmd_end = pos.checked_add(cmdsize).ok_or(MachoError::OutOfBounds)?;
        if cmd_end > table_end {
            return Err(MachoError::BadLoadCommand);
        }

        match cmd {
            LC_SEGMENT_64 => {
                if cmdsize < 72 {
                    return Err(MachoError::BadLoadCommand);
                }
                let seg = Segment64Summary {
                    vmaddr: read_le_u64(data, pos + 24)?,
                    vmsize: read_le_u64(data, pos + 32)?,
                    fileoff: read_le_u64(data, pos + 40)?,
                    filesize: read_le_u64(data, pos + 48)?,
                    initprot: read_le_u32(data, pos + 60)?,
                };
                let _ = seg
                    .vmaddr
                    .checked_add(seg.vmsize)
                    .ok_or(MachoError::OutOfBounds)?;
                let fend = seg
                    .fileoff
                    .checked_add(seg.filesize)
                    .ok_or(MachoError::OutOfBounds)?;
                if fend > data.len() as u64 {
                    return Err(MachoError::OutOfBounds);
                }
                let _ = seg.initprot;
                summary.segments = summary.segments.saturating_add(1);
            }
            LC_MAIN => {
                if cmdsize < 24 {
                    return Err(MachoError::BadLoadCommand);
                }
                summary.entry_offset = Some(read_le_u64(data, pos + 8)?);
            }
            LC_LOAD_DYLIB => {
                summary.dylibs = summary.dylibs.saturating_add(1);
            }
            LC_CODE_SIGNATURE => {
                summary.has_code_signature = true;
            }
            _ => {}
        }

        summary.total_cmds = summary.total_cmds.saturating_add(1);
        pos = cmd_end;
    }

    if summary.total_cmds != hdr.ncmds {
        return Err(MachoError::CommandCountMismatch);
    }
    Ok(summary)
}

#[inline]
fn read_be_u32(buf: &[u8], off: usize) -> Result<u32, MachoError> {
    let end = off.checked_add(4).ok_or(MachoError::OutOfBounds)?;
    let s = buf.get(off..end).ok_or(MachoError::Truncated)?;
    Ok(u32::from_be_bytes([s[0], s[1], s[2], s[3]]))
}

#[inline]
fn read_be_u64(buf: &[u8], off: usize) -> Result<u64, MachoError> {
    let end = off.checked_add(8).ok_or(MachoError::OutOfBounds)?;
    let s = buf.get(off..end).ok_or(MachoError::Truncated)?;
    Ok(u64::from_be_bytes([
        s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7],
    ]))
}

#[inline]
fn read_le_u32(buf: &[u8], off: usize) -> Result<u32, MachoError> {
    let end = off.checked_add(4).ok_or(MachoError::OutOfBounds)?;
    let s = buf.get(off..end).ok_or(MachoError::Truncated)?;
    Ok(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}

#[inline]
fn read_le_u64(buf: &[u8], off: usize) -> Result<u64, MachoError> {
    let end = off.checked_add(8).ok_or(MachoError::OutOfBounds)?;
    let s = buf.get(off..end).ok_or(MachoError::Truncated)?;
    Ok(u64::from_le_bytes([
        s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7],
    ]))
}
