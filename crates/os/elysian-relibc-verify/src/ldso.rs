//! ELF `ld_so` dynamic relocation, `RPATH`, `PT_GNU_RELRO`, and
//! symbol-versioning validation models.

/// Base virtual memory page granularity (4 KiB).
pub const PAGE_SIZE_4K: u64 = 4096;

/// Maximum permitted `RPATH` / `RUNPATH` entry length in bytes.
pub const MAX_RPATH_LEN: usize = 256;

/// Maximum symbol-version table entries scanned during lookup.
pub const MAX_SYMVER_ENTRIES: usize = 1024;

/// Validation errors returned by `ld_so` checks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LdsoError {
    /// Relocation target offset exceeded or overflowed the mapped image.
    RelocOutOfBounds,
    /// Relocation target address violated required natural alignment.
    RelocUnaligned,
    /// Relocation referenced an out-of-bounds symbol index.
    SymbolIndexOutOfBounds,
    /// `RPATH` entry was empty, oversized, relative without `$ORIGIN`, or escaped via `..`.
    UnsafeRpath,
    /// `PT_GNU_RELRO` segment was empty, overflowed, unaligned, or executable (W^X violation).
    InvalidRelro,
    /// Symbol version lookup index exceeded table bounds or mismatched required hash/name.
    VersionMismatch,
}

/// Dynamic relocation entry kinds checked by `ld_so`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RelocKind {
    /// 64-bit pointer-width relocation (requires 8-byte alignment, 8-byte write).
    Abs64,
    /// 64-bit relative base relocation (requires 8-byte alignment, 8-byte write).
    Relative,
    /// 32-bit relocation (requires 4-byte alignment, 4-byte write).
    Abs32,
}

impl RelocKind {
    /// Write width in bytes for this relocation kind.
    #[must_use]
    pub const fn width(self) -> u64 {
        match self {
            Self::Abs64 | Self::Relative => 8,
            Self::Abs32 => 4,
        }
    }
}

/// Descriptor for a single dynamic relocation record.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RelocEntry {
    /// Byte offset inside the mapped ELF image.
    pub offset: u64,
    /// Relocation kind determining width and alignment.
    pub kind: RelocKind,
    /// Symbol table index referenced by this relocation (ignored for `Relative`).
    pub sym_index: u32,
}

/// Validates relocation bounds, natural alignment, and symbol index safety.
pub const fn validate_relocation(
    reloc: RelocEntry,
    mapped_len: u64,
    sym_count: u32,
) -> Result<u64, LdsoError> {
    let w = reloc.kind.width();
    if reloc.offset & (w - 1) != 0 {
        return Err(LdsoError::RelocUnaligned);
    }
    let Some(end) = reloc.offset.checked_add(w) else {
        return Err(LdsoError::RelocOutOfBounds);
    };
    if end > mapped_len {
        return Err(LdsoError::RelocOutOfBounds);
    }
    if !matches!(reloc.kind, RelocKind::Relative) && reloc.sym_index >= sym_count {
        return Err(LdsoError::SymbolIndexOutOfBounds);
    }
    Ok(end)
}

/// Validates a single `DT_RPATH` / `DT_RUNPATH` entry against traversal, NULs,
/// empty strings, and untrusted relative paths.
///
/// Only absolute paths or `$ORIGIN`-rooted paths without `..` segments are accepted.
pub fn sanitize_rpath_entry(entry: &[u8]) -> Result<(), LdsoError> {
    if entry.is_empty() || entry.len() > MAX_RPATH_LEN {
        return Err(LdsoError::UnsafeRpath);
    }
    if entry.contains(&0) || entry.contains(&b':') || entry.contains(&b'\\') {
        return Err(LdsoError::UnsafeRpath);
    }
    if entry.iter().any(|&b| b < 0x20 || b == 0x7f) {
        return Err(LdsoError::UnsafeRpath);
    }
    let tail = if let Some(rest) = entry.strip_prefix(b"$ORIGIN/") {
        rest
    } else if entry == b"$ORIGIN" {
        return Ok(());
    } else if let Some(rest) = entry.strip_prefix(b"/") {
        rest
    } else {
        return Err(LdsoError::UnsafeRpath);
    };

    if !tail.is_empty() {
        for seg in tail.split(|&b| b == b'/') {
            if seg.is_empty() || seg == b".." || seg == b"." {
                return Err(LdsoError::UnsafeRpath);
            }
        }
    }
    Ok(())
}

/// ELF `PT_LOAD` segment permission flag: executable.
pub const PF_X: u32 = 1;
/// ELF `PT_LOAD` segment permission flag: writable.
pub const PF_W: u32 = 2;
/// ELF `PT_LOAD` segment permission flag: readable.
pub const PF_R: u32 = 4;

/// Metadata for a single `PT_LOAD` segment checked during `ld_so` + `ElyLD` PIE load.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LoadSegmentMeta {
    /// Start virtual offset relative to load bias.
    pub vaddr: u64,
    /// Segment memory size in bytes (`> 0`).
    pub memsz: u64,
    /// Segment `PF_*` flags (`PF_X`, `PF_W`, `PF_R`).
    pub flags: u32,
}

/// Validates `PT_LOAD` W^X invariants, overflow-free bounds, and that any
/// `PT_GNU_RELRO` segment is non-executable and contained within a loaded segment.
pub fn validate_elyld_pie_relro_wx(
    loads: &[LoadSegmentMeta],
    relro: Option<RelroSegment>,
    image_size: u64,
) -> Result<(), LdsoError> {
    for seg in loads {
        if seg.memsz == 0 {
            return Err(LdsoError::InvalidRelro);
        }
        if (seg.flags & (PF_W | PF_X)) == (PF_W | PF_X) {
            return Err(LdsoError::InvalidRelro);
        }
        let Some(end) = seg.vaddr.checked_add(seg.memsz) else {
            return Err(LdsoError::InvalidRelro);
        };
        if end > image_size {
            return Err(LdsoError::InvalidRelro);
        }
    }
    if let Some(r) = relro {
        let (r_start, r_end) = check_relro_protection(r, image_size)?;
        let raw_end = r
            .vaddr
            .checked_add(r.memsz)
            .ok_or(LdsoError::InvalidRelro)?;
        let mut contained = false;
        for seg in loads {
            if let Some(s_end) = seg.vaddr.checked_add(seg.memsz)
                && (seg.flags & PF_X) == 0
                && r.vaddr >= seg.vaddr
                && raw_end <= s_end
            {
                contained = true;
                break;
            }
        }
        if !contained || r_end <= r_start {
            return Err(LdsoError::InvalidRelro);
        }
    }
    Ok(())
}

/// Descriptor for a `PT_GNU_RELRO` protection interval.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RelroSegment {
    /// Start virtual offset relative to load bias.
    pub vaddr: u64,
    /// Byte length of the RELRO region.
    pub memsz: u64,
    /// Whether the underlying `PT_LOAD` segment permits execution (`PF_X`).
    pub executable: bool,
}

/// Verifies a `PT_GNU_RELRO` segment is non-empty, overflow-free, within the
/// image span, non-executable (W^X), and returns the page-aligned `[start, end)`
/// interval to transition to read-only.
pub const fn check_relro_protection(
    seg: RelroSegment,
    image_size: u64,
) -> Result<(u64, u64), LdsoError> {
    if seg.memsz == 0 || seg.executable {
        return Err(LdsoError::InvalidRelro);
    }
    let Some(raw_end) = seg.vaddr.checked_add(seg.memsz) else {
        return Err(LdsoError::InvalidRelro);
    };
    if raw_end > image_size {
        return Err(LdsoError::InvalidRelro);
    }
    let page_mask = PAGE_SIZE_4K - 1;
    let start = seg.vaddr & !page_mask;
    let rem = raw_end & page_mask;
    let end = if rem == 0 {
        raw_end
    } else {
        match raw_end.checked_add(PAGE_SIZE_4K - rem) {
            Some(e) => e,
            None => return Err(LdsoError::InvalidRelro),
        }
    };
    if end > image_size || end <= start {
        return Err(LdsoError::InvalidRelro);
    }
    Ok((start, end))
}

/// Bounded ELF symbol-version record (`verdef` / `verneed` entry model).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SymbolVersion {
    /// 15-bit version index (bit 15 is hidden-version flag in ELF ABI).
    pub index: u16,
    /// ELF version name hash.
    pub hash: u32,
    /// Whether the version is marked hidden (`VERSYM_HIDDEN`).
    pub hidden: bool,
}

/// Matches a required symbol version against a bounded provider version table.
///
/// Rejects tables exceeding [`MAX_SYMVER_ENTRIES`], mismatched hashes, hidden
/// non-exact matches, and reserved version indices `0` (local) / `1` (global)
/// when a named version (`>= 2`) is requested.
pub fn match_symbol_version(
    required_index: u16,
    required_hash: u32,
    providers: &[SymbolVersion],
) -> Result<u16, LdsoError> {
    if providers.len() > MAX_SYMVER_ENTRIES {
        return Err(LdsoError::VersionMismatch);
    }
    let req_idx = required_index & 0x7FFF;
    if req_idx < 2 {
        return Err(LdsoError::VersionMismatch);
    }
    for prov in providers {
        let prov_idx = prov.index & 0x7FFF;
        if prov_idx == req_idx && prov.hash == required_hash && !prov.hidden {
            return Ok(prov_idx);
        }
    }
    Err(LdsoError::VersionMismatch)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn relocation_validation_enforces_alignment_bounds_and_sym_index() {
        let ok = RelocEntry {
            offset: 16,
            kind: RelocKind::Abs64,
            sym_index: 2,
        };
        assert_eq!(validate_relocation(ok, 64, 4), Ok(24));
        assert_eq!(
            validate_relocation(
                RelocEntry {
                    offset: 12,
                    kind: RelocKind::Abs64,
                    sym_index: 0,
                },
                64,
                4
            ),
            Err(LdsoError::RelocUnaligned)
        );
        assert_eq!(
            validate_relocation(
                RelocEntry {
                    offset: u64::MAX - 7,
                    kind: RelocKind::Abs64,
                    sym_index: 0,
                },
                u64::MAX,
                4
            ),
            Err(LdsoError::RelocOutOfBounds)
        );
        assert_eq!(
            validate_relocation(
                RelocEntry {
                    offset: 8,
                    kind: RelocKind::Abs32,
                    sym_index: 4,
                },
                64,
                4
            ),
            Err(LdsoError::SymbolIndexOutOfBounds)
        );
        assert_eq!(
            validate_relocation(
                RelocEntry {
                    offset: 8,
                    kind: RelocKind::Relative,
                    sym_index: 99,
                },
                64,
                0
            ),
            Ok(16)
        );
    }

    #[test]
    fn rpath_sanitizer_blocks_traversal_and_relative_paths() {
        assert_eq!(sanitize_rpath_entry(b"/nix/store/abc/lib"), Ok(()));
        assert_eq!(
            sanitize_rpath_entry(b"$ORIGIN/../lib"),
            Err(LdsoError::UnsafeRpath)
        );
        assert_eq!(sanitize_rpath_entry(b"$ORIGIN/lib"), Ok(()));
        assert_eq!(sanitize_rpath_entry(b"$ORIGIN"), Ok(()));
        assert_eq!(
            sanitize_rpath_entry(b"relative/lib"),
            Err(LdsoError::UnsafeRpath)
        );
        assert_eq!(
            sanitize_rpath_entry(b"/lib/./x"),
            Err(LdsoError::UnsafeRpath)
        );
        assert_eq!(
            sanitize_rpath_entry(b"/lib/a:b"),
            Err(LdsoError::UnsafeRpath)
        );
        assert_eq!(
            sanitize_rpath_entry(b"/lib/a\0b"),
            Err(LdsoError::UnsafeRpath)
        );
        assert_eq!(sanitize_rpath_entry(b""), Err(LdsoError::UnsafeRpath));
        assert_eq!(sanitize_rpath_entry(b"//lib"), Err(LdsoError::UnsafeRpath));
        assert_eq!(
            sanitize_rpath_entry(b"/lib//sub"),
            Err(LdsoError::UnsafeRpath)
        );
        assert_eq!(
            sanitize_rpath_entry(b"/lib/\nfoo"),
            Err(LdsoError::UnsafeRpath)
        );
        assert_eq!(sanitize_rpath_entry(b"/lib/"), Err(LdsoError::UnsafeRpath));
    }

    #[test]
    fn elyld_pie_relro_wx_blocks_wx_and_uncontained_relro() {
        let loads = [
            LoadSegmentMeta {
                vaddr: 0x0,
                memsz: 0x1000,
                flags: PF_R | PF_X,
            },
            LoadSegmentMeta {
                vaddr: 0x1000,
                memsz: 0x2000,
                flags: PF_R | PF_W,
            },
        ];
        let relro_ok = RelroSegment {
            vaddr: 0x1000,
            memsz: 0x400,
            executable: false,
        };
        assert_eq!(
            validate_elyld_pie_relro_wx(&loads, Some(relro_ok), 0x4000),
            Ok(())
        );
        let wx_load = [LoadSegmentMeta {
            vaddr: 0x0,
            memsz: 0x1000,
            flags: PF_R | PF_W | PF_X,
        }];
        assert_eq!(
            validate_elyld_pie_relro_wx(&wx_load, None, 0x4000),
            Err(LdsoError::InvalidRelro)
        );
        let relro_in_exec = RelroSegment {
            vaddr: 0x0,
            memsz: 0x400,
            executable: false,
        };
        assert_eq!(
            validate_elyld_pie_relro_wx(&loads, Some(relro_in_exec), 0x4000),
            Err(LdsoError::InvalidRelro)
        );
    }

    #[test]
    fn relro_protection_enforces_wx_and_page_alignment() {
        assert_eq!(
            check_relro_protection(
                RelroSegment {
                    vaddr: 0x1000,
                    memsz: 0x250,
                    executable: false,
                },
                0x4000
            ),
            Ok((0x1000, 0x2000))
        );
        assert_eq!(
            check_relro_protection(
                RelroSegment {
                    vaddr: 0x1000,
                    memsz: 0x1000,
                    executable: true,
                },
                0x4000
            ),
            Err(LdsoError::InvalidRelro)
        );
        assert_eq!(
            check_relro_protection(
                RelroSegment {
                    vaddr: 0x3F00,
                    memsz: 0x200,
                    executable: false,
                },
                0x4000
            ),
            Err(LdsoError::InvalidRelro)
        );
    }

    #[test]
    fn symbol_version_matcher_checks_index_hash_and_hidden() {
        let table = [
            SymbolVersion {
                index: 2,
                hash: 0x1234,
                hidden: false,
            },
            SymbolVersion {
                index: 3,
                hash: 0x5678,
                hidden: true,
            },
        ];
        assert_eq!(match_symbol_version(2, 0x1234, &table), Ok(2));
        assert_eq!(
            match_symbol_version(2, 0x9999, &table),
            Err(LdsoError::VersionMismatch)
        );
        assert_eq!(
            match_symbol_version(3, 0x5678, &table),
            Err(LdsoError::VersionMismatch)
        );
        assert_eq!(
            match_symbol_version(1, 0x1234, &table),
            Err(LdsoError::VersionMismatch)
        );
    }
}
