// SPDX-FileCopyrightText: Copyright 2026 Tyler Port
// SPDX-License-Identifier: MIT OR Apache-2.0

//! ELF64 CUBIN, fatbin container, `.nv.info` TLV, constant-bank, and
//! LZ4/Zstd compression-bomb security audit checks (`DAB-1609`, `DAB-1213`).

/// Maximum compressed payload bytes accepted (`elysian-cubin-elf`, 4 MiB).
pub const MAX_COMPRESSED_BYTES: usize = 4_194_304;
/// Maximum decompressed payload bytes accepted (`elysian-cubin-elf`, 16 MiB).
pub const MAX_DECOMPRESSED_BYTES: usize = 16_777_216;
/// Maximum compression expansion ratio accepted (`elysian-cubin-elf`).
pub const MAX_COMPRESSION_RATIO: usize = 64;
/// Fixed minimum ELF64 file header length (`elysian-cubin-elf`).
pub const ELF64_HEADER_LEN: usize = 64;
/// Fixed minimum ELF64 section header length (`elysian-cubin-elf`).
pub const ELF64_SHDR_LEN: usize = 64;
/// Maximum ELF64 section headers accepted (`elysian-cubin-elf`).
pub const MAX_ELF_SECTIONS: usize = 1_024;
/// Maximum NUL-terminated section name length (`elysian-cubin-elf`).
pub const MAX_SECTION_NAME_LEN: usize = 256;
/// Maximum `.nv.info` EIATTR TLV records accepted (`elysian-cubin-elf`).
pub const MAX_NV_INFO_RECORDS: usize = 4_096;
/// Fixed fatbin container header length (`elysian-cubin-elf`).
pub const FATBIN_HEADER_LEN: usize = 16;
/// Minimum fatbin entry header length (`elysian-cubin-elf`).
pub const FATBIN_ENTRY_MIN_HEADER_LEN: usize = 64;
/// Maximum entries accepted inside a single fatbin (`elysian-cubin-elf`).
pub const MAX_FATBIN_ENTRIES: usize = 128;

/// Overflow-safe compression-bomb budget check matching `elysian-cubin-elf`.
#[inline]
#[must_use]
pub const fn check_compression_bomb_safe(
    compressed_len: usize,
    declared_uncompressed: usize,
) -> bool {
    if compressed_len == 0 || compressed_len > MAX_COMPRESSED_BYTES {
        return false;
    }
    if declared_uncompressed > MAX_DECOMPRESSED_BYTES {
        return false;
    }
    let ratio_cap = match compressed_len.checked_mul(MAX_COMPRESSION_RATIO) {
        Some(v) if v < MAX_DECOMPRESSED_BYTES => v,
        _ => MAX_DECOMPRESSED_BYTES,
    };
    declared_uncompressed <= ratio_cap
}

/// Overflow-safe ELF64 section header table bounds check.
#[inline]
#[must_use]
pub const fn check_elf64_shdr_table_safe(
    file_len: usize,
    e_ehsize: usize,
    e_shentsize: usize,
    e_shnum: usize,
    e_shoff: usize,
    e_shstrndx: usize,
) -> bool {
    if file_len < ELF64_HEADER_LEN || e_ehsize < ELF64_HEADER_LEN || e_shentsize < ELF64_SHDR_LEN {
        return false;
    }
    if e_shnum > MAX_ELF_SECTIONS {
        return false;
    }
    if e_shnum == 0 {
        return true;
    }
    if e_shstrndx >= e_shnum {
        return false;
    }
    let Some(table_len) = e_shnum.checked_mul(e_shentsize) else {
        return false;
    };
    let Some(table_end) = e_shoff.checked_add(table_len) else {
        return false;
    };
    table_end <= file_len
}

/// Overflow-safe borrowed section / constant-bank slice bounds check.
#[inline]
#[must_use]
pub const fn check_section_slice_safe(file_len: usize, offset: usize, size: usize) -> bool {
    let Some(end) = offset.checked_add(size) else {
        return false;
    };
    end <= file_len
}

/// Bounds check for a single `.nv.info` EIATTR TLV record (4-byte header + payload).
#[inline]
#[must_use]
pub const fn check_nv_info_record_safe(
    existing_records: usize,
    remaining_bytes: usize,
    fmt_raw: u8,
    sval_len: u16,
) -> bool {
    if existing_records >= MAX_NV_INFO_RECORDS || remaining_bytes < 4 {
        return false;
    }
    match fmt_raw {
        1..=3 => true,
        4 => {
            let Some(need) = 4usize.checked_add(sval_len as usize) else {
                return false;
            };
            need <= remaining_bytes
        }
        _ => false,
    }
}

/// Bounds check for a fatbin entry header and payload inside a container slice.
#[inline]
#[must_use]
pub const fn check_fatbin_entry_safe(
    existing_entries: usize,
    container_rem: usize,
    entry_hdr_len: usize,
    padded_payload_len: usize,
    compressed_size: usize,
    is_compressed: bool,
    uncompressed_size: usize,
) -> bool {
    if existing_entries >= MAX_FATBIN_ENTRIES {
        return false;
    }
    if entry_hdr_len < FATBIN_ENTRY_MIN_HEADER_LEN || entry_hdr_len > container_rem {
        return false;
    }
    let Some(entry_total) = entry_hdr_len.checked_add(padded_payload_len) else {
        return false;
    };
    if entry_total > container_rem {
        return false;
    }
    if is_compressed {
        if compressed_size == 0 || compressed_size > padded_payload_len {
            return false;
        }
        return check_compression_bomb_safe(compressed_size, uncompressed_size);
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_compression_bombs_and_truncation() {
        assert!(check_compression_bomb_safe(64, 4096));
        assert!(!check_compression_bomb_safe(0, 16));
        assert!(!check_compression_bomb_safe(
            64,
            64 * MAX_COMPRESSION_RATIO + 1
        ));
        assert!(!check_compression_bomb_safe(MAX_COMPRESSED_BYTES + 1, 1));
        assert!(!check_compression_bomb_safe(
            MAX_COMPRESSED_BYTES,
            MAX_DECOMPRESSED_BYTES + 1
        ));

        assert!(check_elf64_shdr_table_safe(192, 64, 64, 2, 64, 1));
        assert!(!check_elf64_shdr_table_safe(128, 64, 64, 2, 64, 1));
        assert!(!check_elf64_shdr_table_safe(
            1024,
            64,
            64,
            MAX_ELF_SECTIONS + 1,
            64,
            0
        ));
        assert!(!check_elf64_shdr_table_safe(
            1024,
            64,
            64,
            2,
            usize::MAX - 8,
            0
        ));
        assert!(!check_elf64_shdr_table_safe(1024, 64, 64, 2, 64, 2));

        assert!(!check_section_slice_safe(100, usize::MAX - 2, 8));
        assert!(check_section_slice_safe(100, 32, 68));

        assert!(check_nv_info_record_safe(0, 12, 4, 8));
        assert!(!check_nv_info_record_safe(0, 11, 4, 8));
        assert!(!check_nv_info_record_safe(MAX_NV_INFO_RECORDS, 12, 1, 0));
        assert!(!check_nv_info_record_safe(0, 12, 9, 0));

        assert!(check_fatbin_entry_safe(0, 128, 64, 64, 16, true, 128));
        assert!(!check_fatbin_entry_safe(0, 128, 64, 64, 0, true, 128));
        assert!(!check_fatbin_entry_safe(0, 128, 64, 64, 80, true, 128));
        assert!(!check_fatbin_entry_safe(0, 128, 64, 64, 8, true, 1024));
        assert!(!check_fatbin_entry_safe(
            MAX_FATBIN_ENTRIES,
            128,
            64,
            64,
            0,
            false,
            0
        ));
    }
}
