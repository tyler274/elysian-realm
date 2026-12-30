// SPDX-FileCopyrightText: Copyright 2026 Tyler Port
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Fail-closed error variants for fatbin, compression, ELF64 CUBIN, and routing.

/// Errors returned by `elysian-cubin-elf` parsers and routers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CubinError {
    /// Input buffer ended before a header, table, or payload completed.
    Truncated,
    /// Fatbin magic or version header did not match expected constants.
    InvalidFatbinHeader,
    /// Fatbin entry count exceeded `MAX_FATBIN_ENTRIES`.
    TooManyFatbinEntries,
    /// Conflicting or malformed compression flags.
    InvalidCompressionFlags,
    /// Declared or decoded size exceeded safety caps or compression-ratio limit.
    CompressionBomb,
    /// Compressed stream was structurally corrupt or referenced an OOB match offset.
    CorruptCompressedData,
    /// Zstd frame header was valid but full Zstd payload decoding is not enabled.
    UnsupportedCompression,
    /// Zstd magic or frame header descriptor was invalid.
    InvalidZstdHeader,
    /// ELF64 header failed magic, class, endianness, or `EM_CUDA` validation.
    InvalidElfHeader,
    /// ELF64 section count exceeded `MAX_ELF_SECTIONS`.
    TooManyElfSections,
    /// Section header, `.shstrtab`, or section body escaped file bounds or overflowed.
    InvalidElfSection,
    /// Section name was not valid UTF-8 or exceeded `MAX_SECTION_NAME_LEN`.
    InvalidSectionName,
    /// `.nv.info` record format was unknown or exceeded `MAX_NV_INFO_RECORDS`.
    InvalidNvInfo,
    /// No compatible native, PTX, or SASS artifact satisfied the routing request.
    NoCompatibleArtifact,
    /// Cache latch is faulted or a per-tier counter reached saturation.
    CacheFaulted,
}
