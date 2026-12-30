// SPDX-FileCopyrightText: Copyright 2026 Tyler Port
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Pure-safe `#![no_std]` (`alloc`) CUDA fatbin container, bounded LZ4/Zstd
//! framing, ELF64 CUBIN / `.nv.info` / `.nv.constant*` parser, and 3-tier
//! kernel artifact router (`DAB-1603`, `M33`).

#![no_std]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

extern crate alloc;

pub mod compress;
pub mod elf64;
pub mod error;
pub mod fatbin;
pub mod router;
mod sync_prim;

#[cfg(kani)]
mod kani_proofs;

#[cfg(all(test, loom))]
mod loom_tests;

pub use compress::{
    CompressionKind, MAX_COMPRESSED_BYTES, MAX_COMPRESSION_RATIO, MAX_DECOMPRESSED_BYTES,
    ZSTD_MAGIC, ZstdFrameInfo, check_decompression_budget, decompress_lz4_block,
    parse_zstd_frame_header,
};
pub use elf64::{
    CUBIN_SM_ARCH_MASK, CubinModule, CubinSection, ELF_CLASS_64, ELF_DATA_LSB, ELF_MAGIC,
    ELF64_HEADER_LEN, ELF64_SHDR_LEN, EM_CUDA, MAX_ELF_SECTIONS, MAX_NV_INFO_RECORDS,
    MAX_SECTION_NAME_LEN, NvInfoFormat, NvInfoRecord, decode_nv_info_format, parse_cubin_elf64,
    parse_nv_info,
};
pub use error::CubinError;
pub use fatbin::{
    FATBIN_ENTRY_MIN_HEADER_LEN, FATBIN_FLAG_64BIT, FATBIN_FLAG_COMPRESSED_LZ4,
    FATBIN_FLAG_COMPRESSED_ZSTD, FATBIN_HEADER_LEN, FATBIN_KIND_ELF, FATBIN_KIND_LTO,
    FATBIN_KIND_PTX, FATBIN_MAGIC, FATBIN_VERSION, FatbinContainer, FatbinEntry, FatbinKind,
    MAX_FATBIN_ENTRIES, parse_fatbin,
};
pub use router::{
    AtomicCubinCacheLatch, CACHE_LATCH_FAULT_BIT, CACHE_NATIVE_SHIFT, CACHE_PTX_SHIFT,
    CACHE_TIER_COUNTER_MASK, CacheLatchSnapshot, RouteTier, RoutingRequest, pack_cache_latch,
    route_kernel_artifact, unpack_cache_latch,
};

#[cfg(test)]
mod tests {
    use super::*;
    use crate::elf64::build_synthetic_cubin;
    use crate::fatbin::build_synthetic_fatbin;

    #[test]
    fn end_to_end_fatbin_cubin_and_router_pipeline() {
        let cubin_bytes = build_synthetic_cubin(89);
        let fb =
            build_synthetic_fatbin(&[(FATBIN_KIND_ELF, 89, FATBIN_FLAG_64BIT, 0, &cubin_bytes)]);
        let container = parse_fatbin(&fb).unwrap();
        assert_eq!(container.entries.len(), 1);
        let raw_cubin = container.entries[0].decode_payload().unwrap();
        let module = parse_cubin_elf64(&raw_cubin).unwrap();
        assert_eq!(module.sm_arch, 89);
        assert_eq!(module.text_kernels[0].0, "vec_add");
        assert_eq!(module.nv_constants[0].0, ".nv.constant0");
        assert_eq!(module.nv_info_records.len(), 2);

        let tier = route_kernel_artifact(RoutingRequest {
            has_native_lib_symbol: false,
            has_compatible_ptx: false,
            has_compatible_cubin: true,
            allow_sass_fallback: true,
        })
        .unwrap();
        assert_eq!(tier, RouteTier::StrippedSass);

        let latch = AtomicCubinCacheLatch::new();
        latch.record_route(tier).unwrap();
        assert_eq!(latch.snapshot().sass_hits, 1);
    }
}
