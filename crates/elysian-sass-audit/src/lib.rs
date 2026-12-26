// SPDX-FileCopyrightText: Copyright 2026 Tyler Port
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Pure-safe `#![no_std]` (`+ alloc`), `#![forbid(unsafe_code)]` Purple-Team
//! security auditor for the Milestone M33 SASS binary translator stack
//! (`DAB-1609`, `DAB-1213`).
//!
//! Zero proprietary vendor blobs, decrypted opcode tables, or C dependencies
//! are included.

#![cfg_attr(not(any(test, loom)), no_std)]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

extern crate alloc;

pub mod container;
pub mod latch;
pub mod pipeline;

#[cfg(kani)]
mod kani_proofs;

#[cfg(all(test, loom))]
mod loom_tests;

pub use container::{
    ELF64_HEADER_LEN, ELF64_SHDR_LEN, FATBIN_ENTRY_MIN_HEADER_LEN, FATBIN_HEADER_LEN,
    MAX_COMPRESSED_BYTES, MAX_COMPRESSION_RATIO, MAX_DECOMPRESSED_BYTES, MAX_ELF_SECTIONS,
    MAX_FATBIN_ENTRIES, MAX_NV_INFO_RECORDS, MAX_SECTION_NAME_LEN, check_compression_bomb_safe,
    check_elf64_shdr_table_safe, check_fatbin_entry_safe, check_nv_info_record_safe,
    check_section_slice_safe,
};
pub use latch::{AtomicM33AuditLatch, pack_m33_latch, unpack_m33_latch};
pub use pipeline::{
    MAX_DECODE_INSTS, MAX_OPT_INSTRS, MAX_STRUCTURED_CFG_DEPTH, NCCL_MAX_ELEMENTS, NCCL_MAX_RANKS,
    SASS_INST_BYTES, check_bda_mem_safe, check_cfg_depth_push_safe, check_nccl_collective_safe,
    check_opcode_known_safe, check_sass_stream_safe, check_workgroup_mem_safe,
};
