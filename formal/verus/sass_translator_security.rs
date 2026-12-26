// SPDX-FileCopyrightText: Copyright 2026 Tyler Port
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Standalone Verus security model for the M33 SASS binary translator audit
//! (`DAB-1609`, `DAB-1213`). Zero escapes (`assume`/`admit`/`external_body`).

use vstd::prelude::*;

verus! {

pub spec const MAX_COMPRESSED_BYTES: nat = 4194304;
pub spec const MAX_DECOMPRESSED_BYTES: nat = 16777216;
pub spec const MAX_COMPRESSION_RATIO: nat = 64;
pub spec const ELF64_HEADER_LEN: nat = 64;
pub spec const ELF64_SHDR_LEN: nat = 64;
pub spec const MAX_ELF_SECTIONS: nat = 1024;
pub spec const MAX_NV_INFO_RECORDS: nat = 4096;
pub spec const MAX_FATBIN_ENTRIES: nat = 128;
pub spec const SASS_INST_BYTES: nat = 16;
pub spec const MAX_DECODE_INSTS: nat = 65536;
pub spec const MAX_STRUCTURED_CFG_DEPTH: nat = 64;
pub spec const MAX_OPT_INSTRS: nat = 16384;
pub spec const NCCL_MAX_RANKS: nat = 64;
pub spec const NCCL_MAX_ELEMENTS: nat = 1048576;

pub open spec fn compression_bomb_safe(comp: nat, uncomp: nat) -> bool {
    let ratio_cap = if comp * MAX_COMPRESSION_RATIO < MAX_DECOMPRESSED_BYTES {
        comp * MAX_COMPRESSION_RATIO
    } else {
        MAX_DECOMPRESSED_BYTES
    };
    comp > 0 && comp <= MAX_COMPRESSED_BYTES
        && uncomp <= MAX_DECOMPRESSED_BYTES
        && uncomp <= ratio_cap
}

pub open spec fn elf64_shdr_table_safe(
    file_len: nat,
    ehsize: nat,
    shentsize: nat,
    shnum: nat,
    shoff: nat,
    shstrndx: nat,
) -> bool {
    file_len >= ELF64_HEADER_LEN
        && ehsize >= ELF64_HEADER_LEN
        && shentsize >= ELF64_SHDR_LEN
        && shnum <= MAX_ELF_SECTIONS
        && (shnum == 0 || (shstrndx < shnum && shoff + shnum * shentsize <= file_len))
}

pub open spec fn nv_info_record_safe(
    existing: nat,
    rem: nat,
    fmt: u8,
    sval_len: nat,
) -> bool {
    existing < MAX_NV_INFO_RECORDS
        && rem >= 4
        && (fmt == 1u8 || fmt == 2u8 || fmt == 3u8 || (fmt == 4u8 && 4 + sval_len <= rem))
}

pub open spec fn cfg_depth_push_safe(cur: nat) -> bool {
    cur < MAX_STRUCTURED_CFG_DEPTH
}

pub open spec fn workgroup_mem_safe(off: nat, shared: nat) -> bool {
    off % 4 == 0 && shared > 0 && off + 4 <= shared
}

pub open spec fn bda_mem_safe(base: u64, bound: u64, off: u64) -> bool {
    base > 0 && base % 4 == 0 && bound > 0 && off % 4 == 0
        && base + bound <= u64::MAX
        && off + 4 <= bound
}

pub open spec fn nccl_collective_safe(ranks: nat, count: nat, root: nat) -> bool {
    ranks > 0 && ranks <= NCCL_MAX_RANKS
        && count > 0 && count <= NCCL_MAX_ELEMENTS
        && root < ranks
}

pub open spec fn latch_valid(findings: nat, tripped: bool, sealed: bool) -> bool {
    (!tripped && findings == 0) || !sealed
}

pub proof fn lemma_compression_rejects_bomb_and_zero(comp: nat, uncomp: nat)
    ensures
        !compression_bomb_safe(0, uncomp),
        !compression_bomb_safe(MAX_COMPRESSED_BYTES + 1, uncomp),
        !compression_bomb_safe(comp, MAX_DECOMPRESSED_BYTES + 1),
        (comp > 0 && uncomp > comp * MAX_COMPRESSION_RATIO) ==> !compression_bomb_safe(comp, uncomp),
{
}

pub proof fn lemma_elf64_rejects_overflow_and_bad_strndx(
    file_len: nat,
    ehsize: nat,
    shentsize: nat,
    shnum: nat,
    shoff: nat,
    shstrndx: nat,
)
    ensures
        !elf64_shdr_table_safe(file_len, ehsize, shentsize, MAX_ELF_SECTIONS + 1, shoff, shstrndx),
        (shnum > 0 && shstrndx >= shnum) ==> !elf64_shdr_table_safe(file_len, ehsize, shentsize, shnum, shoff, shstrndx),
        (shnum > 0 && shoff + shnum * shentsize > file_len) ==> !elf64_shdr_table_safe(file_len, ehsize, shentsize, shnum, shoff, shstrndx),
{
}

pub proof fn lemma_nv_info_rejects_truncation_and_unknown(existing: nat, rem: nat, sval_len: nat)
    ensures
        !nv_info_record_safe(MAX_NV_INFO_RECORDS, rem, 1u8, 0),
        !nv_info_record_safe(existing, 3, 1u8, 0),
        !nv_info_record_safe(existing, rem, 9u8, 0),
        (4 + sval_len > rem) ==> !nv_info_record_safe(existing, rem, 4u8, sval_len),
{
}

pub proof fn lemma_cfg_depth_bounded(cur: nat)
    ensures
        cfg_depth_push_safe(cur) ==> cur + 1 <= MAX_STRUCTURED_CFG_DEPTH,
        !cfg_depth_push_safe(MAX_STRUCTURED_CFG_DEPTH),
{
}

pub proof fn lemma_mem_bounds_prevent_oob(base: u64, bound: u64, off: u64)
    ensures
        !bda_mem_safe(0, bound, off),
        !bda_mem_safe(base, 0, off),
        bda_mem_safe(base, bound, off) ==> (base + bound <= u64::MAX && off + 4 <= bound),
        !workgroup_mem_safe(2, 64),
        !workgroup_mem_safe(64, 64),
{
}

pub proof fn lemma_nccl_fail_closed(ranks: nat, count: nat, root: nat)
    ensures
        !nccl_collective_safe(0, count, root),
        !nccl_collective_safe(NCCL_MAX_RANKS + 1, count, root),
        !nccl_collective_safe(ranks, 0, root),
        !nccl_collective_safe(ranks, NCCL_MAX_ELEMENTS + 1, root),
        (root >= ranks) ==> !nccl_collective_safe(ranks, count, root),
{
}

pub proof fn lemma_latch_never_seals_with_finding(findings: nat)
    requires findings > 0,
    ensures
        !latch_valid(findings, true, true),
        latch_valid(findings, true, false),
        latch_valid(0, false, true),
{
}

pub proof fn lemma_non_vacuity()
    ensures
        compression_bomb_safe(64, 4096),
        elf64_shdr_table_safe(192, 64, 64, 2, 64, 1),
        nv_info_record_safe(0, 12, 4u8, 8),
        cfg_depth_push_safe(63),
        workgroup_mem_safe(0, 64),
        bda_mem_safe(4096, 64, 60),
        nccl_collective_safe(4, 1024, 0),
        latch_valid(0, false, true),
{
}

} // verus!

fn main() {}
