// SPDX-FileCopyrightText: Copyright 2026 Tyler Port
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Zero-assumption Kani/CBMC harnesses for `elysian-sass-audit`.

use crate::container::{
    MAX_COMPRESSED_BYTES, MAX_DECOMPRESSED_BYTES, MAX_ELF_SECTIONS, MAX_NV_INFO_RECORDS,
    check_compression_bomb_safe, check_elf64_shdr_table_safe, check_nv_info_record_safe,
};
use crate::latch::{pack_m33_latch, unpack_m33_latch};
use crate::pipeline::{
    MAX_STRUCTURED_CFG_DEPTH, check_bda_mem_safe, check_cfg_depth_push_safe,
    check_workgroup_mem_safe,
};

#[kani::proof]
fn kani_compression_budget_bounded_no_overflow() {
    let comp: usize = kani::any();
    let uncomp: usize = kani::any();
    if check_compression_bomb_safe(comp, uncomp) {
        assert!(comp > 0 && comp <= MAX_COMPRESSED_BYTES);
        assert!(uncomp <= MAX_DECOMPRESSED_BYTES);
    }
}

#[kani::proof]
fn kani_elf64_table_and_nv_info_bounded() {
    let file_len: usize = kani::any();
    let ehsize: usize = kani::any();
    let shentsize: usize = kani::any();
    let shnum: usize = kani::any();
    let shoff: usize = kani::any();
    let shstrndx: usize = kani::any();
    if check_elf64_shdr_table_safe(file_len, ehsize, shentsize, shnum, shoff, shstrndx) {
        assert!(shnum <= MAX_ELF_SECTIONS);
        if shnum > 0 {
            assert!(shstrndx < shnum);
            assert!(shnum.checked_mul(shentsize).is_some());
            assert!(shoff.checked_add(shnum * shentsize).is_some());
            assert!(shoff + shnum * shentsize <= file_len);
        }
    }

    let existing: usize = kani::any();
    let rem: usize = kani::any();
    let fmt: u8 = kani::any();
    let len: u16 = kani::any();
    if check_nv_info_record_safe(existing, rem, fmt, len) {
        assert!(existing < MAX_NV_INFO_RECORDS);
        assert!(rem >= 4);
        assert!((1..=4).contains(&fmt));
        if fmt == 4 {
            assert!(4usize + (len as usize) <= rem);
        }
    }
}

#[kani::proof]
fn kani_cfg_depth_push_never_exceeds_64() {
    let cur: u32 = kani::any();
    if check_cfg_depth_push_safe(cur) {
        assert!(cur < MAX_STRUCTURED_CFG_DEPTH);
        assert!(cur + 1 <= MAX_STRUCTURED_CFG_DEPTH);
    }
}

#[kani::proof]
fn kani_mem_bounds_aligned_no_overflow() {
    let off32: u32 = kani::any();
    let shared: u32 = kani::any();
    if check_workgroup_mem_safe(off32, shared) {
        assert_eq!(off32 % 4, 0);
        assert!(off32.checked_add(4).is_some());
        assert!(off32 + 4 <= shared);
    }

    let base: u64 = kani::any();
    let bound: u64 = kani::any();
    let off64: u64 = kani::any();
    if check_bda_mem_safe(base, bound, off64) {
        assert!(base > 0 && base % 4 == 0 && bound > 0 && off64 % 4 == 0);
        assert!(base.checked_add(bound).is_some());
        assert!(off64.checked_add(4).is_some());
        assert!(off64 + 4 <= bound);
    }
}

#[kani::proof]
fn kani_latch_pack_never_seals_with_finding() {
    let findings: u32 = kani::any();
    let tripped: bool = kani::any();
    let sealed: bool = kani::any();
    let (f, t, s) = unpack_m33_latch(pack_m33_latch(findings, tripped, sealed));
    assert_eq!(f, findings);
    assert_eq!(t, tripped);
    if t || f > 0 {
        assert!(!s);
    }
}
