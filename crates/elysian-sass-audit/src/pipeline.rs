// SPDX-FileCopyrightText: Copyright 2026 Tyler Port
// SPDX-License-Identifier: MIT OR Apache-2.0

//! SASS decode, structured CFG nesting (`BSSY`/`BSYNC`), Workgroup/BDA memory
//! bounds, opcode fail-closed validation, and NCCL collective bounds auditors
//! (`DAB-1609`, `DAB-1213`).

/// Fixed byte width of one clean-room 128-bit SASS instruction container.
pub const SASS_INST_BYTES: usize = 16;
/// Maximum instructions accepted by `elysian-sass-decode::decode_stream`.
pub const MAX_DECODE_INSTS: usize = 65_536;
/// Maximum structured CFG nesting depth (`elysian-sass-lift` and SPIR-V 1.6).
pub const MAX_STRUCTURED_CFG_DEPTH: u32 = 64;
/// Maximum instructions accepted by `elysian-sass-opt::optimize_program`.
pub const MAX_OPT_INSTRS: usize = 16_384;
/// Maximum communicator ranks accepted by `elysian-cuda-ml-libs::nccl`.
pub const NCCL_MAX_RANKS: usize = 64;
/// Maximum elements per invocation accepted by `elysian-cuda-ml-libs::nccl`.
pub const NCCL_MAX_ELEMENTS: usize = 1_048_576;

/// Verifies a raw SASS instruction byte slice is 16-byte aligned and bounded.
#[inline]
#[must_use]
pub const fn check_sass_stream_safe(byte_len: usize) -> bool {
    if byte_len == 0 {
        return true;
    }
    if byte_len < SASS_INST_BYTES || !byte_len.is_multiple_of(SASS_INST_BYTES) {
        return false;
    }
    byte_len / SASS_INST_BYTES <= MAX_DECODE_INSTS
}

/// Checks pushing one `BSSY`/structured region stays within depth `64`.
#[inline]
#[must_use]
pub const fn check_cfg_depth_push_safe(current_depth: u32) -> bool {
    current_depth < MAX_STRUCTURED_CFG_DEPTH
}

/// Alignment and overflow-safe 4-byte `Workgroup` shared-memory access check.
#[inline]
#[must_use]
pub const fn check_workgroup_mem_safe(byte_offset: u32, shared_bytes: u32) -> bool {
    if !byte_offset.is_multiple_of(4) || shared_bytes == 0 {
        return false;
    }
    let Some(end) = byte_offset.checked_add(4) else {
        return false;
    };
    end <= shared_bytes
}

/// Alignment and overflow-safe 4-byte `PhysicalStorageBuffer64` BDA access check.
#[inline]
#[must_use]
pub const fn check_bda_mem_safe(base_va: u64, bound_bytes: u64, byte_offset: u64) -> bool {
    if base_va == 0
        || !base_va.is_multiple_of(4)
        || bound_bytes == 0
        || !byte_offset.is_multiple_of(4)
    {
        return false;
    }
    if base_va.checked_add(bound_bytes).is_none() {
        return false;
    }
    let Some(end_off) = byte_offset.checked_add(4) else {
        return false;
    };
    end_off <= bound_bytes
}

/// Returns `true` only for clean-room synthetic opcode tags defined in
/// `elysian-sass-decode` (`0x0010..=0x0060` known set; unknown tags fail closed).
#[inline]
#[must_use]
pub const fn check_opcode_known_safe(tag: u16) -> bool {
    matches!(
        tag,
        0x0010..=0x0017
            | 0x0020..=0x0023
            | 0x0030..=0x0034
            | 0x0040..=0x0042
            | 0x0050..=0x0053
            | 0x0060
    )
}

/// Fail-closed NCCL collective parameter validation matching `elysian-cuda-ml-libs`.
#[inline]
#[must_use]
pub const fn check_nccl_collective_safe(num_ranks: usize, count: usize, root: usize) -> bool {
    num_ranks > 0
        && num_ranks <= NCCL_MAX_RANKS
        && count > 0
        && count <= NCCL_MAX_ELEMENTS
        && root < num_ranks
        && num_ranks.checked_mul(count).is_some()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn enforces_decode_cfg_mem_opcode_and_nccl_bounds() {
        assert!(check_sass_stream_safe(0));
        assert!(check_sass_stream_safe(SASS_INST_BYTES * 4));
        assert!(!check_sass_stream_safe(15));
        assert!(!check_sass_stream_safe(17));
        assert!(!check_sass_stream_safe(
            (MAX_DECODE_INSTS + 1) * SASS_INST_BYTES
        ));

        assert!(check_cfg_depth_push_safe(63));
        assert!(!check_cfg_depth_push_safe(64));
        assert!(!check_cfg_depth_push_safe(u32::MAX));

        assert!(check_workgroup_mem_safe(0, 64));
        assert!(!check_workgroup_mem_safe(2, 64));
        assert!(!check_workgroup_mem_safe(64, 64));
        assert!(!check_workgroup_mem_safe(u32::MAX - 3, u32::MAX));

        assert!(check_bda_mem_safe(0x1000, 64, 60));
        assert!(!check_bda_mem_safe(0, 64, 0));
        assert!(!check_bda_mem_safe(0x1002, 64, 0));
        assert!(!check_bda_mem_safe(0x1000, 64, 62));
        assert!(!check_bda_mem_safe(u64::MAX - 3, 16, 0));
        assert!(!check_bda_mem_safe(0x1000, u64::MAX - 0x1000, u64::MAX - 3));

        assert!(check_opcode_known_safe(0x0010));
        assert!(check_opcode_known_safe(0x0060));
        assert!(!check_opcode_known_safe(0x0000));
        assert!(!check_opcode_known_safe(0x00FF));
        assert!(!check_opcode_known_safe(0xFFFF));

        assert!(check_nccl_collective_safe(4, 1024, 0));
        assert!(!check_nccl_collective_safe(0, 1024, 0));
        assert!(!check_nccl_collective_safe(65, 1024, 0));
        assert!(!check_nccl_collective_safe(4, 0, 0));
        assert!(!check_nccl_collective_safe(4, NCCL_MAX_ELEMENTS + 1, 0));
        assert!(!check_nccl_collective_safe(4, 1024, 4));
    }
}
