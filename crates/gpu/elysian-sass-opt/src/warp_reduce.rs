//! Warp-reduction idiom recovery (`SHFL` + `IADD3`/`FADD` butterfly tree).
//!
//! Matches canonical 5-step 32-lane down-shift reductions with descending
//! strides `16, 8, 4, 2, 1`.

use alloc::vec::Vec;
use elysian_sass_ir::{
    MAX_GPR_INDEX, NO_BARRIER, PredGuard, SassArch, SassInstruction, SassOpcode, SassOperand,
};

/// Canonical warp width for reduction idiom recovery.
pub const WARP_REDUCE_WIDTH: usize = 32;

/// Number of `SHFL` + `OP` steps in a 32-lane tree reduction (`log2(32) = 5`).
pub const WARP_REDUCE_STEP_COUNT: usize = 5;

/// Canonical descending butterfly/down-shift strides.
pub const WARP_REDUCE_STRIDES: [i32; WARP_REDUCE_STEP_COUNT] = [16, 8, 4, 2, 1];

/// Descriptor for a recovered 32-lane warp-reduction idiom.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WarpReductionMatch {
    /// Architecture tag of the matched sequence.
    pub arch: SassArch,
    /// Reduction opcode (`SassOpcode::Iadd3` or `SassOpcode::Fadd`).
    pub op: SassOpcode,
    /// Accumulator GPR index.
    pub accum_reg: u8,
    /// Scratch shuffle destination GPR index.
    pub scratch_reg: u8,
    /// Index of the first `SHFL` instruction in the input stream.
    pub start_index: usize,
    /// Total matched instructions (`2 * WARP_REDUCE_STEP_COUNT = 10`).
    pub instr_count: usize,
    /// Lane width (`32`).
    pub lane_width: usize,
}

fn is_unconditional_clean(ins: &SassInstruction) -> bool {
    ins.guard == PredGuard::ALWAYS
        && ins.ctrl.write_barrier == NO_BARRIER
        && ins.ctrl.read_barrier == NO_BARRIER
        && ins.ctrl.wait_mask == 0
}

fn match_step(
    shfl: &SassInstruction,
    acc_ins: &SassInstruction,
    expected_stride: i32,
) -> Option<(SassArch, SassOpcode, u8, u8)> {
    if !is_unconditional_clean(shfl) || !is_unconditional_clean(acc_ins) {
        return None;
    }
    if shfl.arch != acc_ins.arch || shfl.opcode != SassOpcode::Shfl {
        return None;
    }
    if !matches!(acc_ins.opcode, SassOpcode::Iadd3 | SassOpcode::Fadd) {
        return None;
    }
    let SassOperand::Gpr(scratch) = shfl.dst? else {
        return None;
    };
    let SassOperand::Gpr(accum) = acc_ins.dst? else {
        return None;
    };
    if scratch == accum || scratch == MAX_GPR_INDEX || accum == MAX_GPR_INDEX {
        return None;
    }
    if shfl.src[0] != Some(SassOperand::Gpr(accum))
        || shfl.src[1] != Some(SassOperand::Imm32(expected_stride))
    {
        return None;
    }
    let a0 = acc_ins.src[0]?;
    let a1 = acc_ins.src[1]?;
    let valid_inputs = (a0 == SassOperand::Gpr(accum) && a1 == SassOperand::Gpr(scratch))
        || (a0 == SassOperand::Gpr(scratch) && a1 == SassOperand::Gpr(accum));
    if !valid_inputs {
        return None;
    }
    if acc_ins.opcode == SassOpcode::Iadd3
        && !matches!(
            acc_ins.src[2],
            None | Some(SassOperand::Gpr(MAX_GPR_INDEX)) | Some(SassOperand::Imm32(0))
        )
    {
        return None;
    }
    Some((shfl.arch, acc_ins.opcode, accum, scratch))
}

/// Scans `instrs` for non-overlapping 5-step 32-lane warp-reduction idioms.
#[must_use]
pub fn detect_warp_reductions(instrs: &[SassInstruction]) -> Vec<WarpReductionMatch> {
    let window = WARP_REDUCE_STEP_COUNT * 2;
    let mut matches = Vec::new();
    let mut i = 0usize;

    while i + window <= instrs.len() {
        let Some((arch, op, accum, scratch)) =
            match_step(&instrs[i], &instrs[i + 1], WARP_REDUCE_STRIDES[0])
        else {
            i += 1;
            continue;
        };

        let mut ok = true;
        for (step, &stride) in WARP_REDUCE_STRIDES.iter().enumerate().skip(1) {
            let base = i + step * 2;
            match match_step(&instrs[base], &instrs[base + 1], stride) {
                Some((a, o, ac, sc)) if a == arch && o == op && ac == accum && sc == scratch => {}
                _ => {
                    ok = false;
                    break;
                }
            }
        }

        if ok {
            matches.push(WarpReductionMatch {
                arch,
                op,
                accum_reg: accum,
                scratch_reg: scratch,
                start_index: i,
                instr_count: window,
                lane_width: WARP_REDUCE_WIDTH,
            });
            i += window;
        } else {
            i += 1;
        }
    }

    matches
}

/// Evaluates the 5-step down-shift butterfly reduction tree with wrapping `i32` addition.
#[must_use]
pub fn eval_warp_reduce_tree_i32(lanes: &[i32; WARP_REDUCE_WIDTH]) -> i32 {
    let mut cur = *lanes;
    for &stride in &WARP_REDUCE_STRIDES {
        let s = stride as usize;
        let mut next = cur;
        for lane in 0..WARP_REDUCE_WIDTH {
            if lane + s < WARP_REDUCE_WIDTH {
                next[lane] = cur[lane].wrapping_add(cur[lane + s]);
            }
        }
        cur = next;
    }
    cur[0]
}

/// Evaluates the sequential linear sum across 32 lanes with wrapping `i32` addition.
#[must_use]
pub fn eval_warp_reduce_seq_i32(lanes: &[i32; WARP_REDUCE_WIDTH]) -> i32 {
    let mut acc = 0i32;
    for &v in lanes {
        acc = acc.wrapping_add(v);
    }
    acc
}
