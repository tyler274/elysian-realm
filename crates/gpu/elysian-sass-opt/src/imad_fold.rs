//! `IMAD.WIDE` / address-calculation constant folding and strength reduction.
//!
//! Only rewrites unconditional (`@PT`) instructions with no active scoreboard
//! barriers or wait masks, preserving `arch` and `ctrl`.

use elysian_sass_ir::{
    MAX_GPR_INDEX, NO_BARRIER, PredGuard, SassInstruction, SassOpcode, SassOperand,
};

/// Pure scalar wrapping multiply-add matching the Verus and Kani models.
#[must_use]
pub const fn fold_imad_const(a: i32, b: i32, c: i32) -> i32 {
    a.wrapping_mul(b).wrapping_add(c)
}

const fn has_no_barrier(ins: &SassInstruction) -> bool {
    ins.ctrl.write_barrier == NO_BARRIER
        && ins.ctrl.read_barrier == NO_BARRIER
        && ins.ctrl.wait_mask == 0
}

const fn is_zero_op(op: SassOperand) -> bool {
    matches!(op, SassOperand::Imm32(0) | SassOperand::Gpr(MAX_GPR_INDEX))
}

/// Applies constant folding and identity strength reduction to `IMAD` and
/// `IADD3` instructions in place. Returns the number of rewritten instructions.
pub fn fold_imad_and_addrs(instrs: &mut [SassInstruction]) -> usize {
    let mut folded = 0usize;
    for ins in instrs.iter_mut() {
        if ins.guard != PredGuard::ALWAYS || !has_no_barrier(ins) || ins.dst.is_none() {
            continue;
        }
        match (ins.opcode, ins.src[0], ins.src[1], ins.src[2]) {
            (
                SassOpcode::Imad,
                Some(SassOperand::Imm32(a)),
                Some(SassOperand::Imm32(b)),
                Some(SassOperand::Imm32(c)),
            ) => {
                ins.opcode = SassOpcode::Mov;
                ins.src = [
                    Some(SassOperand::Imm32(fold_imad_const(a, b, c))),
                    None,
                    None,
                ];
                folded += 1;
            }
            (SassOpcode::Imad, Some(a), Some(b), Some(c)) if is_zero_op(a) || is_zero_op(b) => {
                ins.opcode = SassOpcode::Mov;
                ins.src = [Some(c), None, None];
                folded += 1;
            }
            (SassOpcode::Imad, Some(a), Some(SassOperand::Imm32(1)), Some(c))
            | (SassOpcode::Imad, Some(SassOperand::Imm32(1)), Some(a), Some(c)) => {
                if is_zero_op(c) {
                    ins.opcode = SassOpcode::Mov;
                    ins.src = [Some(a), None, None];
                } else {
                    ins.opcode = SassOpcode::Iadd3;
                    ins.src = [Some(a), Some(c), Some(SassOperand::Gpr(MAX_GPR_INDEX))];
                }
                folded += 1;
            }
            (
                SassOpcode::Iadd3,
                Some(SassOperand::Imm32(a)),
                Some(SassOperand::Imm32(b)),
                Some(SassOperand::Imm32(c)),
            ) => {
                let sum = a.wrapping_add(b).wrapping_add(c);
                ins.opcode = SassOpcode::Mov;
                ins.src = [Some(SassOperand::Imm32(sum)), None, None];
                folded += 1;
            }
            (SassOpcode::Iadd3, Some(a), Some(b), Some(c)) if is_zero_op(b) && is_zero_op(c) => {
                ins.opcode = SassOpcode::Mov;
                ins.src = [Some(a), None, None];
                folded += 1;
            }
            _ => {}
        }
    }
    folded
}
