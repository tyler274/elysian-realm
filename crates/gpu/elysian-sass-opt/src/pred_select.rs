//! Predicate-to-select simplification pass.
//!
//! Fuses adjacent complementary predicated moves targeting the same writable
//! GPR into a single unconditional `SEL`:
//! - `@P  MOV Rd, Ra` + `@!P MOV Rd, Rb` -> `SEL Rd, Ra, Rb, P`
//! - `@!P MOV Rd, Ra` + `@P  MOV Rd, Rb` -> `SEL Rd, Rb, Ra, P`
//!
//! Also folds redundant `SEL Rd, Ra, Ra, P` into `MOV Rd, Ra`.

use alloc::vec::Vec;
use elysian_sass_ir::{
    MAX_GPR_INDEX, MAX_PRED_INDEX, NO_BARRIER, PredGuard, SassInstruction, SassOpcode, SassOperand,
};

/// Pure scalar semantics of a fused `SEL` / complementary `@P`+`@!P` move pair.
#[must_use]
pub const fn eval_pred_pair(pred: bool, if_true: i32, if_false: i32) -> i32 {
    if pred { if_true } else { if_false }
}

const fn is_plain_barrier_free(ins: &SassInstruction) -> bool {
    ins.ctrl.write_barrier == NO_BARRIER
        && ins.ctrl.read_barrier == NO_BARRIER
        && ins.ctrl.wait_mask == 0
}

fn can_fuse_mov_pair(
    a: &SassInstruction,
    b: &SassInstruction,
) -> Option<(SassOperand, SassOperand, SassOperand, SassOperand)> {
    if a.arch != b.arch || a.opcode != SassOpcode::Mov || b.opcode != SassOpcode::Mov {
        return None;
    }
    if !is_plain_barrier_free(a) || !is_plain_barrier_free(b) {
        return None;
    }
    if a.guard.index >= MAX_PRED_INDEX
        || a.guard.index != b.guard.index
        || a.guard.uniform != b.guard.uniform
        || a.guard.negated == b.guard.negated
    {
        return None;
    }
    let dst = a.dst?;
    if b.dst != Some(dst) {
        return None;
    }
    if matches!(dst, SassOperand::Gpr(MAX_GPR_INDEX)) || !matches!(dst, SassOperand::Gpr(_)) {
        return None;
    }
    let sa = a.src[0]?;
    let sb = b.src[0]?;
    // Ensure the first move does not clobber the register read by the second move.
    if sa == dst || sb == dst {
        return None;
    }
    let pred_op = if a.guard.uniform {
        SassOperand::Upred(a.guard.index)
    } else {
        SassOperand::Pred(a.guard.index)
    };
    let (if_true, if_false) = if !a.guard.negated { (sa, sb) } else { (sb, sa) };
    Some((dst, if_true, if_false, pred_op))
}

/// Simplifies complementary predicated `MOV` pairs into `SEL` and removes
/// identical-arm `SEL` instructions. Returns `(output, simplifications)`.
#[must_use]
pub fn simplify_pred_to_select(instrs: &[SassInstruction]) -> (Vec<SassInstruction>, usize) {
    let mut out = Vec::with_capacity(instrs.len());
    let mut count = 0usize;
    let mut i = 0usize;

    while i < instrs.len() {
        if i + 1 < instrs.len()
            && let Some((dst, if_true, if_false, pred_op)) =
                can_fuse_mov_pair(&instrs[i], &instrs[i + 1])
        {
            if if_true == if_false {
                out.push(SassInstruction {
                    arch: instrs[i].arch,
                    guard: PredGuard::ALWAYS,
                    opcode: SassOpcode::Mov,
                    dst: Some(dst),
                    src: [Some(if_true), None, None],
                    ctrl: instrs[i + 1].ctrl,
                });
            } else {
                out.push(SassInstruction {
                    arch: instrs[i].arch,
                    guard: PredGuard::ALWAYS,
                    opcode: SassOpcode::Sel,
                    dst: Some(dst),
                    src: [Some(if_true), Some(if_false), Some(pred_op)],
                    ctrl: instrs[i + 1].ctrl,
                });
            }
            count += 1;
            i += 2;
            continue;
        }

        let cur = instrs[i];
        if cur.opcode == SassOpcode::Sel
            && cur.guard == PredGuard::ALWAYS
            && is_plain_barrier_free(&cur)
            && cur.src[0].is_some()
            && cur.src[0] == cur.src[1]
        {
            out.push(SassInstruction {
                arch: cur.arch,
                guard: PredGuard::ALWAYS,
                opcode: SassOpcode::Mov,
                dst: cur.dst,
                src: [cur.src[0], None, None],
                ctrl: cur.ctrl,
            });
            count += 1;
        } else {
            out.push(cur);
        }
        i += 1;
    }

    (out, count)
}
