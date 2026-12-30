//! Clean-room `#![no_std]` + `alloc`, `#![forbid(unsafe_code)]` SASS
//! optimizer (`DAB-1607`).
//!
//! Provides four semantics-preserving passes over `elysian_sass_ir::SassInstruction`:
//! - [`dead_scoreboard`]: strip unwaited barriers and unwritten wait-mask bits.
//! - [`imad_fold`]: constant-fold and strength-reduce unconditional `IMAD` / `IADD3`.
//! - [`pred_select`]: fuse complementary `@P MOV` / `@!P MOV` pairs into `SEL`.
//! - [`warp_reduce`]: detect 5-step butterfly/down-shift warp-reduction trees.

#![no_std]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

extern crate alloc;

pub mod dead_scoreboard;
pub mod imad_fold;
pub mod latch;
pub mod pred_select;
pub mod warp_reduce;

#[cfg(kani)]
mod kani_proofs;

#[cfg(all(test, loom))]
mod loom_tests;

use alloc::vec::Vec;
use elysian_sass_ir::SassInstruction;

pub use dead_scoreboard::{strip_dead_barriers_mask, strip_dead_scoreboards};
pub use imad_fold::{fold_imad_and_addrs, fold_imad_const};
pub use latch::{AtomicSassOptLatch, OPT_COUNT_MASK, OPT_FAULT_BIT};
pub use pred_select::{eval_pred_pair, simplify_pred_to_select};
pub use warp_reduce::{
    WARP_REDUCE_STEP_COUNT, WARP_REDUCE_WIDTH, WarpReductionMatch, detect_warp_reductions,
    eval_warp_reduce_seq_i32, eval_warp_reduce_tree_i32,
};

/// Maximum number of instructions accepted by [`optimize_program`].
pub const MAX_OPT_INSTRS: usize = 16_384;

/// Errors returned when optimization inputs fail structural validation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SassOptError {
    /// Instruction stream exceeded [`MAX_OPT_INSTRS`].
    ProgramTooLarge,
    /// One or more instructions failed `SassInstruction::is_valid`.
    InvalidInstruction,
}

/// Summary metrics emitted by [`optimize_program`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct OptReport {
    /// Number of dead barrier definitions or wait bits stripped.
    pub dead_scoreboards_stripped: usize,
    /// Number of `IMAD` / `IADD3` instructions folded or strength-reduced.
    pub imad_folded: usize,
    /// Number of predicated `MOV` pairs fused or redundant `SEL` ops simplified.
    pub pred_select_simplified: usize,
    /// Warp-reduction idioms recognized after optimization.
    pub warp_reductions: Vec<WarpReductionMatch>,
}

/// Runs all clean-room optimization passes in canonical order on `instrs`.
pub fn optimize_program(
    instrs: &[SassInstruction],
) -> Result<(Vec<SassInstruction>, OptReport), SassOptError> {
    if instrs.len() > MAX_OPT_INSTRS {
        return Err(SassOptError::ProgramTooLarge);
    }
    if instrs.iter().any(|i| !i.is_valid()) {
        return Err(SassOptError::InvalidInstruction);
    }
    let mut work = instrs.to_vec();
    let dead_scoreboards_stripped = strip_dead_scoreboards(&mut work);
    let imad_folded = fold_imad_and_addrs(&mut work);
    let (fused, pred_select_simplified) = simplify_pred_to_select(&work);
    let warp_reductions = detect_warp_reductions(&fused);
    Ok((
        fused,
        OptReport {
            dead_scoreboards_stripped,
            imad_folded,
            pred_select_simplified,
            warp_reductions,
        },
    ))
}
