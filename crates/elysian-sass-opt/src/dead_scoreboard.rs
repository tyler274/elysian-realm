//! Dead-scoreboard barrier stripping pass.
//!
//! Computes the global 6-bit mask of written barriers and waited barriers
//! across a function slice:
//! - A `write_barrier` or `read_barrier` index (`0..=5`) whose bit is never set
//!   in any instruction's `wait_mask` is replaced with [`NO_BARRIER`].
//! - Any bit in `wait_mask` for a barrier that is never written anywhere in
//!   the instruction slice is cleared.

use elysian_sass_ir::{NO_BARRIER, SassInstruction};

/// Pure scalar barrier retention mask matching the Verus and Kani models.
///
/// Retains only barriers that are both produced and awaited.
#[must_use]
pub const fn strip_dead_barriers_mask(written_mask: u8, waited_mask: u8) -> u8 {
    written_mask & waited_mask & 0x3f
}

/// Strips dead scoreboard barrier definitions and unwritten wait bits in place.
///
/// Returns the total number of individual barrier slots or wait masks modified.
pub fn strip_dead_scoreboards(instrs: &mut [SassInstruction]) -> usize {
    let mut written_mask: u8 = 0;
    let mut waited_mask: u8 = 0;

    for ins in instrs.iter() {
        if ins.ctrl.write_barrier <= 5 {
            written_mask |= 1u8 << ins.ctrl.write_barrier;
        }
        if ins.ctrl.read_barrier <= 5 {
            written_mask |= 1u8 << ins.ctrl.read_barrier;
        }
        waited_mask |= ins.ctrl.wait_mask & 0x3f;
    }

    let live_mask = strip_dead_barriers_mask(written_mask, waited_mask);
    let mut stripped = 0usize;

    for ins in instrs.iter_mut() {
        if ins.ctrl.write_barrier <= 5 && ((live_mask >> ins.ctrl.write_barrier) & 1) == 0 {
            ins.ctrl.write_barrier = NO_BARRIER;
            stripped += 1;
        }
        if ins.ctrl.read_barrier <= 5 && ((live_mask >> ins.ctrl.read_barrier) & 1) == 0 {
            ins.ctrl.read_barrier = NO_BARRIER;
            stripped += 1;
        }
        let cleaned_wait = ins.ctrl.wait_mask & live_mask;
        if cleaned_wait != ins.ctrl.wait_mask {
            ins.ctrl.wait_mask = cleaned_wait;
            stripped += 1;
        }
    }

    stripped
}
