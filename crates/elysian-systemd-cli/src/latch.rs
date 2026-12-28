//! Single-word lock-free state latch for `elysian-systemd-cli` dispatchers.
//!
//! Layout:
//! - bit 63: absorbing `CLI_FAULT_BIT`
//! - bits 62..32: saturating monotonic epoch (`CLI_EPOCH_MASK`)
//! - bits 31..0: active request count (`CLI_ACTIVE_MASK`)

#[cfg(not(all(test, loom)))]
use core::sync::atomic::{AtomicU64, Ordering};
#[cfg(all(test, loom))]
use loom::sync::atomic::{AtomicU64, Ordering};

/// Absorbing fault bit (MSB).
pub const CLI_FAULT_BIT: u64 = 0x8000_0000_0000_0000;

/// Shift for the 31-bit saturating monotonic epoch field.
pub const CLI_EPOCH_SHIFT: u32 = 32;

/// Mask for the 31-bit epoch field after shifting right.
pub const CLI_EPOCH_MASK: u64 = 0x7FFF_FFFF;

/// Mask for the 32-bit active request count.
pub const CLI_ACTIVE_MASK: u64 = 0xFFFF_FFFF;

/// Pack `(faulted, epoch, active)` into a single 64-bit word.
#[must_use]
pub const fn pack_cli_state(faulted: bool, epoch: u32, active: u32) -> u64 {
    let f = if faulted { CLI_FAULT_BIT } else { 0 };
    let e = ((epoch as u64) & CLI_EPOCH_MASK) << CLI_EPOCH_SHIFT;
    let a = (active as u64) & CLI_ACTIVE_MASK;
    f | e | a
}

/// Unpack a 64-bit word into `(faulted, epoch, active)`.
#[must_use]
pub const fn unpack_cli_state(word: u64) -> (bool, u32, u32) {
    let faulted = (word & CLI_FAULT_BIT) != 0;
    let epoch = ((word >> CLI_EPOCH_SHIFT) & CLI_EPOCH_MASK) as u32;
    let active = (word & CLI_ACTIVE_MASK) as u32;
    (faulted, epoch, active)
}

/// Lock-free single-word dispatcher state latch.
pub struct AtomicCliState {
    word: AtomicU64,
}

impl AtomicCliState {
    /// Create a clean initial latch with zero epoch and zero active requests.
    #[must_use]
    pub fn new() -> Self {
        Self {
            word: AtomicU64::new(0),
        }
    }

    /// Read the current `(faulted, epoch, active)` snapshot.
    #[must_use]
    pub fn snapshot(&self) -> (bool, u32, u32) {
        unpack_cli_state(self.word.load(Ordering::Acquire))
    }

    /// Enter one request if not faulted and active count is below `u32::MAX`.
    pub fn try_enter(&self) -> bool {
        let mut cur = self.word.load(Ordering::Acquire);
        loop {
            let (faulted, epoch, active) = unpack_cli_state(cur);
            if faulted || active == u32::MAX {
                return false;
            }
            let next = pack_cli_state(false, epoch, active + 1);
            match self
                .word
                .compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Acquire)
            {
                Ok(_) => return true,
                Err(obs) => cur = obs,
            }
        }
    }

    /// Leave one active request, saturating epoch forward by 1.
    pub fn leave(&self) {
        let mut cur = self.word.load(Ordering::Acquire);
        loop {
            let (faulted, epoch, active) = unpack_cli_state(cur);
            let next_epoch = if epoch < (CLI_EPOCH_MASK as u32) {
                epoch + 1
            } else {
                epoch
            };
            let next_active = active.saturating_sub(1);
            let next = pack_cli_state(faulted, next_epoch, next_active);
            match self
                .word
                .compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Acquire)
            {
                Ok(_) => return,
                Err(obs) => cur = obs,
            }
        }
    }

    /// Latch the irreversible fault bit.
    pub fn latch_fault(&self) {
        self.word.fetch_or(CLI_FAULT_BIT, Ordering::AcqRel);
    }
}

impl Default for AtomicCliState {
    fn default() -> Self {
        Self::new()
    }
}
