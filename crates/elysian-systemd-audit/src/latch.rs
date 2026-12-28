//! Single-word lock-free absorbing fault latch and batch bounds for
//! `elysian-systemd-audit`.

#[cfg(not(all(test, loom)))]
use core::sync::atomic::{AtomicU64, Ordering};
#[cfg(all(test, loom))]
use loom::sync::atomic::{AtomicU64, Ordering};

/// Irreversible fault bit stored in the MSB of [`AtomicAuditLatch`].
pub const AUDIT_FAULT_BIT: u64 = 0x8000_0000_0000_0000;
/// Bit shift of the 31-bit audit epoch field.
pub const AUDIT_EPOCH_SHIFT: u32 = 32;
/// Mask for the 31-bit audit epoch field.
pub const AUDIT_EPOCH_MASK: u64 = 0x7FFF_FFFF;
/// Mask for the 32-bit completed-probe counter field.
pub const AUDIT_COUNT_MASK: u64 = 0xFFFF_FFFF;
/// Maximum adversarial probes allowed per audit batch.
pub const MAX_AUDIT_PROBES: usize = 128;
/// Exact count of Milestone M47 crates covered by this audit.
pub const MAX_M47_CRATES: usize = 12;

/// Validate that a batch covers `1..=MAX_M47_CRATES` crates and
/// `1..=MAX_AUDIT_PROBES` probes.
#[must_use]
pub const fn validate_audit_batch(crates: usize, probes: usize) -> bool {
    crates > 0 && crates <= MAX_M47_CRATES && probes > 0 && probes <= MAX_AUDIT_PROBES
}

/// Pack `(faulted, epoch, completed_probes)` into a single 64-bit latch word.
#[must_use]
pub const fn pack_audit_latch(faulted: bool, epoch: u32, count: u32) -> u64 {
    let f = if faulted { AUDIT_FAULT_BIT } else { 0 };
    let e = ((epoch as u64) & AUDIT_EPOCH_MASK) << AUDIT_EPOCH_SHIFT;
    let c = (count as u64) & AUDIT_COUNT_MASK;
    f | e | c
}

/// Unpack a 64-bit latch word into `(faulted, epoch, completed_probes)`.
#[must_use]
pub const fn unpack_audit_latch(word: u64) -> (bool, u32, u32) {
    (
        (word & AUDIT_FAULT_BIT) != 0,
        ((word >> AUDIT_EPOCH_SHIFT) & AUDIT_EPOCH_MASK) as u32,
        (word & AUDIT_COUNT_MASK) as u32,
    )
}

/// Single-word lock-free absorbing fault latch for audit runs.
pub struct AtomicAuditLatch {
    word: AtomicU64,
}

impl Default for AtomicAuditLatch {
    fn default() -> Self {
        Self::new()
    }
}

impl AtomicAuditLatch {
    /// Create a clean unfaulted latch at epoch 0 and count 0.
    #[must_use]
    pub fn new() -> Self {
        Self {
            word: AtomicU64::new(0),
        }
    }

    /// Load the current `(faulted, epoch, count)` snapshot.
    #[must_use]
    pub fn snapshot(&self) -> (bool, u32, u32) {
        unpack_audit_latch(self.word.load(Ordering::Acquire))
    }

    /// Advance the completed-probe counter and epoch unless faulted.
    /// Returns `false` if the fault bit is already latched.
    pub fn record_probe_pass(&self) -> bool {
        let mut cur = self.word.load(Ordering::Acquire);
        loop {
            let (faulted, epoch, count) = unpack_audit_latch(cur);
            if faulted {
                return false;
            }
            let next_epoch = epoch.saturating_add(1) & (AUDIT_EPOCH_MASK as u32);
            let next_count = count.saturating_add(1);
            let next = pack_audit_latch(false, next_epoch, next_count);
            match self
                .word
                .compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Acquire)
            {
                Ok(_) => return true,
                Err(obs) => cur = obs,
            }
        }
    }

    /// Irreversibly latch the fault bit while preserving epoch and count.
    pub fn trip_fault(&self) {
        self.word.fetch_or(AUDIT_FAULT_BIT, Ordering::AcqRel);
    }
}
