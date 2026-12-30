//! Lock-free atomic state latch for concurrent PR/DFX readers and writers.

#[cfg(not(all(test, loom)))]
use core::sync::atomic::{AtomicU64, Ordering};
#[cfg(all(test, loom))]
use loom::sync::atomic::{AtomicU64, Ordering};

/// Maximum 56-bit epoch encodable inside one packed atomic state word.
pub const MAX_DFX_EPOCH: u64 = (1u64 << 56) - 1;

const PHASE_MASK: u64 = 0x0F;
const DECOUPLED_BIT: u64 = 1u64 << 4;
const EPOCH_SHIFT: u32 = 8;

/// Lifecycle phase of a single reconfigurable partition.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum DfxPhase {
    /// Partition is live and driving functional signals.
    Active = 0,
    /// Partition decouplers are asserted prior to bitstream mutation.
    Isolating = 1,
    /// Partition frames are actively being reprogrammed.
    Reconfiguring = 2,
    /// Reprogramming finished; verification and static checksum check running.
    Committing = 3,
    /// Fault occurred; partition remains clamped/decoupled fail-closed.
    Faulted = 4,
}

impl DfxPhase {
    /// Converts a raw 4-bit code into a `DfxPhase`, or `None` if unknown.
    #[must_use]
    pub const fn from_u8(raw: u8) -> Option<Self> {
        match raw {
            0 => Some(Self::Active),
            1 => Some(Self::Isolating),
            2 => Some(Self::Reconfiguring),
            3 => Some(Self::Committing),
            4 => Some(Self::Faulted),
            _ => None,
        }
    }
}

/// Unpacked snapshot of an atomic partition state word.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DfxStateSnapshot {
    /// Lifecycle phase.
    pub phase: DfxPhase,
    /// Whether hardware isolation decouplers are asserted.
    pub decoupled: bool,
    /// Monotonic configuration epoch (56-bit).
    pub epoch: u64,
}

/// Packs `(phase, decoupled, epoch)` into a single 64-bit atomic word.
///
/// Returns `None` when `epoch > MAX_DFX_EPOCH`.
#[must_use]
pub const fn pack_dfx_state(phase: DfxPhase, decoupled: bool, epoch: u64) -> Option<u64> {
    if epoch > MAX_DFX_EPOCH {
        return None;
    }
    let dec = if decoupled { DECOUPLED_BIT } else { 0 };
    Some((epoch << EPOCH_SHIFT) | dec | (phase as u64))
}

/// Unpacks a 64-bit atomic word into a `DfxStateSnapshot`, or `None` if the
/// phase nibble or reserved bits are invalid.
#[must_use]
pub const fn unpack_dfx_state(word: u64) -> Option<DfxStateSnapshot> {
    let Some(phase) = DfxPhase::from_u8((word & PHASE_MASK) as u8) else {
        return None;
    };
    let reserved = word & 0xE0;
    if reserved != 0 {
        return None;
    }
    Some(DfxStateSnapshot {
        phase,
        decoupled: (word & DECOUPLED_BIT) != 0,
        epoch: word >> EPOCH_SHIFT,
    })
}

/// Validates a state transition fail-closed.
///
/// Enforces:
/// - `Isolating`, `Reconfiguring`, `Committing`, and `Faulted` always keep
///   `decoupled == true`;
/// - `Active` always has `decoupled == false`;
/// - `Faulted` cannot jump directly to `Active` (must re-enter `Isolating`);
/// - `epoch` stays equal on intra-transaction steps and increments strictly by
///   `1` on `Committing -> Active`.
#[must_use]
pub const fn is_legal_dfx_transition(from: DfxStateSnapshot, to: DfxStateSnapshot) -> bool {
    if to.epoch > MAX_DFX_EPOCH {
        return false;
    }
    match (from.phase, to.phase) {
        (DfxPhase::Active, DfxPhase::Isolating) => {
            !from.decoupled && to.decoupled && to.epoch == from.epoch
        }
        (DfxPhase::Isolating, DfxPhase::Reconfiguring) => {
            from.decoupled && to.decoupled && to.epoch == from.epoch
        }
        (DfxPhase::Reconfiguring, DfxPhase::Committing) => {
            from.decoupled && to.decoupled && to.epoch == from.epoch
        }
        (DfxPhase::Committing, DfxPhase::Active) => {
            from.decoupled
                && !to.decoupled
                && from.epoch < MAX_DFX_EPOCH
                && to.epoch == from.epoch + 1
        }
        (
            DfxPhase::Isolating | DfxPhase::Reconfiguring | DfxPhase::Committing,
            DfxPhase::Faulted,
        ) => from.decoupled && to.decoupled && to.epoch == from.epoch,
        (DfxPhase::Faulted, DfxPhase::Isolating) => {
            from.decoupled && to.decoupled && to.epoch == from.epoch
        }
        _ => false,
    }
}

/// Lock-free single-word atomic state latch for one PR/DFX partition.
pub struct AtomicDfxPartitionState {
    word: AtomicU64,
}

impl AtomicDfxPartitionState {
    /// Creates a new latch initialized to `Active`, undecoupled, at `epoch = 0`.
    #[must_use]
    pub fn new() -> Self {
        let init = pack_dfx_state(DfxPhase::Active, false, 0).unwrap_or(0);
        Self {
            word: AtomicU64::new(init),
        }
    }

    /// Reads the current snapshot with `Acquire` ordering.
    #[must_use]
    pub fn load(&self) -> Option<DfxStateSnapshot> {
        unpack_dfx_state(self.word.load(Ordering::Acquire))
    }

    /// Attempts a single atomic CAS transition from `expected` to `next`.
    ///
    /// Returns `Ok(next)` on success, or `Err(actual_or_none)` when the
    /// transition is illegal or lost a race.
    pub fn try_transition(
        &self,
        expected: DfxStateSnapshot,
        next: DfxStateSnapshot,
    ) -> Result<DfxStateSnapshot, Option<DfxStateSnapshot>> {
        if !is_legal_dfx_transition(expected, next) {
            return Err(self.load());
        }
        let Some(expected_word) =
            pack_dfx_state(expected.phase, expected.decoupled, expected.epoch)
        else {
            return Err(self.load());
        };
        let Some(next_word) = pack_dfx_state(next.phase, next.decoupled, next.epoch) else {
            return Err(self.load());
        };
        match self.word.compare_exchange(
            expected_word,
            next_word,
            Ordering::AcqRel,
            Ordering::Acquire,
        ) {
            Ok(_) => Ok(next),
            Err(actual) => Err(unpack_dfx_state(actual)),
        }
    }
}

impl Default for AtomicDfxPartitionState {
    fn default() -> Self {
        Self::new()
    }
}
