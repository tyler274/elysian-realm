//! Single-word lock-free epoch-tagged fault-injection campaign state machine
//! (`DAB-1476`).
//!
//! Packs `phase` (bits `60..=63`), monotonic 28-bit `epoch` (bits `32..=59`),
//! and `injected` fault count (bits `0..=31`) into one `AtomicU64`.
//! [`CampaignPhase::Aborted`] is strictly absorbing.

#[cfg(not(all(test, loom)))]
use core::sync::atomic::{AtomicU64, Ordering};
#[cfg(all(test, loom))]
use loom::sync::atomic::{AtomicU64, Ordering};

use crate::blkdebug::FaultLabError;

/// Hard upper bound on fault injections permitted in one campaign.
pub const MAX_FAULT_BUDGET: u32 = 1024;

/// Maximum 28-bit epoch counter value before wraparound rejection.
pub const MAX_CAMPAIGN_EPOCH: u32 = (1u32 << 28) - 1;

const PHASE_SHIFT: u32 = 60;
const EPOCH_SHIFT: u32 = 32;
const EPOCH_MASK: u64 = MAX_CAMPAIGN_EPOCH as u64;
const COUNT_MASK: u64 = 0xFFFF_FFFF;

/// Lifecycle phase of a nested fault-injection campaign.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum CampaignPhase {
    /// Quiescent; ready to arm the next campaign.
    Idle = 0,
    /// Rules validated and armed for execution.
    Armed = 1,
    /// Actively injecting faults within `budget`.
    Running = 2,
    /// Fault injection stopped; replay / integrity verification active.
    Recovering = 3,
    /// Absorbing safety-abort state (cannot transition back to running).
    Aborted = 4,
}

impl CampaignPhase {
    const fn from_bits(bits: u8) -> Self {
        match bits & 0xF {
            1 => Self::Armed,
            2 => Self::Running,
            3 => Self::Recovering,
            4 => Self::Aborted,
            _ => Self::Idle,
        }
    }
}

#[inline]
const fn pack(phase: CampaignPhase, epoch: u32, injected: u32) -> u64 {
    ((phase as u64) << PHASE_SHIFT)
        | (((epoch as u64) & EPOCH_MASK) << EPOCH_SHIFT)
        | (injected as u64)
}

#[inline]
const fn unpack(word: u64) -> (CampaignPhase, u32, u32) {
    (
        CampaignPhase::from_bits((word >> PHASE_SHIFT) as u8),
        ((word >> EPOCH_SHIFT) & EPOCH_MASK) as u32,
        (word & COUNT_MASK) as u32,
    )
}

#[cfg(kani)]
pub(crate) const fn pack_for_kani(
    phase: CampaignPhase,
    epoch: u32,
    count: u32,
) -> (CampaignPhase, u32, u32) {
    unpack(pack(phase, epoch, count))
}

/// Lock-free atomic campaign controller enforcing bounded injection counts and
/// ABA-safe epoch transitions.
pub struct AtomicFaultCampaign {
    word: AtomicU64,
    budget: u32,
}

impl AtomicFaultCampaign {
    /// Creates an idle campaign at epoch `0` with `budget` clamped to `1..=MAX_FAULT_BUDGET`.
    #[cfg(not(all(test, loom)))]
    #[must_use]
    pub const fn new(budget: u32) -> Self {
        let clamped = if budget == 0 {
            1
        } else if budget > MAX_FAULT_BUDGET {
            MAX_FAULT_BUDGET
        } else {
            budget
        };
        Self {
            word: AtomicU64::new(0),
            budget: clamped,
        }
    }

    /// Creates an idle campaign under Loom.
    #[cfg(all(test, loom))]
    #[must_use]
    pub fn new(budget: u32) -> Self {
        let clamped = if budget == 0 {
            1
        } else if budget > MAX_FAULT_BUDGET {
            MAX_FAULT_BUDGET
        } else {
            budget
        };
        Self {
            word: AtomicU64::new(0),
            budget: clamped,
        }
    }

    /// Returns the configured injection budget cap.
    #[inline]
    #[must_use]
    pub const fn budget(&self) -> u32 {
        self.budget
    }

    /// Reads a coherent `(phase, epoch, injected)` snapshot with `Acquire` ordering.
    #[inline]
    #[must_use]
    pub fn snapshot(&self) -> (CampaignPhase, u32, u32) {
        unpack(self.word.load(Ordering::Acquire))
    }

    /// Transitions `Idle -> Armed`, bumping the monotonic epoch and returning it.
    pub fn arm(&self) -> Result<u32, FaultLabError> {
        let mut cur = self.word.load(Ordering::Acquire);
        loop {
            let (phase, ep, _) = unpack(cur);
            if phase != CampaignPhase::Idle {
                return Err(FaultLabError::InvalidTransition);
            }
            if ep >= MAX_CAMPAIGN_EPOCH {
                return Err(FaultLabError::EpochExhausted);
            }
            let next_ep = ep + 1;
            match self.word.compare_exchange_weak(
                cur,
                pack(CampaignPhase::Armed, next_ep, 0),
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => return Ok(next_ep),
                Err(obs) => cur = obs,
            }
        }
    }

    /// Transitions `Armed -> Running` if `expected_epoch` matches.
    pub fn start(&self, expected_epoch: u32) -> Result<(), FaultLabError> {
        if expected_epoch > MAX_CAMPAIGN_EPOCH {
            return Err(FaultLabError::InvalidTransition);
        }
        let mut cur = self.word.load(Ordering::Acquire);
        loop {
            let (phase, ep, count) = unpack(cur);
            if phase != CampaignPhase::Armed || ep != expected_epoch {
                return Err(FaultLabError::InvalidTransition);
            }
            match self.word.compare_exchange_weak(
                cur,
                pack(CampaignPhase::Running, ep, count),
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => return Ok(()),
                Err(obs) => cur = obs,
            }
        }
    }

    /// Consumes one fault-injection slot while `Running`, failing closed once `budget` is hit.
    pub fn consume_fault(&self, expected_epoch: u32) -> Result<u32, FaultLabError> {
        if expected_epoch > MAX_CAMPAIGN_EPOCH {
            return Err(FaultLabError::InvalidTransition);
        }
        let mut cur = self.word.load(Ordering::Acquire);
        loop {
            let (phase, ep, count) = unpack(cur);
            if phase != CampaignPhase::Running || ep != expected_epoch {
                return Err(FaultLabError::InvalidTransition);
            }
            if count >= self.budget {
                return Err(FaultLabError::BudgetExhausted);
            }
            let next = count + 1;
            match self.word.compare_exchange_weak(
                cur,
                pack(CampaignPhase::Running, ep, next),
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => return Ok(next),
                Err(obs) => cur = obs,
            }
        }
    }

    /// Transitions `Running -> Recovering` if `expected_epoch` matches.
    pub fn begin_recovery(&self, expected_epoch: u32) -> Result<(), FaultLabError> {
        if expected_epoch > MAX_CAMPAIGN_EPOCH {
            return Err(FaultLabError::InvalidTransition);
        }
        let mut cur = self.word.load(Ordering::Acquire);
        loop {
            let (phase, ep, count) = unpack(cur);
            if phase != CampaignPhase::Running || ep != expected_epoch {
                return Err(FaultLabError::InvalidTransition);
            }
            match self.word.compare_exchange_weak(
                cur,
                pack(CampaignPhase::Recovering, ep, count),
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => return Ok(()),
                Err(obs) => cur = obs,
            }
        }
    }

    /// Transitions `Recovering -> Idle`, clearing `injected` and bumping the epoch.
    pub fn complete_reset(&self, expected_epoch: u32) -> Result<u32, FaultLabError> {
        if expected_epoch > MAX_CAMPAIGN_EPOCH {
            return Err(FaultLabError::InvalidTransition);
        }
        let mut cur = self.word.load(Ordering::Acquire);
        loop {
            let (phase, ep, _) = unpack(cur);
            if phase != CampaignPhase::Recovering || ep != expected_epoch {
                return Err(FaultLabError::InvalidTransition);
            }
            if ep >= MAX_CAMPAIGN_EPOCH {
                return Err(FaultLabError::EpochExhausted);
            }
            let next_ep = ep + 1;
            match self.word.compare_exchange_weak(
                cur,
                pack(CampaignPhase::Idle, next_ep, 0),
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => return Ok(next_ep),
                Err(obs) => cur = obs,
            }
        }
    }

    /// Transitions any state into absorbing [`CampaignPhase::Aborted`].
    pub fn abort(&self) {
        let mut cur = self.word.load(Ordering::Acquire);
        loop {
            let (phase, ep, count) = unpack(cur);
            if phase == CampaignPhase::Aborted {
                return;
            }
            match self.word.compare_exchange_weak(
                cur,
                pack(CampaignPhase::Aborted, ep, count),
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => return,
                Err(obs) => cur = obs,
            }
        }
    }
}

#[cfg(all(test, not(loom)))]
mod tests {
    use super::*;

    #[test]
    fn campaign_lifecycle_budget_and_absorbing_abort() {
        let camp = AtomicFaultCampaign::new(2);
        assert_eq!(camp.snapshot(), (CampaignPhase::Idle, 0, 0));
        let ep1 = camp.arm().unwrap();
        assert_eq!(ep1, 1);
        assert_eq!(camp.start(ep1), Ok(()));
        assert_eq!(camp.consume_fault(ep1), Ok(1));
        assert_eq!(camp.consume_fault(ep1), Ok(2));
        assert_eq!(camp.consume_fault(ep1), Err(FaultLabError::BudgetExhausted));
        assert_eq!(camp.begin_recovery(ep1), Ok(()));
        let ep2 = camp.complete_reset(ep1).unwrap();
        assert_eq!(ep2, 2);
        assert_eq!(camp.snapshot(), (CampaignPhase::Idle, 2, 0));

        let ep3 = camp.arm().unwrap();
        camp.abort();
        assert_eq!(camp.snapshot().0, CampaignPhase::Aborted);
        assert_eq!(camp.start(ep3), Err(FaultLabError::InvalidTransition));
        assert_eq!(camp.arm(), Err(FaultLabError::InvalidTransition));
    }
}
