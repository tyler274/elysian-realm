//! Lock-free single-word differential oracle status latch (`DAB-1560`).
//!
//! Packs `(state: 3 bits, epoch: 61 bits)` into one `AtomicU64` with absorbing
//! `RegressionDetected` state until explicit reset.

#[cfg(not(all(test, loom)))]
use core::sync::atomic::{AtomicU64, Ordering};
#[cfg(all(test, loom))]
use loom::sync::atomic::{AtomicU64, Ordering};

/// Lifecycle state stored inside [`AtomicOracleLatch`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum OracleLatchState {
    /// Idle and ready to start a differential run.
    Idle = 0,
    /// Differential run currently executing.
    Running = 1,
    /// Differential run passed with zero regressions.
    Passed = 2,
    /// External oracle binary or hardware absent (`env_blocked` / `hardware_blocked`).
    EnvBlocked = 3,
    /// Absorbing regression state blocking promotion until reset.
    RegressionDetected = 4,
}

impl OracleLatchState {
    const fn from_bits(bits: u8) -> Self {
        match bits & 0x7 {
            1 => Self::Running,
            2 => Self::Passed,
            3 => Self::EnvBlocked,
            4 => Self::RegressionDetected,
            _ => Self::Idle,
        }
    }
}

/// Errors produced by [`AtomicOracleLatch`] transitions.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OracleLatchError {
    /// Transition disallowed in current state.
    InvalidState,
    /// Monotonic epoch reached [`MAX_ORACLE_EPOCH`].
    EpochExhausted,
}

/// Bitmask for the 3-bit [`OracleLatchState`] field.
pub const ORACLE_STATE_MASK: u64 = 0x7;
/// Bit shift for the 61-bit monotonic epoch.
pub const ORACLE_EPOCH_SHIFT: u32 = 3;
/// Maximum representable 61-bit monotonic epoch.
pub const MAX_ORACLE_EPOCH: u64 = 0x1FFF_FFFF_FFFF_FFFF;

/// Packs `(state, epoch)` into one atomic word.
#[inline]
#[must_use]
pub const fn pack_oracle_word(state: OracleLatchState, epoch: u64) -> u64 {
    ((epoch & MAX_ORACLE_EPOCH) << ORACLE_EPOCH_SHIFT) | (state as u64)
}

/// Unpacks one atomic word into `(state, epoch)`.
#[inline]
#[must_use]
pub const fn unpack_oracle_word(word: u64) -> (OracleLatchState, u64) {
    (
        OracleLatchState::from_bits((word & ORACLE_STATE_MASK) as u8),
        word >> ORACLE_EPOCH_SHIFT,
    )
}

/// Single-word lock-free status latch for differential oracle runs.
pub struct AtomicOracleLatch {
    word: AtomicU64,
}

impl Default for AtomicOracleLatch {
    fn default() -> Self {
        Self::new()
    }
}

impl AtomicOracleLatch {
    /// Creates an `Idle` latch at epoch `0`.
    #[cfg(not(all(test, loom)))]
    #[must_use]
    pub const fn new() -> Self {
        Self {
            word: AtomicU64::new(0),
        }
    }

    /// Creates an `Idle` latch at epoch `0` under Loom.
    #[cfg(all(test, loom))]
    #[must_use]
    pub fn new() -> Self {
        Self {
            word: AtomicU64::new(0),
        }
    }

    /// Returns a coherent `(state, epoch)` snapshot.
    #[inline]
    #[must_use]
    pub fn snapshot(&self) -> (OracleLatchState, u64) {
        unpack_oracle_word(self.word.load(Ordering::Acquire))
    }

    /// Starts a run (`Idle -> Running`), incrementing epoch monotonically.
    pub fn start_run(&self) -> Result<u64, OracleLatchError> {
        let mut cur = self.word.load(Ordering::Acquire);
        loop {
            let (state, epoch) = unpack_oracle_word(cur);
            if state != OracleLatchState::Idle {
                return Err(OracleLatchError::InvalidState);
            }
            if epoch >= MAX_ORACLE_EPOCH {
                return Err(OracleLatchError::EpochExhausted);
            }
            let next_epoch = epoch + 1;
            let next = pack_oracle_word(OracleLatchState::Running, next_epoch);
            match self
                .word
                .compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Acquire)
            {
                Ok(_) => return Ok(next_epoch),
                Err(actual) => cur = actual,
            }
        }
    }

    /// Marks a running job `Passed` (never overrides `RegressionDetected`).
    pub fn finish_passed(&self) -> Result<u64, OracleLatchError> {
        let mut cur = self.word.load(Ordering::Acquire);
        loop {
            let (state, epoch) = unpack_oracle_word(cur);
            if state != OracleLatchState::Running {
                return Err(OracleLatchError::InvalidState);
            }
            let next = pack_oracle_word(OracleLatchState::Passed, epoch);
            match self
                .word
                .compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Acquire)
            {
                Ok(_) => return Ok(epoch),
                Err(actual) => cur = actual,
            }
        }
    }

    /// Absorbing regression latch: forces `RegressionDetected`.
    pub fn latch_regression(&self) -> u64 {
        let mut cur = self.word.load(Ordering::Acquire);
        loop {
            let (_, epoch) = unpack_oracle_word(cur);
            let next = pack_oracle_word(OracleLatchState::RegressionDetected, epoch);
            match self
                .word
                .compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Acquire)
            {
                Ok(_) => return epoch,
                Err(actual) => cur = actual,
            }
        }
    }

    /// Resets any non-running terminal state back to `Idle` with a fresh epoch.
    pub fn reset(&self) -> Result<u64, OracleLatchError> {
        let mut cur = self.word.load(Ordering::Acquire);
        loop {
            let (state, epoch) = unpack_oracle_word(cur);
            if state == OracleLatchState::Running {
                return Err(OracleLatchError::InvalidState);
            }
            if epoch >= MAX_ORACLE_EPOCH {
                return Err(OracleLatchError::EpochExhausted);
            }
            let next_epoch = epoch + 1;
            let next = pack_oracle_word(OracleLatchState::Idle, next_epoch);
            match self
                .word
                .compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Acquire)
            {
                Ok(_) => return Ok(next_epoch),
                Err(actual) => cur = actual,
            }
        }
    }
}

#[cfg(test)]
mod tests {
    #[cfg(not(loom))]
    use super::*;
    use crate::baseline::{
        RatchetError, SuiteSnapshot, SuiteStatus, is_safe_icd_name, ratchet_suite_counts,
    };
    use crate::trace::{
        CUDA_POISON_HANDLE, DifferentialVerdict, TraceCallRecord, compare_trace_sequences,
        is_safe_api_symbol,
    };

    #[test]
    fn trace_comparison_exact_and_divergences() {
        let r = [
            TraceCallRecord {
                seq: 0,
                symbol: "cuInit",
                return_code: 0,
                handle_digest: 1,
            },
            TraceCallRecord {
                seq: 1,
                symbol: "cuLaunchKernel",
                return_code: 0,
                handle_digest: 2,
            },
        ];
        assert_eq!(
            compare_trace_sequences(&r, &r),
            DifferentialVerdict::ExactMatch { events: 2 }
        );
        let mut bad_rc = r;
        bad_rc[1].return_code = 1;
        assert_eq!(
            compare_trace_sequences(&r, &bad_rc),
            DifferentialVerdict::ReturnCodeMismatch {
                index: 1,
                expected: 0,
                actual: 1,
            }
        );
        let mut bad_sym = r;
        bad_sym[0].symbol = "cuDeviceGet";
        assert_eq!(
            compare_trace_sequences(&r, &bad_sym),
            DifferentialVerdict::SymbolMismatch { index: 0 }
        );
        let mut poisoned = r;
        poisoned[0].handle_digest = CUDA_POISON_HANDLE;
        assert_eq!(
            compare_trace_sequences(&r, &poisoned),
            DifferentialVerdict::InvalidTrace { index: 0 }
        );
        assert!(!is_safe_api_symbol("bad;inject"));
    }

    #[test]
    fn baseline_ratchet_and_icd_validation() {
        let base = SuiteSnapshot {
            status: SuiteStatus::Passed,
            passed: 10,
            failed: 0,
            ignored: 0,
        };
        assert!(ratchet_suite_counts(base, base).is_ok());
        assert_eq!(
            ratchet_suite_counts(base, SuiteSnapshot { passed: 9, ..base }),
            Err(RatchetError::PassedRegressed)
        );
        assert_eq!(
            ratchet_suite_counts(base, SuiteSnapshot { failed: 1, ..base }),
            Err(RatchetError::FailuresPresent)
        );
        assert_eq!(
            ratchet_suite_counts(
                base,
                SuiteSnapshot {
                    status: SuiteStatus::EnvBlocked,
                    ..base
                }
            ),
            Err(RatchetError::StatusRegressed)
        );
        assert!(is_safe_icd_name("nvidia_icd.json"));
        assert!(!is_safe_icd_name("../nvidia_icd.json"));
        assert!(!is_safe_icd_name("/etc/icd.json"));
    }

    #[cfg(not(loom))]
    #[test]
    fn oracle_latch_lifecycle() {
        let latch = AtomicOracleLatch::new();
        assert_eq!(latch.start_run().unwrap(), 1);
        assert!(latch.start_run().is_err());
        assert_eq!(latch.finish_passed().unwrap(), 1);
        assert_eq!(latch.latch_regression(), 1);
        assert!(latch.finish_passed().is_err());
        assert_eq!(latch.reset().unwrap(), 2);
    }
}
