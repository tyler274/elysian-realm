// SPDX-FileCopyrightText: Copyright 2026 Tyler Port
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Fail-closed ElyOS self-hosting cutover readiness gate and lock-free
//! absorbing [`AtomicCutoverLedger`].

use crate::tap::BPS_SCALE;

#[cfg(not(all(test, loom)))]
use core::sync::atomic::{AtomicU8, Ordering};
#[cfg(all(test, loom))]
use loom::sync::atomic::{AtomicU8, Ordering};

/// Inputs evaluated by the self-hosting cutover readiness gate.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CutoverInputs {
    /// Count of C / `*-sys` violations from `scripts/check-zero-c-deps.py`.
    pub zero_c_violations: u64,
    /// Whether ED25519 SSH commit signing verification passed.
    pub ed25519_signing_verified: bool,
    /// Whether DCO 1.1 `Signed-off-by` verification passed.
    pub dco_signoff_verified: bool,
    /// Whether strict `fsck` checks reported zero errors.
    pub strict_fsck_clean: bool,
    /// Observed TAP pass rate in basis points (`0..=10_000`).
    pub tap_pass_rate_bps: u16,
    /// Number of failing non-TODO TAP test points.
    pub tap_failures: u64,
    /// Whether the TAP stream emitted `Bail out!`.
    pub bailed_out: bool,
    /// Minimum required pass rate floor in basis points (`0..=10_000`).
    pub min_pass_rate_bps: u16,
}

/// Specific reason the self-hosting cutover gate refused readiness.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CutoverBlocker {
    /// One or more C / `*-sys` dependencies were detected.
    NonZeroCViolations,
    /// ED25519 SSH commit signing was not verified.
    UnsignedCommitsNotVerified,
    /// DCO 1.1 sign-off was not verified.
    DcoSignoffNotVerified,
    /// Strict `fsck` validation was not clean.
    FsckNotClean,
    /// One or more TAP test points failed.
    TapFailuresPresent,
    /// TAP stream emitted `Bail out!`.
    TapBailedOut,
    /// Observed TAP pass rate fell below the configured floor (or exceeded 100%).
    PassRateBelowFloor,
}

/// Verdict emitted by [`evaluate_cutover`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CutoverVerdict {
    /// Every self-hosting cutover requirement passed.
    Ready,
    /// Cutover refused with the complete list of active blockers.
    Blocked(Vec<CutoverBlocker>),
}

/// Zero-allocation fail-closed scalar predicate for cutover readiness.
#[must_use]
#[allow(clippy::too_many_arguments)]
pub const fn cutover_allowed_scalar(
    zero_c_violations: u64,
    ed25519_signing_verified: bool,
    dco_signoff_verified: bool,
    strict_fsck_clean: bool,
    tap_pass_rate_bps: u16,
    tap_failures: u64,
    bailed_out: bool,
    min_pass_rate_bps: u16,
) -> bool {
    zero_c_violations == 0
        && ed25519_signing_verified
        && dco_signoff_verified
        && strict_fsck_clean
        && tap_failures == 0
        && !bailed_out
        && tap_pass_rate_bps <= BPS_SCALE
        && min_pass_rate_bps <= BPS_SCALE
        && tap_pass_rate_bps >= min_pass_rate_bps
}

/// Evaluate all cutover requirements and collect every active blocker.
#[must_use]
pub fn evaluate_cutover(inputs: &CutoverInputs) -> CutoverVerdict {
    let mut blockers = Vec::new();
    if inputs.zero_c_violations != 0 {
        blockers.push(CutoverBlocker::NonZeroCViolations);
    }
    if !inputs.ed25519_signing_verified {
        blockers.push(CutoverBlocker::UnsignedCommitsNotVerified);
    }
    if !inputs.dco_signoff_verified {
        blockers.push(CutoverBlocker::DcoSignoffNotVerified);
    }
    if !inputs.strict_fsck_clean {
        blockers.push(CutoverBlocker::FsckNotClean);
    }
    if inputs.tap_failures != 0 {
        blockers.push(CutoverBlocker::TapFailuresPresent);
    }
    if inputs.bailed_out {
        blockers.push(CutoverBlocker::TapBailedOut);
    }
    if inputs.tap_pass_rate_bps > BPS_SCALE
        || inputs.min_pass_rate_bps > BPS_SCALE
        || inputs.tap_pass_rate_bps < inputs.min_pass_rate_bps
    {
        blockers.push(CutoverBlocker::PassRateBelowFloor);
    }
    if blockers.is_empty() {
        CutoverVerdict::Ready
    } else {
        CutoverVerdict::Blocked(blockers)
    }
}

/// Lifecycle state stored inside [`AtomicCutoverLedger`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum LedgerState {
    /// No cutover evaluation has started.
    Pending = 0,
    /// Exactly one thread holds exclusive evaluation ownership.
    Evaluating = 1,
    /// Absorbing terminal state: cutover approved.
    Ready = 2,
    /// Absorbing terminal state: cutover blocked.
    Blocked = 3,
}

impl LedgerState {
    const fn from_u8(v: u8) -> Self {
        match v {
            0 => Self::Pending,
            1 => Self::Evaluating,
            2 => Self::Ready,
            _ => Self::Blocked,
        }
    }
}

/// Lock-free single-word cutover ledger with exclusive evaluation acquisition
/// and absorbing terminal states (`Ready` / `Blocked`).
pub struct AtomicCutoverLedger {
    state: AtomicU8,
}

impl Default for AtomicCutoverLedger {
    fn default() -> Self {
        Self::new()
    }
}

impl AtomicCutoverLedger {
    /// Create a new ledger in [`LedgerState::Pending`].
    #[must_use]
    pub fn new() -> Self {
        Self {
            state: AtomicU8::new(LedgerState::Pending as u8),
        }
    }

    /// Observe the current ledger state with acquire ordering.
    #[must_use]
    pub fn state(&self) -> LedgerState {
        LedgerState::from_u8(self.state.load(Ordering::Acquire))
    }

    /// Atomically transition `Pending -> Evaluating`.
    ///
    /// Returns `true` for the single winning thread.
    #[must_use]
    pub fn try_begin_eval(&self) -> bool {
        self.state
            .compare_exchange(
                LedgerState::Pending as u8,
                LedgerState::Evaluating as u8,
                Ordering::AcqRel,
                Ordering::Acquire,
            )
            .is_ok()
    }

    /// Atomically commit `Evaluating -> Ready`.
    ///
    /// Fails closed (returns `false`) unless the ledger is currently
    /// [`LedgerState::Evaluating`].
    #[must_use]
    pub fn commit_ready(&self) -> bool {
        self.state
            .compare_exchange(
                LedgerState::Evaluating as u8,
                LedgerState::Ready as u8,
                Ordering::AcqRel,
                Ordering::Acquire,
            )
            .is_ok()
    }

    /// Atomically transition `Pending | Evaluating -> Blocked`.
    ///
    /// Never overwrites an already-committed [`LedgerState::Ready`] or
    /// [`LedgerState::Blocked`] state.
    #[must_use]
    pub fn commit_blocked(&self) -> bool {
        let mut cur = self.state.load(Ordering::Acquire);
        loop {
            if cur == LedgerState::Ready as u8 || cur == LedgerState::Blocked as u8 {
                return false;
            }
            match self.state.compare_exchange(
                cur,
                LedgerState::Blocked as u8,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => return true,
                Err(actual) => cur = actual,
            }
        }
    }
}

#[cfg(all(test, not(loom)))]
mod tests {
    use super::*;

    fn green_inputs() -> CutoverInputs {
        CutoverInputs {
            zero_c_violations: 0,
            ed25519_signing_verified: true,
            dco_signoff_verified: true,
            strict_fsck_clean: true,
            tap_pass_rate_bps: 10_000,
            tap_failures: 0,
            bailed_out: false,
            min_pass_rate_bps: 9_500,
        }
    }

    #[test]
    fn ready_only_when_every_gate_is_green() {
        let inputs = green_inputs();
        assert_eq!(evaluate_cutover(&inputs), CutoverVerdict::Ready);
        assert!(cutover_allowed_scalar(
            0, true, true, true, 10_000, 0, false, 9_500
        ));

        let blocked = CutoverInputs {
            zero_c_violations: 1,
            ed25519_signing_verified: false,
            dco_signoff_verified: false,
            strict_fsck_clean: false,
            tap_pass_rate_bps: 8_000,
            tap_failures: 2,
            bailed_out: true,
            min_pass_rate_bps: 9_500,
        };
        assert_eq!(
            evaluate_cutover(&blocked),
            CutoverVerdict::Blocked(vec![
                CutoverBlocker::NonZeroCViolations,
                CutoverBlocker::UnsignedCommitsNotVerified,
                CutoverBlocker::DcoSignoffNotVerified,
                CutoverBlocker::FsckNotClean,
                CutoverBlocker::TapFailuresPresent,
                CutoverBlocker::TapBailedOut,
                CutoverBlocker::PassRateBelowFloor,
            ])
        );
    }

    #[test]
    fn ledger_states_are_absorbing() {
        let ledger = AtomicCutoverLedger::new();
        assert_eq!(ledger.state(), LedgerState::Pending);
        assert!(ledger.try_begin_eval());
        assert!(!ledger.try_begin_eval());
        assert!(ledger.commit_ready());
        assert!(!ledger.commit_blocked());
        assert!(!ledger.commit_ready());
        assert_eq!(ledger.state(), LedgerState::Ready);

        let blocked_ledger = AtomicCutoverLedger::new();
        assert!(blocked_ledger.commit_blocked());
        assert!(!blocked_ledger.try_begin_eval());
        assert!(!blocked_ledger.commit_ready());
        assert_eq!(blocked_ledger.state(), LedgerState::Blocked);
    }
}

#[cfg(all(test, loom))]
mod loom_tests {
    use super::*;
    use loom::sync::Arc;
    use loom::thread;

    #[test]
    fn loom_exclusive_eval_and_absorbing_commit() {
        loom::model(|| {
            let ledger = Arc::new(AtomicCutoverLedger::new());
            let l1 = Arc::clone(&ledger);
            let l2 = Arc::clone(&ledger);

            let t1 = thread::spawn(move || {
                if l1.try_begin_eval() {
                    let committed = l1.commit_ready();
                    (true, committed)
                } else {
                    (false, l1.commit_blocked())
                }
            });
            let t2 = thread::spawn(move || {
                if l2.try_begin_eval() {
                    let committed = l2.commit_blocked();
                    (true, committed)
                } else {
                    (false, l2.commit_ready())
                }
            });

            let (w1, _c1) = t1.join().expect("thread 1");
            let (w2, _c2) = t2.join().expect("thread 2");
            assert!(w1 ^ w2, "exactly one thread must acquire Evaluating");
            let final_state = ledger.state();
            assert!(
                final_state == LedgerState::Ready || final_state == LedgerState::Blocked,
                "final state must be terminal: {final_state:?}"
            );
        });
    }
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    #[kani::proof]
    fn kani_cutover_fails_closed() {
        let zero_c: u64 = kani::any();
        let signed: bool = kani::any();
        let dco: bool = kani::any();
        let fsck: bool = kani::any();
        let rate: u16 = kani::any();
        let fails: u64 = kani::any();
        let bail: bool = kani::any();
        let floor: u16 = kani::any();

        if cutover_allowed_scalar(zero_c, signed, dco, fsck, rate, fails, bail, floor) {
            assert!(zero_c == 0);
            assert!(signed);
            assert!(dco);
            assert!(fsck);
            assert!(fails == 0);
            assert!(!bail);
            assert!(rate >= floor);
            assert!(rate <= BPS_SCALE);
            assert!(floor <= BPS_SCALE);
        }
    }
}
