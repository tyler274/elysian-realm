//! Bounded Kani/CBMC harnesses for `elysian-zluda-oracle` (`0` `kani::assume`).

use crate::baseline::{RatchetError, SuiteSnapshot, SuiteStatus, ratchet_suite_counts};
use crate::latch::{MAX_ORACLE_EPOCH, OracleLatchState, pack_oracle_word, unpack_oracle_word};

#[kani::proof]
fn proof_ratchet_forbids_failures_and_drops() {
    let base = SuiteSnapshot {
        status: SuiteStatus::Passed,
        passed: kani::any(),
        failed: 0,
        ignored: kani::any(),
    };
    let cur = SuiteSnapshot {
        status: match kani::any::<u8>() & 0x3 {
            0 => SuiteStatus::Passed,
            1 => SuiteStatus::EnvBlocked,
            2 => SuiteStatus::HardwareBlocked,
            _ => SuiteStatus::Failed,
        },
        passed: kani::any(),
        failed: kani::any(),
        ignored: kani::any(),
    };
    match ratchet_suite_counts(base, cur) {
        Ok(()) => {
            assert!(cur.failed == 0);
            assert!(cur.status == SuiteStatus::Passed);
            assert!(cur.passed >= base.passed);
            assert!(cur.ignored <= base.ignored);
        }
        Err(RatchetError::FailuresPresent) => {
            assert!(cur.failed > 0 || cur.status == SuiteStatus::Failed);
        }
        Err(RatchetError::StatusRegressed) => {
            assert!(cur.status != SuiteStatus::Passed);
        }
        Err(RatchetError::PassedRegressed) => {
            assert!(cur.passed < base.passed);
        }
        Err(RatchetError::IgnoredIncreased) => {
            assert!(cur.ignored > base.ignored);
        }
    }
}

#[kani::proof]
fn proof_oracle_latch_word_round_trip() {
    let s_raw: u8 = kani::any::<u8>() % 5;
    let state = match s_raw {
        0 => OracleLatchState::Idle,
        1 => OracleLatchState::Running,
        2 => OracleLatchState::Passed,
        3 => OracleLatchState::EnvBlocked,
        _ => OracleLatchState::RegressionDetected,
    };
    let epoch: u64 = kani::any::<u64>() & MAX_ORACLE_EPOCH;
    let word = pack_oracle_word(state, epoch);
    let (s2, e2) = unpack_oracle_word(word);
    assert!(s2 == state && e2 == epoch);
}
