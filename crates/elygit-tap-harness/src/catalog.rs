// SPDX-FileCopyrightText: Copyright 2026 Tyler Port
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Upstream Git `t/*.sh` conformance suite catalog and monotonic pass-rate
//! ratchet.
//!
//! Unexecuted upstream POSIX shell suites are recorded honestly as `Skipped`
//! rather than fabricated as passing.

use crate::HarnessError;
use crate::tap::BPS_SCALE;

/// Status rank ordered strictly from worst (`Fail`) to best (`Pass`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SuiteStatus {
    /// Suite failed.
    Fail,
    /// Suite has not yet been executed in this harness.
    Skipped,
    /// Known expected failure pending implementation or upstream fix.
    Xfail,
    /// Suite executed and passed.
    Pass,
}

impl SuiteStatus {
    /// Monotonic ordering rank (`Fail=0 < Skipped=1 < Xfail=2 < Pass=3`).
    #[must_use]
    pub const fn rank(self) -> u8 {
        match self {
            Self::Fail => 0,
            Self::Skipped => 1,
            Self::Xfail => 2,
            Self::Pass => 3,
        }
    }
}

/// Functional category mirroring upstream Git's `t/` directory layout.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SuiteCategory {
    /// Fundamental plumbing, object storage, and hashing (`t0000`–`t1999`).
    Core,
    /// Porcelain CLI behavior (`t2000`–`t3999`).
    Cli,
    /// Diff, merge, rebase, cherry-pick, and patch (`t4000`–`t6999`).
    Merge,
    /// Wire protocols, smart HTTP/2, and SSH (`t5000`–`t5999`).
    Transport,
    /// Commit/tag signing and verification (`t7500`–`t7699`).
    Signing,
    /// Security, fsck, and path traversal hardening.
    Security,
}

/// Workspace crate owning a given suite family.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TargetCrate {
    /// `elygit-core`.
    ElygitCore,
    /// `elygit`.
    Elygit,
    /// `elygit-merge`.
    ElygitMerge,
    /// `elygit-transport`.
    ElygitTransport,
    /// `elygit-tap-harness`.
    ElygitTapHarness,
}

/// Catalog entry representing an upstream Git `t/*.sh` suite family.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GitTestSuiteEntry {
    /// Upstream suite identifier (for example `"t0000"`).
    pub id: &'static str,
    /// Upstream test script filename.
    pub name: &'static str,
    /// Functional suite category.
    pub category: SuiteCategory,
    /// Current honest execution status.
    pub status: SuiteStatus,
    /// Owning ElyGit crate.
    pub target_crate: TargetCrate,
    /// Concise provenance or skip rationale.
    pub note: &'static str,
}

/// Representative upstream Git `t/*.sh` conformance catalog.
///
/// Entries reflect actual execution status in this repository: upstream POSIX
/// shell scripts are marked `Skipped` until the full `t/*.sh` shell harness is
/// wired against a standalone `elygit` build (see `formal/elygit-tap-ratchet.json`).
pub const UPSTREAM_GIT_SUITE_CATALOG: &[GitTestSuiteEntry] = &[
    GitTestSuiteEntry {
        id: "t0000",
        name: "t0000-basic.sh",
        category: SuiteCategory::Core,
        status: SuiteStatus::Skipped,
        target_crate: TargetCrate::ElygitCore,
        note: "upstream POSIX script pending full shell runner; covered partially by differential probes",
    },
    GitTestSuiteEntry {
        id: "t1000",
        name: "t1000-read-tree-m-3way.sh",
        category: SuiteCategory::Core,
        status: SuiteStatus::Skipped,
        target_crate: TargetCrate::ElygitCore,
        note: "upstream POSIX script pending full shell runner",
    },
    GitTestSuiteEntry {
        id: "t1400",
        name: "t1400-update-ref.sh",
        category: SuiteCategory::Core,
        status: SuiteStatus::Skipped,
        target_crate: TargetCrate::ElygitCore,
        note: "upstream POSIX script pending full shell runner; ref rules probed in-crate",
    },
    GitTestSuiteEntry {
        id: "t1450",
        name: "t1450-fsck.sh",
        category: SuiteCategory::Security,
        status: SuiteStatus::Skipped,
        target_crate: TargetCrate::ElygitCore,
        note: "upstream POSIX script pending full shell runner; strict fsck probed in-crate",
    },
    GitTestSuiteEntry {
        id: "t2000",
        name: "t2000-conflict-operations.sh",
        category: SuiteCategory::Cli,
        status: SuiteStatus::Skipped,
        target_crate: TargetCrate::Elygit,
        note: "upstream POSIX script pending full shell runner",
    },
    GitTestSuiteEntry {
        id: "t3400",
        name: "t3400-rebase.sh",
        category: SuiteCategory::Merge,
        status: SuiteStatus::Skipped,
        target_crate: TargetCrate::ElygitMerge,
        note: "upstream POSIX script pending full shell runner",
    },
    GitTestSuiteEntry {
        id: "t4010",
        name: "t4010-diff-pathspec.sh",
        category: SuiteCategory::Merge,
        status: SuiteStatus::Skipped,
        target_crate: TargetCrate::ElygitMerge,
        note: "upstream POSIX script pending full shell runner; unified diff probed in-crate",
    },
    GitTestSuiteEntry {
        id: "t5400",
        name: "t5400-send-pack.sh",
        category: SuiteCategory::Transport,
        status: SuiteStatus::Skipped,
        target_crate: TargetCrate::ElygitTransport,
        note: "upstream POSIX script pending full shell runner",
    },
    GitTestSuiteEntry {
        id: "t5702",
        name: "t5702-protocol-v2.sh",
        category: SuiteCategory::Transport,
        status: SuiteStatus::Skipped,
        target_crate: TargetCrate::ElygitTransport,
        note: "upstream POSIX script pending full shell runner; pkt-line v2 probed in-crate",
    },
    GitTestSuiteEntry {
        id: "t6400",
        name: "t6400-merge-df.sh",
        category: SuiteCategory::Merge,
        status: SuiteStatus::Skipped,
        target_crate: TargetCrate::ElygitMerge,
        note: "upstream POSIX script pending full shell runner",
    },
    GitTestSuiteEntry {
        id: "t7510",
        name: "t7510-signed-commit.sh",
        category: SuiteCategory::Signing,
        status: SuiteStatus::Skipped,
        target_crate: TargetCrate::Elygit,
        note: "upstream POSIX script pending full shell runner; ED25519 SSH signing lives in elygit",
    },
    GitTestSuiteEntry {
        id: "t9901",
        name: "t9901-git-web--browse.sh",
        category: SuiteCategory::Cli,
        status: SuiteStatus::Skipped,
        target_crate: TargetCrate::ElygitTapHarness,
        note: "non-essential helper script deferred",
    },
];

/// Aggregate counts for a ratchet baseline or observed run.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RatchetBaseline {
    /// Number of passing tests/suites.
    pub passed: u64,
    /// Number of failing tests/suites.
    pub failed: u64,
    /// Number of expected failures (`# TODO` / `xfail`).
    pub xfail: u64,
    /// Number of skipped tests/suites.
    pub skipped: u64,
    /// Observed pass rate in basis points (`0..=10_000`).
    pub pass_rate_bps: u16,
    /// Minimum required pass rate floor in basis points (`0..=10_000`).
    pub min_pass_rate_bps: u16,
    /// Whether the observed run emitted `Bail out!`.
    pub bailed_out: bool,
}

/// Result of comparing an observed snapshot against a baseline ratchet.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RatchetComparison {
    /// Change in passing count (`observed - baseline`).
    pub pass_delta: i128,
    /// Change in failing count (`observed - baseline`).
    pub fail_delta: i128,
    /// Change in pass rate basis points (`observed - baseline`).
    pub rate_bps_delta: i32,
}

/// Zero-allocation monotonic ratchet predicate used by Kani and runtime checks.
#[must_use]
#[allow(clippy::too_many_arguments)]
pub const fn ratchet_step_allowed(
    base_pass: u64,
    base_fail: u64,
    base_rate_bps: u16,
    obs_pass: u64,
    obs_fail: u64,
    obs_rate_bps: u16,
    min_rate_bps: u16,
    bailed_out: bool,
) -> bool {
    if bailed_out {
        return false;
    }
    if obs_rate_bps > BPS_SCALE || base_rate_bps > BPS_SCALE || min_rate_bps > BPS_SCALE {
        return false;
    }
    if obs_fail > base_fail {
        return false;
    }
    if obs_pass < base_pass {
        return false;
    }
    if obs_rate_bps < base_rate_bps {
        return false;
    }
    obs_rate_bps >= min_rate_bps
}

/// Compare an observed snapshot against a baseline, failing closed on any
/// regression or invalid basis-point value.
pub fn compare_ratchet(
    baseline: &RatchetBaseline,
    observed: &RatchetBaseline,
) -> Result<RatchetComparison, HarnessError> {
    if baseline.pass_rate_bps > BPS_SCALE
        || observed.pass_rate_bps > BPS_SCALE
        || baseline.min_pass_rate_bps > BPS_SCALE
        || observed.min_pass_rate_bps > BPS_SCALE
    {
        return Err(HarnessError::InvalidRatchet(
            "pass_rate_bps must be within 0..=10000".to_string(),
        ));
    }
    let min_floor = if observed.min_pass_rate_bps > baseline.min_pass_rate_bps {
        observed.min_pass_rate_bps
    } else {
        baseline.min_pass_rate_bps
    };
    if !ratchet_step_allowed(
        baseline.passed,
        baseline.failed,
        baseline.pass_rate_bps,
        observed.passed,
        observed.failed,
        observed.pass_rate_bps,
        min_floor,
        observed.bailed_out,
    ) {
        return Err(HarnessError::RatchetRegression(format!(
            "baseline(pass={}, fail={}, rate={}bps) vs observed(pass={}, fail={}, rate={}bps, floor={}bps, bail={})",
            baseline.passed,
            baseline.failed,
            baseline.pass_rate_bps,
            observed.passed,
            observed.failed,
            observed.pass_rate_bps,
            min_floor,
            observed.bailed_out
        )));
    }
    Ok(RatchetComparison {
        pass_delta: i128::from(observed.passed) - i128::from(baseline.passed),
        fail_delta: i128::from(observed.failed) - i128::from(baseline.failed),
        rate_bps_delta: i32::from(observed.pass_rate_bps) - i32::from(baseline.pass_rate_bps),
    })
}

/// Count statuses across [`UPSTREAM_GIT_SUITE_CATALOG`].
#[must_use]
pub fn catalog_status_counts() -> (u64, u64, u64, u64) {
    let mut pass = 0u64;
    let mut fail = 0u64;
    let mut xfail = 0u64;
    let mut skipped = 0u64;
    for entry in UPSTREAM_GIT_SUITE_CATALOG {
        match entry.status {
            SuiteStatus::Pass => pass += 1,
            SuiteStatus::Fail => fail += 1,
            SuiteStatus::Xfail => xfail += 1,
            SuiteStatus::Skipped => skipped += 1,
        }
    }
    (pass, fail, xfail, skipped)
}

#[cfg(all(test, not(loom)))]
mod tests {
    use super::*;

    #[test]
    fn catalog_has_unique_ids_and_honest_statuses() {
        let mut seen = std::collections::BTreeSet::new();
        for entry in UPSTREAM_GIT_SUITE_CATALOG {
            assert!(seen.insert(entry.id), "duplicate suite id {}", entry.id);
            assert!(!entry.name.is_empty());
            assert!(!entry.note.is_empty());
        }
        let (pass, fail, _xfail, skipped) = catalog_status_counts();
        assert_eq!(pass, 0);
        assert_eq!(fail, 0);
        assert_eq!(skipped, UPSTREAM_GIT_SUITE_CATALOG.len() as u64);
    }

    #[test]
    fn ratchet_allows_improvement_and_rejects_regression() {
        let base = RatchetBaseline {
            passed: 5,
            failed: 0,
            xfail: 0,
            skipped: 12,
            pass_rate_bps: 10_000,
            min_pass_rate_bps: 10_000,
            bailed_out: false,
        };
        let improved = RatchetBaseline {
            passed: 6,
            skipped: 11,
            ..base
        };
        let cmp = compare_ratchet(&base, &improved).expect("improvement allowed");
        assert_eq!(cmp.pass_delta, 1);
        assert_eq!(cmp.fail_delta, 0);

        let regressed_fail = RatchetBaseline { failed: 1, ..base };
        assert!(matches!(
            compare_ratchet(&base, &regressed_fail),
            Err(HarnessError::RatchetRegression(_))
        ));

        let regressed_pass = RatchetBaseline { passed: 4, ..base };
        assert!(matches!(
            compare_ratchet(&base, &regressed_pass),
            Err(HarnessError::RatchetRegression(_))
        ));

        let bailed = RatchetBaseline {
            bailed_out: true,
            ..base
        };
        assert!(matches!(
            compare_ratchet(&base, &bailed),
            Err(HarnessError::RatchetRegression(_))
        ));

        let invalid = RatchetBaseline {
            pass_rate_bps: 10_001,
            ..base
        };
        assert!(matches!(
            compare_ratchet(&base, &invalid),
            Err(HarnessError::InvalidRatchet(_))
        ));
    }
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    #[kani::proof]
    fn kani_ratchet_step_monotonic() {
        let bp: u64 = kani::any();
        let bf: u64 = kani::any();
        let br: u16 = kani::any();
        let op: u64 = kani::any();
        let of: u64 = kani::any();
        let or: u16 = kani::any();
        let floor: u16 = kani::any();
        let bail: bool = kani::any();
        if ratchet_step_allowed(bp, bf, br, op, of, or, floor, bail) {
            assert!(!bail);
            assert!(op >= bp);
            assert!(of <= bf);
            assert!(or >= br);
            assert!(or >= floor);
            assert!(or <= BPS_SCALE);
        }
    }
}
