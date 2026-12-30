// SPDX-FileCopyrightText: Copyright 2026 Tyler Port
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Integration test running real differential probes against host `git` and
//! validating the emitted TAP 14 stream, monotonic ratchet, and cutover gate.

use elygit_tap_harness::catalog::{RatchetBaseline, catalog_status_counts, compare_ratchet};
use elygit_tap_harness::cutover::{CutoverInputs, CutoverVerdict, evaluate_cutover};
use elygit_tap_harness::runner::run_differential_suite;

#[test]
fn differential_suite_emits_valid_tap14_and_passes_probes() {
    let (tap_text, stream) = run_differential_suite("git").expect("run differential suite");
    assert!(
        tap_text.starts_with("TAP version 14\n"),
        "missing TAP 14 header"
    );
    let summary = stream.summary();
    assert_eq!(summary.total, 4, "tap:\n{tap_text}");
    assert_eq!(summary.passed, 4, "tap:\n{tap_text}");
    assert_eq!(summary.failed, 0, "tap:\n{tap_text}");
    assert!(!summary.bailed_out, "tap:\n{tap_text}");
    assert_eq!(summary.pass_rate_bps, 10_000, "tap:\n{tap_text}");

    let (_cat_pass, _cat_fail, cat_xfail, cat_skipped) = catalog_status_counts();
    let baseline = RatchetBaseline {
        passed: summary.passed,
        failed: 0,
        xfail: cat_xfail,
        skipped: cat_skipped,
        pass_rate_bps: 10_000,
        min_pass_rate_bps: 10_000,
        bailed_out: false,
    };
    let cmp = compare_ratchet(&baseline, &baseline).expect("self-comparison passes");
    assert_eq!(cmp.pass_delta, 0);
    assert_eq!(cmp.fail_delta, 0);
    assert_eq!(cmp.rate_bps_delta, 0);

    // Cutover gate stays Ready only when all upstream preconditions hold.
    let verdict = evaluate_cutover(&CutoverInputs {
        zero_c_violations: 0,
        ed25519_signing_verified: true,
        dco_signoff_verified: true,
        strict_fsck_clean: true,
        tap_pass_rate_bps: summary.pass_rate_bps,
        tap_failures: summary.failed,
        bailed_out: summary.bailed_out,
        min_pass_rate_bps: 10_000,
    });
    assert_eq!(verdict, CutoverVerdict::Ready);
}
