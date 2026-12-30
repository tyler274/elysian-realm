//! End-to-end adversarial regression and golden oracle tests for `elynix-typed-audit`.

use elynix_hs::{default_fixtures, format_oracle_json, run_differential_oracle};
use elynix_typed_audit::{
    AtomicAuditLatch, check_lsp_header_bounds, is_valid_json_rpc_numeric_id, run_full_audit,
};

#[test]
fn full_m48_adversarial_audit_suite_passes() {
    let summary = run_full_audit().expect("M48.5 audit suite must pass");
    assert!(summary.typed_ir_checks >= 12);
    assert!(summary.rs_dsl_checks >= 3);
    assert!(summary.dep_checks >= 8);
    assert!(summary.hs_checks >= 9);
    assert_eq!(
        summary.oracle_fixtures_matched as usize,
        default_fixtures().len()
    );
}

#[test]
fn differential_oracle_matches_committed_golden() {
    let expected = include_str!("../../../../../tests/typed-elynix-drv-oracle.json");
    let report = run_differential_oracle(None).expect("oracle report");
    let actual = format_oracle_json(&report);
    assert_eq!(actual.trim(), expected.trim());
}

#[test]
fn audit_latch_and_lsp_guards_behave_strictly() {
    let latch = AtomicAuditLatch::new();
    let (c, e, f) = latch.record_pass();
    assert_eq!((c, e, f), (1, 1, false));
    latch.latch_fault();
    let (c2, e2, f2) = latch.record_pass();
    assert_eq!((c2, e2, f2), (2, 2, true));

    assert!(check_lsp_header_bounds(0, 0));
    assert!(!check_lsp_header_bounds(65, 16));
    assert!(!check_lsp_header_bounds(1, 5000));
    assert!(is_valid_json_rpc_numeric_id(b"0"));
    assert!(is_valid_json_rpc_numeric_id(b"-42"));
    assert!(!is_valid_json_rpc_numeric_id(b""));
    assert!(!is_valid_json_rpc_numeric_id(b"-"));
    assert!(!is_valid_json_rpc_numeric_id(b"---1"));
    assert!(!is_valid_json_rpc_numeric_id(b"12a"));
}
