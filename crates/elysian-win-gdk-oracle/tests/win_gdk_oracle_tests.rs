//! Integration tests for `elysian-win-gdk-oracle`.

use elysian_win_gdk_oracle::{
    AtomicOracleLatch, ExternalOraclePolicy, ExternalOracleStatus, MODE1_CHECK_COUNT, OracleError,
    build_synthetic_pe64, is_confined_prefix, is_valid_sha256_hex, parse_pe64_header,
    run_mode1_synthetic_oracle, validate_external_policy,
};

#[test]
fn mode1_synthetic_oracle_passes_all_checks() {
    let summary = run_mode1_synthetic_oracle().expect("Mode-1 oracle must pass");
    assert_eq!(summary.total_checks, MODE1_CHECK_COUNT);
    assert_eq!(summary.passed_checks, MODE1_CHECK_COUNT);
    assert_eq!(summary.failed_checks, 0);
    assert!(summary.all_passed);
}

#[test]
fn pe64_parser_rejects_malformed_inputs() {
    let good = build_synthetic_pe64(3, 0x2000, 0x1_4000_0000);
    let parsed = parse_pe64_header(&good).unwrap();
    assert_eq!(parsed.section_count, 3);
    assert_eq!(parsed.entry_rva, 0x2000);

    // Bad DOS magic.
    let mut bad_mz = good.clone();
    bad_mz[0] = 0;
    assert_eq!(parse_pe64_header(&bad_mz), Err(OracleError::InvalidPe64));

    // Bad NT signature.
    let mut bad_nt = good.clone();
    bad_nt[0x40] = 0;
    assert_eq!(parse_pe64_header(&bad_nt), Err(OracleError::InvalidPe64));

    // Wrong machine (x86 instead of amd64).
    let mut bad_mach = good.clone();
    bad_mach[0x44] = 0x4C;
    bad_mach[0x45] = 0x01;
    assert_eq!(parse_pe64_header(&bad_mach), Err(OracleError::InvalidPe64));

    // Out-of-bounds e_lfanew.
    let mut bad_lfa = good;
    bad_lfa[0x3C..0x40].copy_from_slice(&0xFFFF_0000u32.to_le_bytes());
    assert_eq!(parse_pe64_header(&bad_lfa), Err(OracleError::InvalidPe64));
}

#[test]
fn mode2_confinement_policy_fails_closed() {
    let sha = "a".repeat(64);
    let ok = ExternalOraclePolicy {
        prefix_path: "/agents/elysian/host/tmp/w98e-prefix",
        expected_sha256: &sha,
        allow_network: false,
        read_only_bind: true,
    };
    assert_eq!(
        validate_external_policy(&ok),
        Ok(ExternalOracleStatus::ValidatedForRun)
    );

    assert!(!is_confined_prefix("/tmp/escape"));
    assert!(!is_confined_prefix("/boot/efi"));
    assert!(!is_confined_prefix("/agents/elysian/host/tmp/../escape"));
    assert!(!is_confined_prefix("/agents/elysian/host/tmp//double"));
    assert!(!is_confined_prefix("/agents/elysian/host/tmp/./dot"));
    assert!(!is_confined_prefix("/agents/elysian/host/tmp/sub/."));
    assert!(!is_valid_sha256_hex("deadbeef"));
    assert!(!is_valid_sha256_hex(&"A".repeat(64)));

    assert_eq!(
        validate_external_policy(&ExternalOraclePolicy {
            allow_network: true,
            ..ok
        }),
        Err(OracleError::IsolationViolated)
    );
    assert_eq!(
        validate_external_policy(&ExternalOraclePolicy {
            read_only_bind: false,
            ..ok
        }),
        Err(OracleError::IsolationViolated)
    );
}

#[test]
fn oracle_latch_fault_is_absorbing() {
    let latch = AtomicOracleLatch::new();
    assert_eq!(latch.snapshot(), (false, 0));
    latch.record_run();
    latch.latch_fault();
    latch.record_run();
    assert_eq!(latch.snapshot(), (true, 2));
}
