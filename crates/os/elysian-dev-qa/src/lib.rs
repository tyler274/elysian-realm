//! Clean-room declarative user/developer QA probe suite, strict flat-JSON
//! output parser, non-regressing baseline scorer, and confined Mode 2 live
//! SSH/QEMU L1/L2 runner (`DAB-3454`, Milestone `M53.2`).

#![cfg_attr(not(any(test, loom, feature = "std")), no_std)]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod error;
pub mod latch;
pub mod metrics;
#[cfg(feature = "std")]
pub mod runner;
pub mod suite;

#[cfg(kani)]
mod kani_proofs;
#[cfg(all(test, loom))]
mod loom_tests;

pub use error::DevQaError;
pub use latch::{
    AtomicQaLatch, QA_COMPLETE_BIT, QA_EPOCH_MASK, QA_FAULT_BIT, QaLatchSnapshot, pack_qa_latch,
    unpack_qa_latch,
};
pub use metrics::{
    MAX_BASELINE_ENTRIES, MAX_BASELINE_JSON_BYTES, MAX_REPORT_JSON_BYTES, MAX_TOKEN_BYTES,
    QaBaselineEntry, QaBaselineFile, QaSample, QaScoreSummary, SuiteScore,
    compare_against_baseline, compute_score_bp, parse_baseline_json, parse_qa_report_json,
    summarize_scores,
};
#[cfg(feature = "std")]
pub use runner::{
    ALLOWLISTED_BIN_DIRS, ALLOWLISTED_BIN_NAMES, DENIED_PATH_PREFIXES, LiveRunOutcome,
    MAX_CAPTURE_BYTES, MAX_TIMEOUT_SECS, MIN_PORT, MIN_TIMEOUT_SECS, RunnerConfig,
    is_denied_prefix, is_safe_host, is_safe_probe_arg, is_safe_user, run_live_probe,
    validate_binary_path_policy, validate_isolated_path, validate_port_and_limits,
    validate_runner_config,
};
pub use suite::{
    ALL_SUITES, MAX_SCORE_BP, ProbeSpec, ProbeSuite, ProbeTarget, SCHEMA_VERSION, SUITE_COUNT,
    default_probe_specs,
};

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE_JSON: &[u8] = br#"{
        "schema_version": 1,
        "suite": "ssh_mux_latency",
        "target": "l1",
        "passed_checks": 20,
        "failed_checks": 0,
        "p95_latency_us": 42000,
        "idle_cpu_permille": 120,
        "idle_syscalls_per_sec": 180,
        "zombies": 0,
        "dropped_stdout": 0,
        "free_mib": 16384,
        "reboot_durability_ok": true
    }"#;

    #[test]
    fn default_specs_cover_all_six_suites() {
        let specs = default_probe_specs(ProbeTarget::L1);
        assert_eq!(specs.len(), SUITE_COUNT);
        let mut mask = 0u32;
        for spec in specs {
            mask |= 1u32 << spec.suite.bit_index();
            assert_eq!(spec.suite_arg, spec.suite.as_str());
            assert!(spec.timeout_secs >= 30);
        }
        assert_eq!(mask, (1u32 << SUITE_COUNT) - 1);
    }

    #[test]
    fn parse_valid_report_and_baseline_file() {
        let sample = parse_qa_report_json(SAMPLE_JSON).expect("valid report");
        assert_eq!(sample.suite, ProbeSuite::SshMuxLatency);
        assert_eq!(sample.target, ProbeTarget::L1);
        assert_eq!(sample.passed_checks, 20);
        assert_eq!(sample.p95_latency_us, 42_000);
        assert!(sample.reboot_durability_ok);

        let raw_baseline = include_bytes!("../../../../tests/l1-dev-qa-baseline.json");
        let baseline = parse_baseline_json(raw_baseline).expect("repo baseline parses");
        assert_eq!(baseline.len, SUITE_COUNT);
        for suite in ALL_SUITES {
            assert!(baseline.find(suite, ProbeTarget::L1).is_some());
        }

        let budget = baseline
            .find(ProbeSuite::SshMuxLatency, ProbeTarget::L1)
            .expect("ssh_mux_latency entry");
        let score = compare_against_baseline(&sample, &budget).expect("score");
        assert!(score.passed);
        assert_eq!(summarize_scores(&[score]).score_bp, MAX_SCORE_BP);
    }

    #[test]
    fn parser_rejects_malformed_and_adversarial_json() {
        let dup = br#"{"schema_version":1,"schema_version":1,"suite":"dev_loop","target":"l1","passed_checks":1,"failed_checks":0,"p95_latency_us":1,"idle_cpu_permille":1,"idle_syscalls_per_sec":1,"zombies":0,"dropped_stdout":0,"free_mib":100,"reboot_durability_ok":true}"#;
        assert_eq!(parse_qa_report_json(dup), Err(DevQaError::DuplicateKey));

        let unknown = br#"{"extra":1}"#;
        assert_eq!(parse_qa_report_json(unknown), Err(DevQaError::UnknownKey));

        let trailing = br#"{"schema_version":1,"suite":"dev_loop","target":"l1","passed_checks":1,"failed_checks":0,"p95_latency_us":1,"idle_cpu_permille":1,"idle_syscalls_per_sec":1,"zombies":0,"dropped_stdout":0,"free_mib":100,"reboot_durability_ok":true} garbage"#;
        assert_eq!(
            parse_qa_report_json(trailing),
            Err(DevQaError::MalformedJson)
        );

        let nested = br#"{"schema_version":{"a":1}}"#;
        assert_eq!(
            parse_qa_report_json(nested),
            Err(DevQaError::InvalidFieldValue)
        );

        let lead_zero = br#"{"schema_version":01}"#;
        assert_eq!(
            parse_qa_report_json(lead_zero),
            Err(DevQaError::InvalidFieldValue)
        );

        let overflow = br#"{"p95_latency_us":9999999999999999999999999999}"#;
        assert_eq!(
            parse_qa_report_json(overflow),
            Err(DevQaError::IntegerOverflow)
        );

        let bad_schema = br#"{"schema_version":2,"suite":"dev_loop","target":"l1","passed_checks":1,"failed_checks":0,"p95_latency_us":1,"idle_cpu_permille":1,"idle_syscalls_per_sec":1,"zombies":0,"dropped_stdout":0,"free_mib":100,"reboot_durability_ok":true}"#;
        assert_eq!(
            parse_qa_report_json(bad_schema),
            Err(DevQaError::SchemaMismatch)
        );
    }

    #[test]
    fn scorer_flags_every_regression_dimension() {
        let baseline = QaBaselineEntry {
            suite: ProbeSuite::BootRebootDurability,
            target: ProbeTarget::L1,
            min_passed_checks: 5,
            max_failed_checks: 0,
            max_p95_latency_us: 100_000,
            max_idle_cpu_permille: 250,
            max_idle_syscalls_per_sec: 500,
            max_zombies: 0,
            max_dropped_stdout: 0,
            min_free_mib: 4096,
            require_reboot_durability: true,
        };
        let bad = QaSample {
            schema_version: SCHEMA_VERSION,
            suite: ProbeSuite::BootRebootDurability,
            target: ProbeTarget::L1,
            passed_checks: 4,
            failed_checks: 1,
            p95_latency_us: 150_000,
            idle_cpu_permille: 300,
            idle_syscalls_per_sec: 900,
            zombies: 2,
            dropped_stdout: 1,
            free_mib: 2048,
            reboot_durability_ok: false,
        };
        let verdict = compare_against_baseline(&bad, &baseline).expect("verdict");
        assert!(!verdict.passed);
        assert!(verdict.checks_regressed);
        assert!(verdict.failures_regressed);
        assert!(verdict.latency_regressed);
        assert!(verdict.cpu_regressed);
        assert!(verdict.syscalls_regressed);
        assert!(verdict.zombies_regressed);
        assert!(verdict.stdout_regressed);
        assert!(verdict.free_space_regressed);
        assert!(verdict.durability_regressed);

        let summary = summarize_scores(&[verdict]);
        assert_eq!(summary.score_bp, 0);
        assert!(!summary.all_passed);
    }

    #[test]
    fn latch_transitions_are_monotonic_and_fault_absorbing() {
        let latch = AtomicQaLatch::new();
        assert_eq!(latch.try_advance().expect("epoch 1").epoch, 1);
        assert!(latch.try_complete().expect("complete").completed);
        assert_eq!(latch.try_advance(), None);
        let fault = latch.latch_fault();
        assert!(fault.faulted);
        assert!(!fault.completed);
        assert_eq!(fault.epoch, 1);
        assert_eq!(latch.try_complete(), None);
    }

    #[cfg(feature = "std")]
    #[test]
    fn runner_confinement_rejects_unsafe_inputs() {
        let ok = RunnerConfig {
            binary_path: "/usr/bin/ssh",
            host: "127.0.0.1",
            user: "elysia",
            port: 2223,
            identity_file: Some("/agents/elysian/host/tmp/id_ed25519"),
            timeout_secs: 30,
            max_output_bytes: 4096,
        };
        assert!(validate_runner_config(&ok).is_ok());

        let bad_bin = RunnerConfig {
            binary_path: "/bin/sh",
            ..ok
        };
        assert_eq!(
            validate_runner_config(&bad_bin),
            Err(DevQaError::DisallowedBinaryPath)
        );

        let bad_host = RunnerConfig {
            host: "127.0.0.1;rm -rf /",
            ..ok
        };
        assert_eq!(
            validate_runner_config(&bad_host),
            Err(DevQaError::InvalidRunnerConfig)
        );

        let bad_port = RunnerConfig { port: 22, ..ok };
        assert_eq!(
            validate_runner_config(&bad_port),
            Err(DevQaError::InvalidRunnerConfig)
        );

        let bad_id = RunnerConfig {
            identity_file: Some("/etc/nixos/secret"),
            ..ok
        };
        assert_eq!(validate_runner_config(&bad_id), Err(DevQaError::DeniedPath));

        assert!(!is_safe_probe_arg("a;b"));
        assert!(!is_safe_probe_arg("a$(id)"));
        assert!(is_safe_probe_arg("ssh_mux_latency"));
    }
}
