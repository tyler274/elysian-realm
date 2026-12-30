//! Mode 1 always-run CI tests for `elysian-simpipe-oracle`.
//!
//! Zero external `simpipe` binary is required.

use elysian_riscv64_model::{
    HWPROBE_IMA_V, HwprobeProfile, Lmul, Sew, compute_vlmax, validate_vlen_elen,
};
use elysian_simpipe_oracle::{
    AtomicOracleLatch, ConfinementPolicy, MAX_ARGS, MAX_MANIFEST_BYTES, MAX_OUTPUT_BYTES,
    MAX_TIMEOUT_SECS, OracleError, OracleManifest, SimpipePreset, WorkloadArch,
    compare_against_baseline, compute_ipc_milli, expected_hwprobe_ima_ext_0, is_safe_arg,
    is_safe_workload_id, parse_baseline_json, parse_metrics_json, validate_binary_path_policy,
    validate_workload_mount, verify_full_parity,
};

const BASELINE_JSON: &[u8] = include_bytes!("simpipe-oracle-baseline.json");

fn sample_rv64gcv_metrics_json(ima_ext_0: u64, rvv_vl: u64, cycles: u64, insns: u64) -> String {
    let ipc = compute_ipc_milli(insns, cycles).expect("ipc");
    format!(
        "{{\"schema_version\":1,\"preset\":\"edge-dual\",\"arch\":\"riscv64gcv\",\
         \"cycles\":{cycles},\"instructions\":{insns},\"ipc_milli\":{ipc},\
         \"l1d_misses\":120,\"l1i_misses\":40,\"branch_mispredicts\":15,\
         \"coherence_invalidations\":8,\"hwprobe_ima_ext_0\":{ima_ext_0},\
         \"rvv_vlen_bits\":256,\"rvv_elen_bits\":64,\"rvv_sew_bits\":32,\
         \"rvv_lmul_code\":1,\"rvv_avl\":20,\"rvv_vl\":{rvv_vl}}}"
    )
}

#[test]
fn baseline_file_parses_all_presets_and_arches() {
    let baseline = parse_baseline_json(BASELINE_JSON).expect("parse baseline");
    assert_eq!(baseline.schema_version, 1);
    assert_eq!(baseline.len, 12);
    for preset in SimpipePreset::ALL {
        for arch in WorkloadArch::ALL {
            assert!(
                baseline.find(preset, arch).is_some(),
                "missing budget for {preset:?} / {arch:?}"
            );
        }
    }
}

#[test]
fn manifest_renders_deterministically_and_emits_safe_argv() {
    let manifest = OracleManifest::new(
        SimpipePreset::Server16cMesh,
        WorkloadArch::Riscv64gcv,
        "smoke_vec_01.elf",
        100_000,
    );
    let mut buf1 = [0u8; MAX_MANIFEST_BYTES];
    let mut buf2 = [0u8; MAX_MANIFEST_BYTES];
    let n1 = manifest.render_manifest_json(&mut buf1).expect("render 1");
    let n2 = manifest.render_manifest_json(&mut buf2).expect("render 2");
    assert_eq!(&buf1[..n1], &buf2[..n2]);
    let text = core::str::from_utf8(&buf1[..n1]).expect("utf8");
    assert!(text.contains("\"preset\":\"server-16c-mesh\""));
    assert!(text.contains("\"arch\":\"riscv64gcv\""));
    assert!(text.contains("\"read_only_workload\":true"));

    let mut argv = [""; MAX_ARGS];
    let mut scratch = [0u8; 256];
    let argc = manifest
        .render_argv(
            "/var/lib/elysian/workloads/smoke_vec_01.elf",
            &mut argv,
            &mut scratch,
        )
        .expect("argv");
    assert_eq!(argc, 9);
    for tok in &argv[..argc] {
        assert!(is_safe_arg(tok), "unsafe token: {tok}");
    }
    assert_eq!(argv[0], "--preset");
    assert_eq!(argv[1], "server-16c-mesh");
    assert_eq!(argv[8], "--json");
}

#[test]
fn confinement_policy_enforces_strict_invariants() {
    let strict = ConfinementPolicy::strict();
    assert!(strict.validate().is_ok());

    let mut bad = strict;
    bad.timeout_secs = 0;
    assert_eq!(bad.validate(), Err(OracleError::TimeoutOutOfRange));
    bad.timeout_secs = MAX_TIMEOUT_SECS + 1;
    assert_eq!(bad.validate(), Err(OracleError::TimeoutOutOfRange));

    let mut bad = strict;
    bad.max_output_bytes = 64;
    assert_eq!(bad.validate(), Err(OracleError::OutputLimitOutOfRange));
    bad.max_output_bytes = MAX_OUTPUT_BYTES + 1;
    assert_eq!(bad.validate(), Err(OracleError::OutputLimitOutOfRange));

    let mut bad = strict;
    bad.clear_env = false;
    assert_eq!(bad.validate(), Err(OracleError::EnvNotCleared));
    bad.clear_env = true;
    bad.env_entries = 1;
    assert_eq!(bad.validate(), Err(OracleError::EnvNotCleared));

    let mut bad = strict;
    bad.read_only_workload = false;
    assert_eq!(bad.validate(), Err(OracleError::WorkloadNotReadOnly));

    let mut bad = strict;
    bad.reject_symlinks = false;
    assert_eq!(bad.validate(), Err(OracleError::SymlinkRejected));
}

#[test]
fn binary_and_workload_path_confinement_rejects_escape_attempts() {
    assert!(validate_binary_path_policy("/usr/bin/simpipe", false, true, true).is_ok());
    assert!(
        validate_binary_path_policy(
            "/nix/store/0123456789abcdef-simpipe-1.0/bin/simpipe",
            false,
            true,
            true,
        )
        .is_ok()
    );
    assert_eq!(
        validate_binary_path_policy("/usr/bin/simpipe", true, true, true),
        Err(OracleError::SymlinkRejected)
    );
    assert_eq!(
        validate_binary_path_policy("/usr/bin/simpipe", false, false, true),
        Err(OracleError::InvalidBinaryPath)
    );
    assert_eq!(
        validate_binary_path_policy("/usr/bin/simpipe", false, true, false),
        Err(OracleError::NotRegularFile)
    );
    assert_eq!(
        validate_binary_path_policy("/tmp/simpipe", false, true, true),
        Err(OracleError::PathTraversal)
    );
    assert_eq!(
        validate_binary_path_policy("/home/user/simpipe", false, true, true),
        Err(OracleError::PathTraversal)
    );
    assert_eq!(
        validate_binary_path_policy("/usr/bin2/simpipe", false, true, true),
        Err(OracleError::DisallowedBinaryDir)
    );
    assert_eq!(
        validate_binary_path_policy("/usr/bin/sh", false, true, true),
        Err(OracleError::DisallowedBinaryName)
    );
    assert_eq!(
        validate_binary_path_policy("/usr/bin/../bin/simpipe", false, true, true),
        Err(OracleError::PathTraversal)
    );

    assert!(validate_workload_mount("/var/lib/elysian/workloads/a.elf", false, true, true).is_ok());
    assert_eq!(
        validate_workload_mount("/var/lib/elysian/workloads/a.elf", false, true, false),
        Err(OracleError::WorkloadNotReadOnly)
    );
    assert_eq!(
        validate_workload_mount("/var/lib/elysian/workloads/a.elf", true, true, true),
        Err(OracleError::SymlinkRejected)
    );
    assert_eq!(
        validate_workload_mount("/tmp/a.elf", false, true, true),
        Err(OracleError::WorkloadPathInvalid)
    );
}

#[test]
fn safe_arg_and_workload_id_reject_injection() {
    assert!(is_safe_arg("--preset"));
    assert!(is_safe_arg("edge-dual"));
    assert!(is_safe_arg("/var/lib/elysian/workloads/test_1.elf"));
    for bad in [
        "",
        "a;b",
        "a&&b",
        "a|b",
        "$(id)",
        "`uname`",
        "../secret",
        "a b",
        "a\nb",
        "a\0b",
        "\"quoted\"",
        "a'b",
        "a\\b",
    ] {
        assert!(!is_safe_arg(bad), "expected rejection for {bad:?}");
    }
    assert!(is_safe_workload_id("rvv_smoke-01.elf"));
    assert!(!is_safe_workload_id(""));
    assert!(!is_safe_workload_id(".hidden"));
    assert!(!is_safe_workload_id("-flag"));
    assert!(!is_safe_workload_id("a..b"));
    assert!(!is_safe_workload_id("a/b"));
}

#[test]
fn metrics_parser_baseline_and_parity_against_riscv64_model() {
    let baseline = parse_baseline_json(BASELINE_JSON).expect("baseline");
    let budget = baseline
        .find(SimpipePreset::EdgeDual, WorkloadArch::Riscv64gcv)
        .expect("edge-dual rv64gcv");

    let ima = expected_hwprobe_ima_ext_0(WorkloadArch::Riscv64gcv);
    assert_eq!(ima, HwprobeProfile::baseline_rv64gcv().ima_ext_0);
    assert_eq!(
        expected_hwprobe_ima_ext_0(WorkloadArch::Riscv64gc),
        ima & !HWPROBE_IMA_V
    );
    assert_eq!(expected_hwprobe_ima_ext_0(WorkloadArch::X86_64), 0);

    let cfg = validate_vlen_elen(256, 64).expect("rvv cfg");
    let vlmax = compute_vlmax(cfg, Sew::E32, Lmul::M2).expect("vlmax");
    assert_eq!(vlmax, 16);
    // AVL=20 clamps to VLMAX=16.
    let raw = sample_rv64gcv_metrics_json(ima, 16, 100_000, 120_000);
    let metrics = parse_metrics_json(raw.as_bytes()).expect("parse metrics");
    verify_full_parity(&metrics).expect("parity ok");
    let report = compare_against_baseline(&metrics, &budget).expect("budget pass");
    assert!(report.passed);

    // Regression: exceed max_cycles.
    let reg_raw = sample_rv64gcv_metrics_json(ima, 16, 150_000, 180_000);
    let reg_metrics = parse_metrics_json(reg_raw.as_bytes()).expect("parse regressed");
    assert_eq!(
        compare_against_baseline(&reg_metrics, &budget),
        Err(OracleError::RegressionDetected)
    );

    // Parity mismatch on wrong RVV VL.
    let bad_vl_raw = sample_rv64gcv_metrics_json(ima, 15, 100_000, 120_000);
    let bad_vl = parse_metrics_json(bad_vl_raw.as_bytes()).expect("parse bad vl");
    assert_eq!(
        verify_full_parity(&bad_vl),
        Err(OracleError::ParityMismatch)
    );

    // Parity mismatch on missing V bit for riscv64gcv.
    let bad_ima_raw = sample_rv64gcv_metrics_json(ima & !HWPROBE_IMA_V, 16, 100_000, 120_000);
    let bad_ima = parse_metrics_json(bad_ima_raw.as_bytes()).expect("parse bad ima");
    assert_eq!(
        verify_full_parity(&bad_ima),
        Err(OracleError::ParityMismatch)
    );
}

#[test]
fn metrics_parser_fails_closed_on_malformed_json() {
    let ima = expected_hwprobe_ima_ext_0(WorkloadArch::Riscv64gcv);
    let valid = sample_rv64gcv_metrics_json(ima, 16, 100_000, 120_000);

    // Duplicate key.
    let dup = valid.replace("\"cycles\":100000", "\"cycles\":100000,\"cycles\":100000");
    assert_eq!(
        parse_metrics_json(dup.as_bytes()),
        Err(OracleError::DuplicateKey)
    );

    // Unknown key.
    let unk = valid.replace("}", ",\"extra\":1}");
    assert_eq!(
        parse_metrics_json(unk.as_bytes()),
        Err(OracleError::UnknownField)
    );

    // Missing field.
    let miss = valid.replace(",\"rvv_vl\":16", "");
    assert_eq!(
        parse_metrics_json(miss.as_bytes()),
        Err(OracleError::MissingField)
    );

    // Inconsistent IPC.
    let bad_ipc = valid.replace("\"ipc_milli\":1200", "\"ipc_milli\":9999");
    assert_eq!(
        parse_metrics_json(bad_ipc.as_bytes()),
        Err(OracleError::InvalidMetricValue)
    );

    // Trailing garbage.
    let trail = format!("{valid} trailing");
    assert_eq!(
        parse_metrics_json(trail.as_bytes()),
        Err(OracleError::InvalidJson)
    );

    // Negative value rejected.
    let neg = valid.replace("\"l1d_misses\":120", "\"l1d_misses\":-1");
    assert_eq!(
        parse_metrics_json(neg.as_bytes()),
        Err(OracleError::InvalidJson)
    );
}

#[test]
fn atomic_oracle_latch_absorbs_faults() {
    let latch = AtomicOracleLatch::new();
    assert_eq!(latch.load(), 0);
    let s1 = latch.mark_ready();
    assert!(AtomicOracleLatch::is_ready(s1));
    assert!(!AtomicOracleLatch::is_faulted(s1));
    let s2 = latch.latch_fault();
    assert!(AtomicOracleLatch::is_ready(s2));
    assert!(AtomicOracleLatch::is_faulted(s2));
    let s3 = latch.advance_epoch();
    assert!(AtomicOracleLatch::is_ready(s3));
    assert!(AtomicOracleLatch::is_faulted(s3));
    assert!(s3 > s2);
}
