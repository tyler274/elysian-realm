//! Host and Miri integration tests for `elynix-cli`.

use elynix_cli::{
    CliPersonality, EXIT_OK, EXIT_UNSUPPORTED, EXIT_USAGE, EXIT_VERIFY, JobLedger, JobState,
    personality_from_argv0, run_cli,
};
use elynix_compat::{Sha256, encode_hex, encode_nix_base32};

fn args(items: &[&str]) -> Vec<String> {
    items.iter().map(|s| (*s).to_string()).collect()
}

#[test]
fn test_personality_resolution_from_argv0() {
    let cases = [
        ("/run/current-system/sw/bin/nix", CliPersonality::Nix),
        ("elynix", CliPersonality::Nix),
        ("/usr/bin/nix-build", CliPersonality::NixBuild),
        ("nix-instantiate", CliPersonality::NixInstantiate),
        ("nix-eval", CliPersonality::NixEval),
        ("nix-store", CliPersonality::NixStore),
        ("nix-hash", CliPersonality::NixHash),
        ("nix-shell", CliPersonality::NixShell),
        ("nix-env", CliPersonality::NixEnv),
        ("nix-copy-closure", CliPersonality::NixCopyClosure),
        ("nixos-rebuild", CliPersonality::NixosRebuild),
        ("nixos-install", CliPersonality::NixosInstall),
        ("nixos-enter", CliPersonality::NixosEnter),
    ];
    for (argv0, expected) in cases {
        assert_eq!(personality_from_argv0(argv0), expected, "argv0={argv0}");
    }
}

#[test]
fn test_eval_instantiate_hash_and_cache_in_memory() {
    let out = run_cli(&args(&["nix", "eval", "--json", "-E", "1 + 2 * 3"]));
    assert_eq!(out.exit_code, EXIT_OK, "stderr={}", out.stderr);
    assert_eq!(out.stdout.trim(), "7");

    let out = run_cli(&args(&["nix-eval", "-E", "{ a = 1; b = true; }"]));
    assert_eq!(out.exit_code, EXIT_OK, "stderr={}", out.stderr);
    assert_eq!(out.stdout.trim(), "{\"a\":1,\"b\":true}");

    let out = run_cli(&args(&[
        "nix-instantiate",
        "--parse",
        "-E",
        "let x = 1; in x",
    ]));
    assert_eq!(out.exit_code, EXIT_OK, "stderr={}", out.stderr);
    assert!(out.stdout.starts_with("parsed:"));

    let expected_hex = encode_hex(&Sha256::digest(b"hello"));
    let out = run_cli(&args(&["nix-hash", "--flat", "--literal", "hello"]));
    assert_eq!(out.exit_code, EXIT_OK);
    assert_eq!(out.stdout.trim(), expected_hex);

    let expected_b32 = encode_nix_base32(&Sha256::digest(b"hello"));
    let out = run_cli(&args(&[
        "nix",
        "hash",
        "--flat",
        "--base32",
        "--literal",
        "hello",
    ]));
    assert_eq!(out.exit_code, EXIT_OK);
    assert_eq!(out.stdout.trim(), expected_b32);

    let out = run_cli(&args(&[
        "nix",
        "cache",
        "info",
        "--priority",
        "30",
        "--store-dir",
        "/nix/store",
    ]));
    assert_eq!(out.exit_code, EXIT_OK);
    assert!(out.stdout.contains("StoreDir: /nix/store"));
    assert!(out.stdout.contains("Priority: 30"));

    let out = run_cli(&args(&["nix", "cache", "verify-path", "../etc/passwd"]));
    assert_eq!(out.exit_code, EXIT_VERIFY);
}

#[test]
fn test_store_info_build_shell_env_copy_and_nixos_commands() {
    let valid_path = "/nix/store/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-hello-1.0";
    let out = run_cli(&args(&["nix-store", "--info", valid_path]));
    assert_eq!(out.exit_code, EXIT_OK, "stderr={}", out.stderr);
    assert!(out.stdout.contains("name=hello-1.0"));

    let out = run_cli(&args(&[
        "nix-build",
        "--dry-run",
        "-j",
        "4",
        "-E",
        "40 + 2",
    ]));
    assert_eq!(out.exit_code, EXIT_OK, "stderr={}", out.stderr);
    assert!(out.stdout.contains("result=42"));

    let out = run_cli(&args(&["nix-build", "-j", "0", "-E", "1"]));
    assert_eq!(out.exit_code, EXIT_USAGE);

    let out = run_cli(&args(&[
        "nix-shell",
        "--pure",
        "-E",
        "1 + 1",
        "--run",
        "true",
    ]));
    assert_eq!(out.exit_code, EXIT_OK);
    assert!(out.stdout.contains("pure=true"));

    let out = run_cli(&args(&["nix-env", "--dry-run", "-i", "ripgrep"]));
    assert_eq!(out.exit_code, EXIT_OK);

    let out = run_cli(&args(&["nix-env", "-i", "ripgrep"]));
    assert_eq!(out.exit_code, EXIT_UNSUPPORTED);

    let out = run_cli(&args(&[
        "nix-copy-closure",
        "--dry-run",
        "--to",
        "ssh://builder",
        valid_path,
    ]));
    assert_eq!(out.exit_code, EXIT_OK);

    let out = run_cli(&args(&[
        "nixos-rebuild",
        "switch",
        "--flake",
        ".#cyrene",
        "--dry-run",
    ]));
    assert_eq!(out.exit_code, EXIT_OK);
    assert!(out.stdout.contains("nixos-rebuild switch"));

    let out = run_cli(&args(&["nixos-rebuild", "switch", "--flake", "--evil"]));
    assert_eq!(out.exit_code, EXIT_USAGE);

    let out = run_cli(&args(&[
        "nixos-install",
        "--root",
        "/mnt/target",
        "--no-root-passwd",
        "--dry-run",
    ]));
    assert_eq!(out.exit_code, EXIT_OK);

    let out = run_cli(&args(&[
        "nixos-install",
        "--root",
        "/mnt/../etc",
        "--dry-run",
    ]));
    assert_eq!(out.exit_code, EXIT_USAGE);

    let out = run_cli(&args(&[
        "nixos-enter",
        "--root",
        "/mnt/target",
        "-c",
        "uname -a",
        "--dry-run",
    ]));
    assert_eq!(out.exit_code, EXIT_OK);

    let out = run_cli(&args(&[
        "nixos-enter",
        "--root",
        "relative/path",
        "--dry-run",
    ]));
    assert_eq!(out.exit_code, EXIT_USAGE);

    let out = run_cli(&args(&["elynix", "--version"]));
    assert_eq!(out.exit_code, EXIT_OK);
    assert!(out.stdout.contains("elynix"));
}

#[test]
fn test_job_ledger_transitions() {
    let ledger: JobLedger<3> = JobLedger::new();
    assert_eq!(ledger.len(), 3);
    assert!(!ledger.is_empty());
    assert!(ledger.try_claim(0));
    assert!(!ledger.try_claim(0));
    assert!(ledger.mark_done(0));
    assert!(!ledger.mark_failed(0));
    assert!(ledger.try_claim(1));
    assert!(ledger.mark_failed(1));
    assert!(!ledger.mark_done(1));
    assert_eq!(ledger.state(2), Some(JobState::Pending));
    assert_eq!(ledger.state(9), None);
    let s = ledger.summary();
    assert_eq!(
        (s.pending, s.running, s.done, s.failed, s.total()),
        (1, 0, 1, 1, 3)
    );
}
