//! CLI entry point for `elysian-uutils-conformance`.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

use elysian_uutils_conformance::{
    AtomicFallbackLatch, FULL_PARITY_BPS, PolicyConfig, RolloutMode, check_baseline_non_regression,
    compute_parity_bps, is_nix_store_binary_path, validate_fallback_list, validate_policy_config,
};
use std::process::ExitCode;

fn print_usage() {
    eprintln!("usage:");
    eprintln!("  elysian-uutils-conformance self-test");
    eprintln!("  elysian-uutils-conformance validate-path <nix-store-binary-path>");
    eprintln!(
        "  elysian-uutils-conformance validate-fallback [--mode <path-override|elysian-services|strict-l1-vm>] <entry...>"
    );
    eprintln!(
        "  elysian-uutils-conformance check-baseline <baseline_bps> <candidate_bps> <baseline_pass> <candidate_pass>"
    );
}

fn run_self_test() -> Result<(), String> {
    let sample_store = "/nix/store/dq6g7c4js4914pngiy51mj19jj1fnd27-coreutils-9.12/bin/chcon";
    if !is_nix_store_binary_path(sample_store) {
        return Err("sample Nix store binary path was rejected".to_string());
    }
    if is_nix_store_binary_path("/usr/bin/chcon") {
        return Err("/usr/bin/chcon was unexpectedly accepted".to_string());
    }
    if is_nix_store_binary_path("/nix/store/../bin/sh") {
        return Err("traversal path was unexpectedly accepted".to_string());
    }
    let cfg = PolicyConfig {
        mode: RolloutMode::StrictL1Vm,
        stdenv_override: false,
        enable_findutils: false,
        enable_diffutils: false,
        fallback_to_gnu: vec![sample_store.to_string()],
        path_env: "/nix/store/0vgcx6hpqh7l14isjh0hinfdww6qv5pi-uutils-coreutils-0.13.0/bin"
            .to_string(),
    };
    validate_policy_config(&cfg).map_err(|e| format!("valid strict config rejected: {e:?}"))?;
    if compute_parity_bps(10, 10) != FULL_PARITY_BPS {
        return Err("parity bps full calculation mismatch".to_string());
    }
    let latch = AtomicFallbackLatch::new();
    latch.trip();
    if !latch.is_tripped() || latch.event_count() != 1 {
        return Err("fallback latch invariant failed".to_string());
    }
    println!("self-test OK: checks=6 store_only=true stdenv_override=false");
    Ok(())
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.is_empty() {
        print_usage();
        return ExitCode::from(2);
    }
    match args[0].as_str() {
        "self-test" if args.len() == 1 => match run_self_test() {
            Ok(()) => ExitCode::SUCCESS,
            Err(msg) => {
                eprintln!("error: {msg}");
                ExitCode::FAILURE
            }
        },
        "validate-path" if args.len() == 2 => {
            if is_nix_store_binary_path(&args[1]) {
                println!("OK");
                ExitCode::SUCCESS
            } else {
                eprintln!("REJECTED: {}", args[1]);
                ExitCode::FAILURE
            }
        }
        "validate-fallback" => {
            let mut idx = 1;
            let mut mode = RolloutMode::PathOverride;
            if idx + 1 < args.len() && args[idx] == "--mode" {
                match RolloutMode::parse(&args[idx + 1]) {
                    Some(m) => mode = m,
                    None => {
                        eprintln!("error: unknown mode {}", args[idx + 1]);
                        return ExitCode::from(2);
                    }
                }
                idx += 2;
            }
            let entries = &args[idx..];
            match validate_fallback_list(mode, entries) {
                Ok(names) => {
                    println!("OK: count={} names={}", names.len(), names.join(","));
                    ExitCode::SUCCESS
                }
                Err(err) => {
                    eprintln!("REJECTED: {err:?}");
                    ExitCode::FAILURE
                }
            }
        }
        "check-baseline" if args.len() == 5 => {
            let parse_u32 = |s: &str| s.parse::<u32>().ok();
            let (Some(b_bps), Some(c_bps), Some(b_pass), Some(c_pass)) = (
                parse_u32(&args[1]),
                parse_u32(&args[2]),
                parse_u32(&args[3]),
                parse_u32(&args[4]),
            ) else {
                eprintln!("error: baseline arguments must be unsigned integers");
                return ExitCode::from(2);
            };
            if check_baseline_non_regression(b_bps, c_bps, b_pass, c_pass) {
                println!("OK: candidate={c_bps}bps/{c_pass} >= baseline={b_bps}bps/{b_pass}");
                ExitCode::SUCCESS
            } else {
                eprintln!(
                    "REGRESSION: candidate={c_bps}bps/{c_pass} < baseline={b_bps}bps/{b_pass}"
                );
                ExitCode::FAILURE
            }
        }
        _ => {
            print_usage();
            ExitCode::from(2)
        }
    }
}
