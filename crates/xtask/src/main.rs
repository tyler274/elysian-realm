//! CLI entrypoint for `elysian-realm` workspace `xtask`.

#![forbid(unsafe_code)]

use std::env;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode};
use xtask::batch2::{check_zero_c_deps_lockfile, check_zero_c_deps_workspace, validate_ledger};
use xtask::batch3::{
    SemVerOptions, load_json_object, run_check_semver, run_posix_suites, validate_cuda_ratchet,
    validate_elygit_tap_ratchet,
};
use xtask::batch4::{audit_elf_binary, validate_ecosystem_matrix, validate_redeploy_playbook};
use xtask::batch5::{
    MAX_CUDA_BASELINE_BYTES, build_degraded_soak_report, build_zluda_oracle_report,
    check_degraded_soak_baseline, evaluate_cuda_conformance_ratchet, load_bounded_json_object,
    probe_live_gpu, validate_cuda_conformance_baseline,
};
use xtask::batch6::{
    MAX_BATCH6_JSON_BYTES, compare_4fs_reports, configure_githooks_path,
    inspect_corelibs_elf_paths, load_corelibs_fixture, render_corelibs_markdown,
    validate_delta_report,
};
use xtask::batch7::{
    EXPECTED_JACK_LAYOUTS_LP64, EXPECTED_SPA_LAYOUTS_LP64, MAX_BATCH7_JSON_BYTES,
    atomic_write_no_symlink, build_pipewire_report, compare_pipewire_baseline, diff_symbol_sets,
    evaluate_compression_fixture, evaluate_compression_parity, extract_elf_defined_symbols,
    format_compression_markdown, load_pipewire_baseline, load_strict_json_object,
    parse_nm_defined_symbols, parse_readelf_dynamic_needed, parse_readelf_symbols, run_readelf,
    run_simpipe_self_test, validate_pipewire_report, verify_simpipe_trace_bundle,
};
use xtask::batch8::{
    SASS_MAX_INPUT_BYTES, ZEN5_DEFAULT_ROUNDS, build_4fs_plan, check_4fs_baseline_file,
    evaluate_sass_synthetic_fixture, probe_sass_tool, run_dual_elysia_chaos,
    run_sass_external_tool, validate_chaos_path, validate_sass_path,
};
use xtask::batch9::{
    BATCH9_MAX_JSON_BYTES, OPENSSL_MAX_ELF_BYTES, build_openssl_report,
    build_pending_profile_report, load_openssl_json_fixture, parse_elf64_openssl_demand,
    parse_raw_l1_snapshot, read_regular_file_bounded, render_openssl_markdown,
    render_profile_markdown, run_smoke_l1_elysia_root,
};
use xtask::batch10::{
    EXIT_FAIL, EXIT_INCOMPLETE, M59_CORPUS_SCHEMA, M59_DEFAULT_TIMEOUT_SECS, M59_DEFAULT_WORK_DIR,
    M59_SUITES, MAX_BATCH10_JSON_BYTES, RunSuitesOptions, WIN_GDK_DEFAULT_PREFIX,
    WinGdkReportOptions, build_m59_list_payload, build_win_gdk_report, make_m59_plan,
    run_m59_self_test, run_m59_suites, run_win_gdk_self_test, select_m59_suites,
    summarize_l1_dogfood, validate_confined_path, validate_l1_dogfood_baseline, validate_m59_suite,
    validate_timeout, write_json_report_atomic,
};
use xtask::checks::{
    ALLOWED_REALM_CRATES, CONSOLIDATED_MODULES, LEGACY_KERNEL_CRATES, MAX_LEGACY_KERNEL_CRATES,
    check_flake_no_leaks, check_repo_ownership, check_subcrate_readmes,
};
use xtask::mini_json::Json;
use xtask::{
    check_all_manifests, check_proof_ratchet, discover_proof_files, find_repo_root,
    install_pre_commit_hook, normalize_rel, run_command,
};

fn usage() {
    eprintln!(
        "usage: cargo run --offline -p xtask -- <command>\n\
         commands:\n\
           check\n\
           check-subcrate-readmes [--root PATH]\n\
           check-flake-no-leaks [--root PATH]\n\
           check-repo-ownership [--repo-root PATH]\n\
           check-zero-c-deps [--lockfile PATH] [--workspace-root PATH] [--lockfile-only] [--prefix PFX]\n\
           verify-ledger [--root PATH] [--ledger PATH] [--git-check]\n\
           verify-ecosystem-matrix [--root PATH] [--matrix PATH]\n\
           verify-redeploy-playbook [--root PATH] [--playbook PATH]\n\
           audit-zero-c-elf [--json] <BINARY...>\n\
           cuda-conformance-gate [--baseline PATH] [--observed PATH] [--check-baseline] [--probe]\n\
           run-zluda-differential-oracle [--baseline PATH] [--self-test]\n\
           run-degraded-soak [--bin PATH] [--write-baseline PATH] [--baseline PATH] [--self-test]\n\
           compare-4fs-zen5 [--baseline PATH --candidate PATH [--max-regression-pct PCT] [--output PATH]] [--check-delta PATH]\n\
           audit-corelibs-symbols (--json-input PATH | --elf PATH...) [--format json|markdown] [--output PATH] [--fail-on-missing]\n\
           audit-compression-symbols (--json-input PATH | --elf PATH) [--soname SONAME] [--demand-elf PATH] [--format json|markdown] [--fail-on-missing] [--output PATH]\n\
           simpipe-diff-verify (--self-test | --traces PATH)\n\
           pipewire-abi-oracle [--root PATH] [--self-test] [--write-baseline PATH] [--baseline PATH] [--compare-so LIB=PATH]...\n\
           sass-diff-oracle [--synthetic-fixture PATH] [--baseline-out PATH] [--probe-only] [--exec-oracle cuobjdump|nvdisasm --input-cubin PATH]\n\
           run-dual-elysia-chaos [--virtual-disk PATH] [--output PATH] [--skip-live-probe]\n\
           bench-4fs-zen5 [--mode plan] [--rounds N] [--output PATH] [--check-baseline PATH]\n\
           audit-openssl-symbols (--elf PATH... | --json-input PATH) [--backend rustls-openssl-compat|rustyssl|both] [--format json|markdown] [--output PATH] [--follow-symlinks] [--fail-on-deprecated]\n\
           profile-l1-runtime (--dry-run | --offline-fixture PATH) [--format json|markdown] [--output PATH]\n\
           smoke-l1-elysia-root --philia-efi PATH --elysia-efi PATH --ovmf-code PATH --ovmf-vars PATH [--timeout SECS] [--work-root PATH] --out PATH\n\
           verify-l1-dogfood [--baseline PATH]\n\
           run-win-gdk-oracle [--root PATH] [--self-test] [--run-cargo] [--write-baseline PATH] [--baseline PATH] [--larp-bin-dir PATH] [--expected-sha256 HEX] [--prefix PATH]\n\
           run-m59-dogfood-corpus (list|plan|validate|run|self-test) [OPTIONS]\n\
           check-semver [--manifest PATH] [--repo PATH] [--tag TAG] [--prev-version VER] [--allow-equal]\n\
           cuda-ecosystem-ratchet --baseline PATH --observed PATH [--json]\n\
           elygit-tap-ratchet [--baseline PATH] [--observed PATH] [--run-posix-suites --elygit PATH [--git BIN] [--write-observed PATH]] [--json]\n\
           proofs verify [--verus] [--lean] [--kani] [--loom] [--miri]\n\
           hooks install [--dry-run] [--force] [--githooks-path]"
    );
}

fn parse_root_flag(flags: &[String], default: &Path) -> Result<PathBuf, String> {
    let mut root = default.to_path_buf();
    let mut iter = flags.iter();
    while let Some(flag) = iter.next() {
        match flag.as_str() {
            "--root" | "--repo-root" => {
                let value = iter
                    .next()
                    .ok_or_else(|| format!("{flag} requires a path argument"))?;
                root = PathBuf::from(value);
            }
            other => return Err(format!("unknown flag: {other}")),
        }
    }
    Ok(root)
}

fn cmd_check_subcrate_readmes(root: &Path) -> Result<(), String> {
    let rep = check_subcrate_readmes(root);
    for item in &rep.missing {
        eprintln!("MISSING README: {item}");
    }
    for item in &rep.em_dashes {
        eprintln!("EM DASH (U+2014): {item}");
    }
    if !rep.missing.is_empty() || !rep.em_dashes.is_empty() {
        return Err(format!(
            "check-subcrate-readmes: FAIL (total={}, missing={}, em_dash={})",
            rep.total,
            rep.missing.len(),
            rep.em_dashes.len()
        ));
    }
    println!(
        "check-subcrate-readmes: PASS ({}/{} subcrates documented, em_dash=0)",
        rep.total, rep.total
    );
    Ok(())
}

fn cmd_check_flake_no_leaks(root: &Path) -> Result<(), String> {
    match check_flake_no_leaks(root) {
        Ok(scanned) => {
            println!(
                "check-flake-no-leaks: PASS (0 violations across {scanned} nix files, strict consolidated={})",
                CONSOLIDATED_MODULES.len()
            );
            Ok(())
        }
        Err(errs) => {
            for err in &errs {
                eprintln!("LEAK: {err}");
            }
            Err(format!(
                "check-flake-no-leaks: FAIL ({} violation(s))",
                errs.len()
            ))
        }
    }
}

fn cmd_check_repo_ownership(root: &Path) -> Result<(), String> {
    match check_repo_ownership(
        root,
        LEGACY_KERNEL_CRATES,
        ALLOWED_REALM_CRATES,
        MAX_LEGACY_KERNEL_CRATES,
    ) {
        Ok(stats) => {
            println!(
                "repo-ownership: OK (crates={}, legacy_remaining={}/{})",
                stats.crates_on_disk, stats.legacy_remaining, stats.max_legacy
            );
            Ok(())
        }
        Err(errs) => {
            for err in &errs {
                eprintln!("ERROR: {err}");
            }
            Err(format!("repo-ownership: FAILED ({} error(s))", errs.len()))
        }
    }
}

fn cmd_check_zero_c_deps(repo_root: &Path, flags: &[String]) -> Result<(), String> {
    let mut lockfile: Option<PathBuf> = None;
    let mut ws_root: Option<PathBuf> = None;
    let mut lockfile_only = false;
    let mut prefix = "elygit".to_string();

    let mut iter = flags.iter();
    while let Some(flag) = iter.next() {
        match flag.as_str() {
            "--lockfile" => {
                let v = iter
                    .next()
                    .ok_or_else(|| "--lockfile requires a path argument".to_string())?;
                lockfile = Some(PathBuf::from(v));
            }
            "--workspace-root" => {
                let v = iter
                    .next()
                    .ok_or_else(|| "--workspace-root requires a path argument".to_string())?;
                ws_root = Some(PathBuf::from(v));
            }
            "--lockfile-only" => lockfile_only = true,
            "--prefix" => {
                let v = iter
                    .next()
                    .ok_or_else(|| "--prefix requires a string argument".to_string())?;
                prefix = v.clone();
            }
            other => return Err(format!("unknown check-zero-c-deps flag: {other}")),
        }
    }

    let resolved_lock = lockfile
        .clone()
        .unwrap_or_else(|| repo_root.join("Cargo.lock"));
    let resolved_ws = ws_root.unwrap_or_else(|| {
        resolved_lock
            .parent()
            .map_or_else(|| repo_root.to_path_buf(), Path::to_path_buf)
    });

    let res = if !lockfile_only && resolved_ws.join("Cargo.toml").is_file() {
        check_zero_c_deps_workspace(&resolved_ws, Some(&resolved_lock), &prefix)
    } else {
        check_zero_c_deps_lockfile(&resolved_lock, &prefix)
    };

    match res {
        Ok(stats) => {
            println!(
                "zero-c-deps: OK (roots={}, closure={}, violations=0)",
                stats.roots, stats.closure_packages
            );
            Ok(())
        }
        Err(errs) => {
            for err in &errs {
                eprintln!("ERROR: {err}");
            }
            Err(format!("zero-c-deps: FAILED ({} error(s))", errs.len()))
        }
    }
}

fn cmd_verify_ledger(repo_root: &Path, flags: &[String]) -> Result<(), String> {
    let mut root = repo_root.to_path_buf();
    let mut ledger = PathBuf::from("docs/ledger/waves-1-20-closure.md");
    let mut git_check = false;

    let mut iter = flags.iter();
    while let Some(flag) = iter.next() {
        match flag.as_str() {
            "--root" => {
                let v = iter
                    .next()
                    .ok_or_else(|| "--root requires a path argument".to_string())?;
                root = PathBuf::from(v);
            }
            "--ledger" => {
                let v = iter
                    .next()
                    .ok_or_else(|| "--ledger requires a path argument".to_string())?;
                ledger = PathBuf::from(v);
            }
            "--git-check" => git_check = true,
            other => return Err(format!("unknown verify-ledger flag: {other}")),
        }
    }

    let resolved_ledger = if ledger.is_absolute() {
        ledger
    } else {
        root.join(ledger)
    };
    match validate_ledger(&resolved_ledger, &root, git_check) {
        Ok(stats) => {
            println!("verify-ledger: OK ({})", stats.format_summary());
            Ok(())
        }
        Err(errs) => {
            for err in &errs {
                eprintln!("verify-ledger: ERROR: {err}");
            }
            Err(format!("verify-ledger: FAILED ({} error(s))", errs.len()))
        }
    }
}

fn cmd_check_semver(repo_root: &Path, flags: &[String]) -> Result<(), u8> {
    let mut manifest = PathBuf::from("Cargo.toml");
    let mut repo = repo_root.to_path_buf();
    let mut tag: Option<String> = None;
    let mut prev_version: Option<String> = None;
    let mut allow_equal = false;

    let mut iter = flags.iter();
    while let Some(flag) = iter.next() {
        match flag.as_str() {
            "--manifest" => {
                let Some(v) = iter.next() else {
                    eprintln!("xtask error: --manifest requires a path argument");
                    return Err(1);
                };
                manifest = PathBuf::from(v);
            }
            "--repo" => {
                let Some(v) = iter.next() else {
                    eprintln!("xtask error: --repo requires a path argument");
                    return Err(1);
                };
                repo = PathBuf::from(v);
            }
            "--tag" => {
                let Some(v) = iter.next() else {
                    eprintln!("xtask error: --tag requires a value");
                    return Err(1);
                };
                tag = Some(v.clone());
            }
            "--prev-version" => {
                let Some(v) = iter.next() else {
                    eprintln!("xtask error: --prev-version requires a value");
                    return Err(1);
                };
                prev_version = Some(v.clone());
            }
            "--allow-equal" => allow_equal = true,
            other => {
                eprintln!("xtask error: unknown check-semver flag: {other}");
                return Err(1);
            }
        }
    }
    let resolved_manifest = if manifest.is_absolute() {
        manifest
    } else {
        repo.join(manifest)
    };
    let opts = SemVerOptions {
        manifest: &resolved_manifest,
        repo: &repo,
        tag: tag.as_deref(),
        prev_version: prev_version.as_deref(),
        allow_equal,
    };
    match run_check_semver(&opts) {
        Ok(line) => {
            println!("{line}");
            Ok(())
        }
        Err(e) => {
            eprintln!("error: {e}");
            Err(1)
        }
    }
}

fn cmd_cuda_ecosystem_ratchet(repo_root: &Path, flags: &[String]) -> Result<(), u8> {
    let mut baseline = repo_root.join("formal/cuda-ecosystem-ratchet.json");
    let mut observed: Option<PathBuf> = None;
    let mut as_json = false;

    let mut iter = flags.iter();
    while let Some(flag) = iter.next() {
        match flag.as_str() {
            "--baseline" => {
                let Some(v) = iter.next() else {
                    eprintln!("ERROR: --baseline requires a path argument");
                    return Err(2);
                };
                baseline = PathBuf::from(v);
            }
            "--observed" => {
                let Some(v) = iter.next() else {
                    eprintln!("ERROR: --observed requires a path argument");
                    return Err(2);
                };
                observed = Some(PathBuf::from(v));
            }
            "--json" => as_json = true,
            other => {
                eprintln!("ERROR: unknown cuda-ecosystem-ratchet flag: {other}");
                return Err(2);
            }
        }
    }
    let Some(obs_path) = observed else {
        eprintln!("ERROR: --observed is required");
        return Err(2);
    };
    let base_doc = match load_json_object(&baseline) {
        Ok(d) => d,
        Err(e) => {
            eprintln!("ERROR: {e}");
            return Err(2);
        }
    };
    let obs_doc = match load_json_object(&obs_path) {
        Ok(d) => d,
        Err(e) => {
            eprintln!("ERROR: {e}");
            return Err(2);
        }
    };
    let verdict = match validate_cuda_ratchet(&base_doc, &obs_doc) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("ERROR: {e}");
            return Err(2);
        }
    };
    if as_json {
        println!("{}", verdict.to_json_string());
    } else {
        println!("{}", verdict.summary_line());
        for reg in &verdict.regressions {
            let obs = reg.observed.as_deref().unwrap_or("None");
            println!(
                "  REGRESSION {}/{}@{}: {} -> {obs}",
                reg.domain, reg.suite_id, reg.backend, reg.baseline
            );
        }
        if verdict.xfail_ceiling_exceeded {
            println!(
                "  CEILING EXCEEDED: xfail {} > {}",
                verdict.counts.xfail, verdict.max_xfail
            );
        }
        if verdict.fail_ceiling_exceeded {
            println!(
                "  CEILING EXCEEDED: fail {} > {}",
                verdict.counts.fail, verdict.max_fail
            );
        }
    }
    if verdict.ok { Ok(()) } else { Err(1) }
}

fn cmd_elygit_tap_ratchet(repo_root: &Path, flags: &[String]) -> Result<(), u8> {
    let mut baseline = repo_root.join("formal/elygit-tap-ratchet.json");
    let mut observed: Option<PathBuf> = None;
    let mut run_posix = false;
    let mut elygit_bin: Option<PathBuf> = None;
    let mut git_bin = "git".to_string();
    let mut write_observed: Option<PathBuf> = None;
    let mut as_json = false;

    let mut iter = flags.iter();
    while let Some(flag) = iter.next() {
        match flag.as_str() {
            "--baseline" => {
                let Some(v) = iter.next() else {
                    eprintln!("ERROR: --baseline requires a path argument");
                    return Err(2);
                };
                baseline = PathBuf::from(v);
            }
            "--observed" => {
                let Some(v) = iter.next() else {
                    eprintln!("ERROR: --observed requires a path argument");
                    return Err(2);
                };
                observed = Some(PathBuf::from(v));
            }
            "--run-posix-suites" => run_posix = true,
            "--elygit" => {
                let Some(v) = iter.next() else {
                    eprintln!("ERROR: --elygit requires a path argument");
                    return Err(2);
                };
                elygit_bin = Some(PathBuf::from(v));
            }
            "--git" => {
                let Some(v) = iter.next() else {
                    eprintln!("ERROR: --git requires a path argument");
                    return Err(2);
                };
                git_bin = v.clone();
            }
            "--write-observed" => {
                let Some(v) = iter.next() else {
                    eprintln!("ERROR: --write-observed requires a path argument");
                    return Err(2);
                };
                write_observed = Some(PathBuf::from(v));
            }
            "--json" => as_json = true,
            other => {
                eprintln!("ERROR: unknown elygit-tap-ratchet flag: {other}");
                return Err(2);
            }
        }
    }

    let base_doc = match load_json_object(&baseline) {
        Ok(d) => d,
        Err(e) => {
            eprintln!("ERROR: {e}");
            return Err(2);
        }
    };
    let obs_doc = if run_posix {
        let Some(ref bin) = elygit_bin else {
            eprintln!("ERROR: --run-posix-suites requires --elygit <path>");
            return Err(2);
        };
        let doc = match run_posix_suites(&base_doc, bin, &git_bin) {
            Ok(d) => d,
            Err(e) => {
                eprintln!("ERROR: {e}");
                return Err(2);
            }
        };
        if let Some(ref out_path) = write_observed
            && let Err(e) = std::fs::write(out_path, format!("{}\n", doc.to_json_string(Some(2))))
        {
            eprintln!("ERROR: cannot write {}: {e}", out_path.display());
            return Err(2);
        }
        doc
    } else if let Some(ref obs_path) = observed {
        match load_json_object(obs_path) {
            Ok(d) => d,
            Err(e) => {
                eprintln!("ERROR: {e}");
                return Err(2);
            }
        }
    } else {
        base_doc.clone()
    };

    let verdict = match validate_elygit_tap_ratchet(&base_doc, &obs_doc) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("ERROR: {e}");
            return Err(2);
        }
    };
    if as_json {
        println!("{}", verdict.to_json_string());
    } else {
        println!("{}", verdict.summary_line());
    }
    if verdict.ok { Ok(()) } else { Err(1) }
}

fn cmd_check(repo_root: &Path) -> Result<(), String> {
    let stats = check_all_manifests(repo_root).map_err(|errs| errs.join("\n"))?;
    println!(
        "proof-drift: OK (proofs={}, manifests={}, entries={}, bound={}, targets={})",
        stats.proofs_on_disk,
        stats.manifests_loaded,
        stats.manifest_entries,
        stats.bound_proofs,
        stats.targets_checked
    );
    let rep = check_proof_ratchet(repo_root).map_err(|errs| errs.join("\n"))?;
    println!(
        "proof-ratchet: OK (subcrates={}, kani_assumes={}/{}, verus_escapes={}/{})",
        rep.subcrates_checked,
        rep.kani_assumes,
        rep.max_kani_assumes,
        rep.verus_escapes,
        rep.max_verus_escapes
    );
    cmd_check_subcrate_readmes(repo_root)?;
    cmd_check_flake_no_leaks(repo_root)?;
    cmd_check_repo_ownership(repo_root)?;
    cmd_check_zero_c_deps(repo_root, &[])?;
    cmd_verify_ledger(repo_root, &[])?;
    Ok(())
}

fn cmd_proofs_verify(repo_root: &std::path::Path, flags: &[String]) -> Result<(), String> {
    let mut run_verus = false;
    let mut run_lean = false;
    let mut run_kani = false;
    let mut run_loom = false;
    let mut run_miri = false;
    for f in flags {
        match f.as_str() {
            "--verus" => run_verus = true,
            "--lean" => run_lean = true,
            "--kani" => run_kani = true,
            "--loom" => run_loom = true,
            "--miri" => run_miri = true,
            other => return Err(format!("unknown proofs verify flag: {other}")),
        }
    }

    cmd_check(repo_root)?;

    if run_verus {
        let verus_files: Vec<_> = discover_proof_files(repo_root)
            .into_iter()
            .filter(|p| p.extension().and_then(|e| e.to_str()) == Some("rs"))
            .collect();
        if verus_files.is_empty() {
            return Err("no Verus files discovered".to_string());
        }
        let mut cmd = Command::new(repo_root.join("scripts/run-verus.sh"));
        cmd.args(&verus_files);
        run_command(cmd, "verus")?;
    }

    if run_lean {
        let lean_files: Vec<_> = discover_proof_files(repo_root)
            .into_iter()
            .filter(|p| p.extension().and_then(|e| e.to_str()) == Some("lean"))
            .collect();
        for f in lean_files {
            let label = format!("lean {}", normalize_rel(repo_root, &f));
            let mut cmd = Command::new("lean");
            cmd.arg(&f);
            run_command(cmd, &label)?;
        }
    }

    if run_kani {
        let mut cmd = Command::new("cargo");
        cmd.args(["kani", "--workspace"]);
        run_command(cmd, "kani")?;
    }

    if run_loom {
        let mut cmd = Command::new("cargo");
        cmd.env("RUSTFLAGS", "--cfg loom")
            .args(["test", "--offline", "-p", "xtask", "--lib"]);
        run_command(cmd, "loom")?;
    }

    if run_miri {
        let mut cmd = Command::new("cargo");
        cmd.env("MIRIFLAGS", "-Zmiri-tree-borrows -Zmiri-strict-provenance")
            .args([
                "+nightly",
                "miri",
                "test",
                "--offline",
                "-p",
                "xtask",
                "--lib",
            ]);
        run_command(cmd, "miri")?;
    }

    Ok(())
}

fn cmd_hooks_install(repo_root: &std::path::Path, flags: &[String]) -> Result<(), String> {
    let mut dry_run = false;
    let mut force = false;
    let mut githooks_path = false;
    for f in flags {
        match f.as_str() {
            "--dry-run" => dry_run = true,
            "--force" => force = true,
            "--githooks-path" => githooks_path = true,
            other => return Err(format!("unknown hooks install flag: {other}")),
        }
    }
    if githooks_path {
        if dry_run || force {
            return Err("--githooks-path cannot be combined with --dry-run or --force".to_string());
        }
        let msg = configure_githooks_path(repo_root)?;
        println!("{msg}");
        return Ok(());
    }
    let msg = install_pre_commit_hook(repo_root, dry_run, force)?;
    println!("{msg}");
    Ok(())
}

fn cmd_verify_ecosystem_matrix(repo_root: &Path, flags: &[String]) -> Result<(), String> {
    let mut root = repo_root.to_path_buf();
    let mut matrix = PathBuf::from("docs/architecture/ecosystem-integration-matrix.md");
    let mut iter = flags.iter();
    while let Some(flag) = iter.next() {
        match flag.as_str() {
            "--root" => {
                let v = iter
                    .next()
                    .ok_or_else(|| "--root requires a path argument".to_string())?;
                root = PathBuf::from(v);
            }
            "--matrix" => {
                let v = iter
                    .next()
                    .ok_or_else(|| "--matrix requires a path argument".to_string())?;
                matrix = PathBuf::from(v);
            }
            other => return Err(format!("unknown verify-ecosystem-matrix flag: {other}")),
        }
    }
    let resolved = if matrix.is_absolute() {
        matrix
    } else {
        root.join(matrix)
    };
    match validate_ecosystem_matrix(&resolved, &root) {
        Ok(stats) => {
            println!("verify-ecosystem-matrix: OK ({})", stats.summary_line());
            Ok(())
        }
        Err(errs) => {
            for err in &errs {
                eprintln!("verify-ecosystem-matrix: ERROR: {err}");
            }
            Err(format!(
                "verify-ecosystem-matrix: FAILED ({} error(s))",
                errs.len()
            ))
        }
    }
}

fn cmd_verify_redeploy_playbook(repo_root: &Path, flags: &[String]) -> Result<(), String> {
    let mut root = repo_root.to_path_buf();
    let mut playbook = PathBuf::from("docs/architecture/selfhost-and-redeploy-playbook.md");
    let mut iter = flags.iter();
    while let Some(flag) = iter.next() {
        match flag.as_str() {
            "--root" => {
                let v = iter
                    .next()
                    .ok_or_else(|| "--root requires a path argument".to_string())?;
                root = PathBuf::from(v);
            }
            "--playbook" => {
                let v = iter
                    .next()
                    .ok_or_else(|| "--playbook requires a path argument".to_string())?;
                playbook = PathBuf::from(v);
            }
            other => return Err(format!("unknown verify-redeploy-playbook flag: {other}")),
        }
    }
    let resolved = if playbook.is_absolute() {
        playbook
    } else {
        root.join(playbook)
    };
    match validate_redeploy_playbook(&resolved, &root) {
        Ok(stats) => {
            println!("verify-redeploy-playbook: OK ({})", stats.summary_line());
            Ok(())
        }
        Err(errs) => {
            for err in &errs {
                eprintln!("verify-redeploy-playbook: ERROR: {err}");
            }
            Err(format!(
                "verify-redeploy-playbook: FAILED ({} error(s))",
                errs.len()
            ))
        }
    }
}

fn cmd_audit_zero_c_elf(flags: &[String]) -> Result<(), u8> {
    let mut as_json = false;
    let mut binaries = Vec::new();
    for arg in flags {
        match arg.as_str() {
            "--json" => as_json = true,
            other if other.starts_with('-') => {
                eprintln!("audit-zero-c-elf: unknown flag: {other}");
                return Err(2);
            }
            raw => binaries.push(PathBuf::from(raw)),
        }
    }
    if binaries.is_empty() {
        eprintln!("audit-zero-c-elf: at least one binary path is required");
        return Err(2);
    }

    let mut results = Vec::new();
    let mut all_ok = true;
    for path in &binaries {
        if !path.is_file() {
            eprintln!("audit-zero-c-elf: missing binary: {}", path.display());
            return Err(2);
        }
        let res = audit_elf_binary(path);
        if !res.zero_c_static_ok {
            all_ok = false;
        }
        results.push(res);
    }

    if as_json {
        let mut root_map = std::collections::BTreeMap::new();
        root_map.insert("ok".to_string(), Json::Bool(all_ok));
        root_map.insert(
            "results".to_string(),
            Json::Array(results.iter().map(|r| r.to_json()).collect()),
        );
        println!("{}", Json::Object(root_map).to_json_string(Some(2)));
    } else {
        for res in &results {
            let status = if res.zero_c_static_ok { "PASS" } else { "FAIL" };
            let detail = if res.reasons.is_empty() {
                "static zero-C".to_string()
            } else {
                res.reasons.join("; ")
            };
            println!("{status}: {} ({detail})", res.path);
        }
    }
    if all_ok { Ok(()) } else { Err(1) }
}

fn cmd_cuda_conformance_gate(repo_root: &Path, flags: &[String]) -> Result<(), u8> {
    let mut baseline = repo_root.join("tests/cuda-conformance-baseline.json");
    let mut observed: Option<PathBuf> = None;
    let mut check_baseline = false;
    let mut probe = false;

    let mut iter = flags.iter();
    while let Some(flag) = iter.next() {
        match flag.as_str() {
            "--baseline" => {
                let Some(v) = iter.next() else {
                    eprintln!("ERROR: --baseline requires a path argument");
                    return Err(2);
                };
                baseline = PathBuf::from(v);
            }
            "--observed" => {
                let Some(v) = iter.next() else {
                    eprintln!("ERROR: --observed requires a path argument");
                    return Err(2);
                };
                observed = Some(PathBuf::from(v));
            }
            "--check-baseline" => check_baseline = true,
            "--probe" => probe = true,
            other => {
                eprintln!("ERROR: unknown cuda-conformance-gate flag: {other}");
                return Err(2);
            }
        }
    }

    if probe {
        println!("{}", probe_live_gpu().to_json_string(Some(2)));
        return Ok(());
    }

    let resolved_base = if baseline.is_absolute() {
        baseline
    } else {
        repo_root.join(baseline)
    };
    let base_doc = match load_bounded_json_object(&resolved_base, MAX_CUDA_BASELINE_BYTES) {
        Ok(d) => d,
        Err(e) => {
            eprintln!("ERROR: {e}");
            return Err(1);
        }
    };

    if check_baseline {
        let errs = validate_cuda_conformance_baseline(&base_doc);
        if !errs.is_empty() {
            for e in &errs {
                eprintln!("ERROR: {e}");
            }
            return Err(1);
        }
        println!(
            "cuda-conformance-baseline: OK ({})",
            resolved_base.display()
        );
        return Ok(());
    }

    if let Some(obs_path) = observed {
        let resolved_obs = if obs_path.is_absolute() {
            obs_path
        } else {
            repo_root.join(obs_path)
        };
        let obs_doc = match load_bounded_json_object(&resolved_obs, MAX_CUDA_BASELINE_BYTES) {
            Ok(d) => d,
            Err(e) => {
                eprintln!("ERROR: {e}");
                return Err(1);
            }
        };
        if let Err(errs) = evaluate_cuda_conformance_ratchet(&base_doc, &obs_doc) {
            for e in &errs {
                eprintln!("RATCHET FAIL: {e}");
            }
            return Err(1);
        }
        println!("cuda-conformance-ratchet: PASS");
        return Ok(());
    }

    eprintln!("ERROR: specify --probe, --check-baseline, or --observed <path>");
    Err(1)
}

fn cmd_run_zluda_oracle(repo_root: &Path, flags: &[String]) -> Result<(), String> {
    let mut baseline = repo_root.join("tests/cuda-conformance-baseline.json");
    let mut self_test = false;

    let mut iter = flags.iter();
    while let Some(flag) = iter.next() {
        match flag.as_str() {
            "--baseline" => {
                let v = iter
                    .next()
                    .ok_or_else(|| "--baseline requires a path argument".to_string())?;
                baseline = PathBuf::from(v);
            }
            "--self-test" => self_test = true,
            other => {
                return Err(format!(
                    "unknown run-zluda-differential-oracle flag: {other}"
                ));
            }
        }
    }

    let resolved_base = if baseline.is_absolute() {
        baseline
    } else {
        repo_root.join(baseline)
    };
    let (report, host_count, ext_count) = build_zluda_oracle_report(&resolved_base)?;
    if self_test {
        let obj = report
            .as_object()
            .ok_or_else(|| "zluda oracle report was not an object".to_string())?;
        if obj.get("userspace_only") != Some(&Json::Bool(true))
            || obj.get("links_llvm_into_core") != Some(&Json::Bool(false))
        {
            return Err("self-test failed: isolation invariants violated".to_string());
        }
        if host_count < 5 || ext_count < 6 {
            return Err(format!(
                "self-test failed: unexpected baseline counts (host_crates={host_count}, external_suites={ext_count})"
            ));
        }
        let status = obj
            .get("oracle_status")
            .and_then(Json::as_str)
            .unwrap_or("unknown");
        println!(
            "zluda-oracle-self-test: OK (oracle_status={status}, host_crates={host_count}, external_suites={ext_count})"
        );
        return Ok(());
    }
    println!("{}", report.to_json_string(Some(2)));
    Ok(())
}

fn cmd_run_degraded_soak(repo_root: &Path, flags: &[String]) -> Result<(), String> {
    let mut bin_path: Option<PathBuf> = None;
    let mut write_baseline: Option<PathBuf> = None;
    let mut baseline: Option<PathBuf> = None;
    let mut self_test = false;

    let mut iter = flags.iter();
    while let Some(flag) = iter.next() {
        match flag.as_str() {
            "--bin" => {
                let v = iter
                    .next()
                    .ok_or_else(|| "--bin requires a path argument".to_string())?;
                bin_path = Some(PathBuf::from(v));
            }
            "--write-baseline" => {
                let v = iter
                    .next()
                    .ok_or_else(|| "--write-baseline requires a path argument".to_string())?;
                write_baseline = Some(PathBuf::from(v));
            }
            "--baseline" => {
                let v = iter
                    .next()
                    .ok_or_else(|| "--baseline requires a path argument".to_string())?;
                baseline = Some(PathBuf::from(v));
            }
            "--self-test" => self_test = true,
            other => return Err(format!("unknown run-degraded-soak flag: {other}")),
        }
    }

    if self_test {
        let base_path = baseline
            .map(|p| {
                if p.is_absolute() {
                    p
                } else {
                    repo_root.join(p)
                }
            })
            .unwrap_or_else(|| repo_root.join("tests/degraded-soak-baseline.json"));
        let base = load_bounded_json_object(&base_path, MAX_CUDA_BASELINE_BYTES)?;
        if !check_degraded_soak_baseline(&base, &base).is_empty() {
            return Err("self-test failed: baseline did not validate against itself".to_string());
        }
        let mut bad = base.clone();
        bad.insert("passed".to_string(), Json::Int(0));
        bad.insert("pass_bps".to_string(), Json::Int(0));
        if let Some(Json::Array(items)) = bad.get_mut("scenarios")
            && let Some(Json::Object(first)) = items.first_mut()
        {
            first.insert("passed".to_string(), Json::Bool(false));
        }
        let errs = check_degraded_soak_baseline(&bad, &base);
        if errs.len() != 3 {
            return Err(format!(
                "self-test failed: expected 3 regression errors, got {}",
                errs.len()
            ));
        }
        println!("self-test OK: regression_guard=true");
        return Ok(());
    }

    let Some(bin) = bin_path else {
        return Err("--bin is required unless --self-test is set".to_string());
    };
    let report = build_degraded_soak_report(&bin)?;
    if let Some(out_path) = write_baseline {
        let resolved_out = if out_path.is_absolute() {
            out_path
        } else {
            repo_root.join(out_path)
        };
        let rendered = format!("{}\n", Json::Object(report.clone()).to_json_string(Some(2)));
        std::fs::write(&resolved_out, rendered)
            .map_err(|e| format!("write {}: {e}", resolved_out.display()))?;
    }
    let total = report
        .get("total")
        .and_then(Json::as_non_neg_u64)
        .unwrap_or(0);
    let passed = report
        .get("passed")
        .and_then(Json::as_non_neg_u64)
        .unwrap_or(0);
    let pass_bps = report
        .get("pass_bps")
        .and_then(Json::as_non_neg_u64)
        .unwrap_or(0);
    println!("degraded-soak: total={total} passed={passed} pass_bps={pass_bps}");

    if let Some(base_path) = baseline {
        let resolved_base = if base_path.is_absolute() {
            base_path
        } else {
            repo_root.join(base_path)
        };
        let base_doc = load_bounded_json_object(&resolved_base, MAX_CUDA_BASELINE_BYTES)?;
        let errs = check_degraded_soak_baseline(&report, &base_doc);
        if !errs.is_empty() {
            for e in &errs {
                eprintln!("REGRESSION: {e}");
            }
            return Err(format!(
                "degraded-soak baseline failed ({} regression(s))",
                errs.len()
            ));
        }
        println!("baseline check: PASS (non-regressing)");
    }
    Ok(())
}

fn cmd_compare_4fs_zen5(repo_root: &Path, flags: &[String]) -> Result<(), u8> {
    let mut baseline: Option<PathBuf> = None;
    let mut candidate: Option<PathBuf> = None;
    let mut max_regression_pct: Option<f64> = None;
    let mut output: Option<PathBuf> = None;
    let mut check_delta: Option<PathBuf> = None;

    let mut iter = flags.iter();
    while let Some(flag) = iter.next() {
        match flag.as_str() {
            "--baseline" => {
                let Some(v) = iter.next() else {
                    eprintln!("ERROR: --baseline requires a path argument");
                    return Err(2);
                };
                baseline = Some(PathBuf::from(v));
            }
            "--candidate" => {
                let Some(v) = iter.next() else {
                    eprintln!("ERROR: --candidate requires a path argument");
                    return Err(2);
                };
                candidate = Some(PathBuf::from(v));
            }
            "--max-regression-pct" => {
                let Some(v) = iter.next() else {
                    eprintln!("ERROR: --max-regression-pct requires a numeric argument");
                    return Err(2);
                };
                let Ok(parsed) = v.parse::<f64>() else {
                    eprintln!("ERROR: invalid --max-regression-pct value: {v}");
                    return Err(2);
                };
                max_regression_pct = Some(parsed);
            }
            "--output" => {
                let Some(v) = iter.next() else {
                    eprintln!("ERROR: --output requires a path argument");
                    return Err(2);
                };
                output = Some(PathBuf::from(v));
            }
            "--check-delta" => {
                let Some(v) = iter.next() else {
                    eprintln!("ERROR: --check-delta requires a path argument");
                    return Err(2);
                };
                check_delta = Some(PathBuf::from(v));
            }
            other => {
                eprintln!("ERROR: unknown compare-4fs-zen5 flag: {other}");
                return Err(2);
            }
        }
    }

    if let Some(delta_path) = check_delta {
        let resolved = if delta_path.is_absolute() {
            delta_path
        } else {
            repo_root.join(delta_path)
        };
        let doc = match load_bounded_json_object(&resolved, MAX_BATCH6_JSON_BYTES) {
            Ok(d) => d,
            Err(e) => {
                eprintln!("ERROR: {e}");
                return Err(1);
            }
        };
        let errs = validate_delta_report(&doc);
        if !errs.is_empty() {
            for e in &errs {
                eprintln!("ERROR: {e}");
            }
            return Err(1);
        }
        let entries = doc
            .get("deltas")
            .and_then(Json::as_array)
            .map_or(0, |a| a.len());
        let compared = doc
            .get("compared_count")
            .and_then(Json::as_non_neg_u64)
            .unwrap_or(0);
        println!("delta: OK ({entries} entries, compared={compared})");
        return Ok(());
    }

    let (Some(base_path), Some(cand_path)) = (baseline, candidate) else {
        eprintln!("ERROR: --baseline and --candidate are required");
        return Err(2);
    };
    let resolved_base = if base_path.is_absolute() {
        base_path
    } else {
        repo_root.join(base_path)
    };
    let resolved_cand = if cand_path.is_absolute() {
        cand_path
    } else {
        repo_root.join(cand_path)
    };
    let base_doc = match load_bounded_json_object(&resolved_base, MAX_BATCH6_JSON_BYTES) {
        Ok(d) => d,
        Err(e) => {
            eprintln!("ERROR: {e}");
            return Err(2);
        }
    };
    let cand_doc = match load_bounded_json_object(&resolved_cand, MAX_BATCH6_JSON_BYTES) {
        Ok(d) => d,
        Err(e) => {
            eprintln!("ERROR: {e}");
            return Err(2);
        }
    };
    let (report, regressions) = match compare_4fs_reports(&base_doc, &cand_doc, max_regression_pct)
    {
        Ok(pair) => pair,
        Err(e) => {
            eprintln!("ERROR: {e}");
            return Err(2);
        }
    };
    let rendered = format!("{}\n", report.to_json_string(Some(2)));
    if let Some(out_path) = output {
        let resolved_out = if out_path.is_absolute() {
            out_path
        } else {
            repo_root.join(out_path)
        };
        if let Err(e) = std::fs::write(&resolved_out, rendered) {
            eprintln!("ERROR: write {}: {e}", resolved_out.display());
            return Err(2);
        }
    } else {
        print!("{rendered}");
    }
    if !regressions.is_empty() {
        for reg in &regressions {
            eprintln!("REGRESSION: {reg}");
        }
        return Err(1);
    }
    Ok(())
}

fn cmd_audit_corelibs_symbols(repo_root: &Path, flags: &[String]) -> Result<(), u8> {
    let mut json_input: Option<PathBuf> = None;
    let mut elf_paths: Vec<PathBuf> = Vec::new();
    let mut format = "json".to_string();
    let mut output: Option<PathBuf> = None;
    let mut fail_on_missing = false;

    let mut iter = flags.iter();
    while let Some(flag) = iter.next() {
        match flag.as_str() {
            "--json-input" => {
                let Some(v) = iter.next() else {
                    eprintln!("audit-corelibs-symbols: --json-input requires a path");
                    return Err(2);
                };
                json_input = Some(PathBuf::from(v));
            }
            "--elf" => {
                let mut saw = false;
                while let Some(next) = iter.clone().next() {
                    if next.starts_with('-') {
                        break;
                    }
                    if let Some(v) = iter.next() {
                        elf_paths.push(PathBuf::from(v));
                        saw = true;
                    }
                }
                if !saw {
                    eprintln!("audit-corelibs-symbols: --elf requires at least one path");
                    return Err(2);
                }
            }
            "--format" => {
                let Some(v) = iter.next() else {
                    eprintln!("audit-corelibs-symbols: --format requires json or markdown");
                    return Err(2);
                };
                if v != "json" && v != "markdown" {
                    eprintln!("audit-corelibs-symbols: unsupported format: {v}");
                    return Err(2);
                }
                format = v.clone();
            }
            "--output" => {
                let Some(v) = iter.next() else {
                    eprintln!("audit-corelibs-symbols: --output requires a path");
                    return Err(2);
                };
                output = Some(PathBuf::from(v));
            }
            "--fail-on-missing" => fail_on_missing = true,
            other => {
                eprintln!("audit-corelibs-symbols: unknown flag: {other}");
                return Err(2);
            }
        }
    }

    if json_input.is_some() == !elf_paths.is_empty() {
        eprintln!("audit-corelibs-symbols: specify exactly one of --json-input or --elf");
        return Err(2);
    }

    let report = if let Some(path) = json_input {
        let resolved = if path.is_absolute() {
            path
        } else {
            repo_root.join(path)
        };
        load_corelibs_fixture(&resolved)
    } else {
        let resolved: Vec<PathBuf> = elf_paths
            .into_iter()
            .map(|p| {
                if p.is_absolute() {
                    p
                } else {
                    repo_root.join(p)
                }
            })
            .collect();
        inspect_corelibs_elf_paths(&resolved)
    };
    let report = match report {
        Ok(r) => r,
        Err(e) => {
            eprintln!("audit-corelibs-symbols: {e}");
            return Err(2);
        }
    };

    let rendered = if format == "json" {
        format!("{}\n", Json::Object(report.clone()).to_json_string(Some(2)))
    } else {
        render_corelibs_markdown(&report)
    };
    if let Some(out_path) = output {
        let resolved_out = if out_path.is_absolute() {
            out_path
        } else {
            repo_root.join(out_path)
        };
        if let Err(e) = std::fs::write(&resolved_out, rendered) {
            eprintln!(
                "audit-corelibs-symbols: write {}: {e}",
                resolved_out.display()
            );
            return Err(2);
        }
    } else {
        print!("{rendered}");
    }

    let missing = report
        .get("total_missing")
        .and_then(Json::as_non_neg_u64)
        .unwrap_or(0);
    if fail_on_missing && missing > 0 {
        Err(1)
    } else {
        Ok(())
    }
}

fn cmd_audit_compression_symbols(repo_root: &Path, flags: &[String]) -> Result<(), u8> {
    let mut json_input: Option<PathBuf> = None;
    let mut elf_path: Option<PathBuf> = None;
    let mut soname: Option<String> = None;
    let mut demand_elf: Option<PathBuf> = None;
    let mut format = "json".to_string();
    let mut output: Option<PathBuf> = None;
    let mut fail_on_missing = false;

    let mut iter = flags.iter();
    while let Some(flag) = iter.next() {
        match flag.as_str() {
            "--json-input" => {
                let Some(v) = iter.next() else {
                    eprintln!("audit-compression-symbols: --json-input requires a path");
                    return Err(2);
                };
                json_input = Some(PathBuf::from(v));
            }
            "--elf" => {
                let Some(v) = iter.next() else {
                    eprintln!("audit-compression-symbols: --elf requires a path");
                    return Err(2);
                };
                elf_path = Some(PathBuf::from(v));
            }
            "--soname" => {
                let Some(v) = iter.next() else {
                    eprintln!("audit-compression-symbols: --soname requires a value");
                    return Err(2);
                };
                soname = Some(v.clone());
            }
            "--demand-elf" => {
                let Some(v) = iter.next() else {
                    eprintln!("audit-compression-symbols: --demand-elf requires a path");
                    return Err(2);
                };
                demand_elf = Some(PathBuf::from(v));
            }
            "--format" => {
                let Some(v) = iter.next() else {
                    eprintln!("audit-compression-symbols: --format requires json or markdown");
                    return Err(2);
                };
                if v != "json" && v != "markdown" {
                    eprintln!("audit-compression-symbols: unsupported format: {v}");
                    return Err(2);
                }
                format = v.clone();
            }
            "--output" => {
                let Some(v) = iter.next() else {
                    eprintln!("audit-compression-symbols: --output requires a path");
                    return Err(2);
                };
                output = Some(PathBuf::from(v));
            }
            "--fail-on-missing" => fail_on_missing = true,
            other => {
                eprintln!("audit-compression-symbols: unknown flag: {other}");
                return Err(2);
            }
        }
    }

    if json_input.is_some() == elf_path.is_some() {
        eprintln!("audit-compression-symbols: specify exactly one of --json-input or --elf");
        return Err(2);
    }

    let report_res = if let Some(path) = json_input {
        let resolved = if path.is_absolute() {
            path
        } else {
            repo_root.join(path)
        };
        load_bounded_json_object(&resolved, MAX_BATCH7_JSON_BYTES)
            .and_then(|doc| evaluate_compression_fixture(&doc, soname.as_deref()))
    } else if let Some(elf) = elf_path {
        let Some(ref target_soname) = soname else {
            eprintln!("audit-compression-symbols: --soname is required when using --elf");
            return Err(2);
        };
        let resolved_elf = if elf.is_absolute() {
            elf
        } else {
            repo_root.join(elf)
        };
        run_readelf(&["-Ws", "--wide"], &resolved_elf).and_then(|sym_text| {
            let provided = parse_readelf_symbols(&sym_text, false);
            let demanded = if let Some(ref dem_path) = demand_elf {
                let resolved_dem = if dem_path.is_absolute() {
                    dem_path.clone()
                } else {
                    repo_root.join(dem_path)
                };
                let dyn_text = run_readelf(&["-d"], &resolved_dem)?;
                let needed = parse_readelf_dynamic_needed(&dyn_text);
                if needed.contains(target_soname) {
                    let und_text = run_readelf(&["-Ws", "--wide"], &resolved_dem)?;
                    Some(parse_readelf_symbols(&und_text, true))
                } else {
                    None
                }
            } else {
                None
            };
            let item = evaluate_compression_parity(target_soname, &provided, demanded.as_deref())?;
            let ok = item.get("parity_ok") == Some(&Json::Bool(true));
            let mut map = std::collections::BTreeMap::new();
            map.insert("milestone".to_string(), Json::Str("M67.2".to_string()));
            map.insert("ticket".to_string(), Json::Str("DAB-3671".to_string()));
            map.insert("mode".to_string(), Json::Str("readelf".to_string()));
            map.insert(
                "libraries".to_string(),
                Json::Array(vec![Json::Object(item)]),
            );
            map.insert("all_parity_ok".to_string(), Json::Bool(ok));
            Ok(map)
        })
    } else {
        Err("internal flag error".to_string())
    };

    let report = match report_res {
        Ok(r) => r,
        Err(e) => {
            eprintln!("audit-compression-symbols: {e}");
            return Err(2);
        }
    };
    let rendered = if format == "json" {
        format!("{}\n", Json::Object(report.clone()).to_json_string(Some(2)))
    } else {
        format_compression_markdown(&report)
    };
    if let Some(out_path) = output {
        let resolved_out = if out_path.is_absolute() {
            out_path
        } else {
            repo_root.join(out_path)
        };
        if let Err(e) = atomic_write_no_symlink(&resolved_out, &rendered) {
            eprintln!("audit-compression-symbols: {e}");
            return Err(2);
        }
    } else {
        print!("{rendered}");
    }
    let all_ok = report.get("all_parity_ok") == Some(&Json::Bool(true));
    if fail_on_missing && !all_ok {
        Err(1)
    } else {
        Ok(())
    }
}

fn cmd_simpipe_diff_verify(repo_root: &Path, flags: &[String]) -> Result<(), String> {
    let mut self_test = false;
    let mut traces: Option<PathBuf> = None;

    let mut iter = flags.iter();
    while let Some(flag) = iter.next() {
        match flag.as_str() {
            "--self-test" => self_test = true,
            "--traces" => {
                let v = iter
                    .next()
                    .ok_or_else(|| "--traces requires a path argument".to_string())?;
                traces = Some(PathBuf::from(v));
            }
            other => return Err(format!("unknown simpipe-diff-verify flag: {other}")),
        }
    }
    if self_test {
        let summary = run_simpipe_self_test(repo_root)?;
        println!("{}", summary.to_json_string(None));
        return Ok(());
    }
    if let Some(path) = traces {
        let resolved = if path.is_absolute() {
            path
        } else {
            repo_root.join(path)
        };
        let doc = load_strict_json_object(&resolved, MAX_BATCH7_JSON_BYTES)?;
        let summary = verify_simpipe_trace_bundle(&doc)?;
        println!("{}", summary.to_json_string(None));
        return Ok(());
    }
    Err("specify --self-test or --traces PATH".to_string())
}

fn cmd_pipewire_abi_oracle(repo_root: &Path, flags: &[String]) -> Result<(), String> {
    let mut root = repo_root.to_path_buf();
    let mut self_test = false;
    let mut write_baseline: Option<PathBuf> = None;
    let mut baseline: Option<PathBuf> = None;
    let mut compare_specs: Vec<String> = Vec::new();

    let mut iter = flags.iter();
    while let Some(flag) = iter.next() {
        match flag.as_str() {
            "--root" => {
                let v = iter
                    .next()
                    .ok_or_else(|| "--root requires a path argument".to_string())?;
                root = PathBuf::from(v);
            }
            "--self-test" => self_test = true,
            "--write-baseline" => {
                let v = iter
                    .next()
                    .ok_or_else(|| "--write-baseline requires a path argument".to_string())?;
                write_baseline = Some(PathBuf::from(v));
            }
            "--baseline" => {
                let v = iter
                    .next()
                    .ok_or_else(|| "--baseline requires a path argument".to_string())?;
                baseline = Some(PathBuf::from(v));
            }
            "--compare-so" => {
                let v = iter
                    .next()
                    .ok_or_else(|| "--compare-so requires <pipewire|jack>=<path>".to_string())?;
                compare_specs.push(v.clone());
            }
            other => return Err(format!("unknown pipewire-abi-oracle flag: {other}")),
        }
    }

    let mut report = build_pipewire_report(&root)?;
    let mut errs = validate_pipewire_report(&report);
    if self_test {
        if !errs.is_empty() {
            return Err(errs.join("; "));
        }
        let mut degraded_pw = report.clone();
        if let Some(Json::Object(pw)) = degraded_pw.get_mut("pipewire_exports")
            && let Some(Json::Array(syms)) = pw.get_mut("symbols")
        {
            syms.pop();
        }
        if compare_pipewire_baseline(&degraded_pw, &report).is_empty() {
            return Err("baseline comparator failed to detect missing pw_* export".to_string());
        }
        let mut degraded_jk = report.clone();
        if let Some(Json::Object(jk)) = degraded_jk.get_mut("jack_exports")
            && let Some(Json::Array(syms)) = jk.get_mut("symbols")
        {
            syms.pop();
        }
        if compare_pipewire_baseline(&degraded_jk, &report).is_empty() {
            return Err("baseline comparator failed to detect missing jack_* export".to_string());
        }
        let mut degraded_spa = report.clone();
        if let Some(Json::Object(spa)) = degraded_spa.get_mut("spa_struct_layouts_lp64")
            && let Some(Json::Object(buf)) = spa.get_mut("SpaBuffer")
        {
            buf.insert("asserted_bytes".to_string(), Json::Int(99));
        }
        if compare_pipewire_baseline(&degraded_spa, &report).is_empty() {
            return Err("baseline comparator failed to detect SPA layout drift".to_string());
        }
        let mut degraded_jack_l = report.clone();
        if let Some(Json::Object(jl)) = degraded_jack_l.get_mut("jack_struct_layouts_lp64")
            && let Some(Json::Object(ev)) = jl.get_mut("JackMidiEvent")
        {
            ev.insert("asserted_bytes".to_string(), Json::Int(99));
        }
        if compare_pipewire_baseline(&degraded_jack_l, &report).is_empty() {
            return Err("baseline comparator failed to detect JACK layout drift".to_string());
        }
        let sample_nm = "0000000000001000 T pw_init@@PIPEWIRE_0\n0000000000001020 W pw_deinit@PIPEWIRE_0\n                 U malloc\n0000000000001040 T other_sym\n";
        let parsed = parse_nm_defined_symbols(sample_nm, "pw_");
        if parsed != vec!["pw_deinit".to_string(), "pw_init".to_string()] {
            return Err(format!("unexpected nm parse result: {parsed:?}"));
        }
        let ok_diff = diff_symbol_sets(&["pw_init".to_string(), "pw_deinit".to_string()], &parsed);
        let bad_diff =
            diff_symbol_sets(&["pw_init".to_string(), "pw_missing".to_string()], &parsed);
        if ok_diff.get("match") != Some(&Json::Bool(true))
            || bad_diff.get("match") != Some(&Json::Bool(false))
        {
            return Err("nm diff self-test failed".to_string());
        }
        let pw_c = report
            .get("pipewire_exports")
            .and_then(Json::as_object)
            .and_then(|o| o.get("count"))
            .and_then(Json::as_non_neg_u64)
            .unwrap_or(0);
        let jk_c = report
            .get("jack_exports")
            .and_then(Json::as_object)
            .and_then(|o| o.get("count"))
            .and_then(Json::as_non_neg_u64)
            .unwrap_or(0);
        println!(
            "pipewire_abi_oracle: SELF_TEST_OK (pw={pw_c}, jack={jk_c}, spa_layouts={}/{}, jack_layouts={}/{}, parity=4/4, nm_diff=OK)",
            EXPECTED_SPA_LAYOUTS_LP64.len(),
            EXPECTED_SPA_LAYOUTS_LP64.len(),
            EXPECTED_JACK_LAYOUTS_LP64.len(),
            EXPECTED_JACK_LAYOUTS_LP64.len(),
        );
        return Ok(());
    }

    if let Some(base_path) = baseline {
        let resolved = if base_path.is_absolute() {
            base_path
        } else {
            repo_root.join(base_path)
        };
        let base_doc = load_pipewire_baseline(&resolved)?;
        errs.extend(compare_pipewire_baseline(&report, &base_doc));
    }
    for spec in compare_specs {
        let Some((lib_key, raw_path)) = spec.split_once('=') else {
            errs.push(format!(
                "invalid --compare-so spec '{spec}', expected <pipewire|jack>=<path>"
            ));
            continue;
        };
        let (prefix, exp_key) = match lib_key {
            "pipewire" => ("pw_", "pipewire_exports"),
            "jack" => ("jack_", "jack_exports"),
            other => {
                errs.push(format!(
                    "unsupported --compare-so target '{other}', expected pipewire or jack"
                ));
                continue;
            }
        };
        let so_path = PathBuf::from(raw_path);
        if !so_path.is_file() {
            errs.push(format!("shared library not found: {}", so_path.display()));
            continue;
        }
        match extract_elf_defined_symbols(&so_path, prefix) {
            Ok(actual) => {
                let expected: Vec<String> = report
                    .get(exp_key)
                    .and_then(Json::as_object)
                    .and_then(|o| o.get("symbols"))
                    .and_then(Json::as_array)
                    .into_iter()
                    .flatten()
                    .filter_map(Json::as_str)
                    .map(str::to_string)
                    .collect();
                let diff = diff_symbol_sets(&expected, &actual);
                if diff.get("match") != Some(&Json::Bool(true)) {
                    errs.push(format!("nm -D symbol mismatch for {lib_key}"));
                }
                if let Some(Json::Object(map)) = report.get_mut("candidate_so_diffs") {
                    map.insert(lib_key.to_string(), Json::Object(diff));
                } else {
                    let mut map = std::collections::BTreeMap::new();
                    map.insert(lib_key.to_string(), Json::Object(diff));
                    report.insert("candidate_so_diffs".to_string(), Json::Object(map));
                }
            }
            Err(e) => errs.push(e),
        }
    }
    if !errs.is_empty() {
        for e in &errs {
            eprintln!("ERROR: {e}");
        }
        return Err(format!(
            "pipewire-abi-oracle failed ({} error(s))",
            errs.len()
        ));
    }
    if let Some(out_path) = write_baseline {
        let resolved = if out_path.is_absolute() {
            out_path
        } else {
            repo_root.join(out_path)
        };
        let rendered = format!("{}\n", Json::Object(report).to_json_string(Some(2)));
        atomic_write_no_symlink(&resolved, &rendered)?;
        println!("pipewire_abi_oracle: WROTE {}", resolved.display());
        return Ok(());
    }
    let pw_c = report
        .get("pipewire_exports")
        .and_then(Json::as_object)
        .and_then(|o| o.get("count"))
        .and_then(Json::as_non_neg_u64)
        .unwrap_or(0);
    let jk_c = report
        .get("jack_exports")
        .and_then(Json::as_object)
        .and_then(|o| o.get("count"))
        .and_then(Json::as_non_neg_u64)
        .unwrap_or(0);
    println!(
        "pipewire_abi_oracle: OK (pw={pw_c}, jack={jk_c}, spa_layouts={}/{}, jack_layouts={}/{}, parity=4/4)",
        EXPECTED_SPA_LAYOUTS_LP64.len(),
        EXPECTED_SPA_LAYOUTS_LP64.len(),
        EXPECTED_JACK_LAYOUTS_LP64.len(),
        EXPECTED_JACK_LAYOUTS_LP64.len(),
    );
    Ok(())
}

fn cmd_sass_diff_oracle(flags: &[String]) -> Result<(), u8> {
    let mut synthetic_fixture = "tests/fixtures/sass_diff_synthetic.json".to_string();
    let mut baseline_out: Option<String> = None;
    let mut probe_only = false;
    let mut exec_oracle: Option<String> = None;
    let mut input_cubin: Option<String> = None;

    let mut iter = flags.iter();
    while let Some(flag) = iter.next() {
        match flag.as_str() {
            "--synthetic-fixture" => {
                let Some(v) = iter.next() else {
                    eprintln!("sass-diff-oracle: --synthetic-fixture requires a path");
                    return Err(2);
                };
                synthetic_fixture = v.clone();
            }
            "--baseline-out" => {
                let Some(v) = iter.next() else {
                    eprintln!("sass-diff-oracle: --baseline-out requires a path");
                    return Err(2);
                };
                baseline_out = Some(v.clone());
            }
            "--probe-only" => probe_only = true,
            "--exec-oracle" => {
                let Some(v) = iter.next() else {
                    eprintln!("sass-diff-oracle: --exec-oracle requires cuobjdump or nvdisasm");
                    return Err(2);
                };
                exec_oracle = Some(v.clone());
            }
            "--input-cubin" => {
                let Some(v) = iter.next() else {
                    eprintln!("sass-diff-oracle: --input-cubin requires a path");
                    return Err(2);
                };
                input_cubin = Some(v.clone());
            }
            other => {
                eprintln!("sass-diff-oracle: unknown flag: {other}");
                return Err(2);
            }
        }
    }

    if probe_only {
        let mut map = std::collections::BTreeMap::new();
        for tool in ["cuobjdump", "nvdisasm"] {
            match probe_sass_tool(tool) {
                Ok(entry) => {
                    map.insert(tool.to_string(), Json::Object(entry));
                }
                Err(e) => {
                    eprintln!("sass-diff-oracle: {e}");
                    return Err(2);
                }
            }
        }
        println!("{}", Json::Object(map).to_json_string(Some(2)));
        return Ok(());
    }

    if let Some(tool) = exec_oracle {
        let Some(cubin) = input_cubin else {
            eprintln!("sass-diff-oracle: --input-cubin is required with --exec-oracle");
            return Err(2);
        };
        let res = match run_sass_external_tool(&tool, &cubin) {
            Ok(m) => m,
            Err(e) => {
                eprintln!("sass-diff-oracle: {e}");
                return Err(2);
            }
        };
        let status = res.get("status").and_then(Json::as_str).unwrap_or("");
        let ok = status == "ok" || status == "env-blocked";
        println!("{}", Json::Object(res).to_json_string(Some(2)));
        return if ok { Ok(()) } else { Err(1) };
    }

    let report = match evaluate_sass_synthetic_fixture(&synthetic_fixture) {
        Ok(r) => r,
        Err(e) => {
            eprintln!("sass-diff-oracle: {e}");
            return Err(2);
        }
    };
    let rendered = format!("{}\n", Json::Object(report.clone()).to_json_string(Some(2)));
    if let Some(out_raw) = baseline_out {
        let safe = match validate_sass_path(&out_raw, false, SASS_MAX_INPUT_BYTES) {
            Ok(p) => p,
            Err(e) => {
                eprintln!("sass-diff-oracle: {e}");
                return Err(2);
            }
        };
        if let Err(e) = atomic_write_no_symlink(&safe, &rendered) {
            eprintln!("sass-diff-oracle: {e}");
            return Err(2);
        }
    } else {
        print!("{rendered}");
    }
    let failed = report
        .get("synthetic_suite")
        .and_then(Json::as_object)
        .and_then(|s| s.get("cases_failed"))
        .and_then(Json::as_non_neg_u64)
        .unwrap_or(1);
    if failed == 0 { Ok(()) } else { Err(1) }
}

fn cmd_run_dual_elysia_chaos(flags: &[String]) -> Result<(), u8> {
    let mut virtual_disk = "virtual/l2-scratch.qcow2".to_string();
    let mut output: Option<String> = None;

    let mut iter = flags.iter();
    while let Some(flag) = iter.next() {
        match flag.as_str() {
            "--virtual-disk" => {
                let Some(v) = iter.next() else {
                    eprintln!("run-dual-elysia-chaos: --virtual-disk requires a path");
                    return Err(2);
                };
                virtual_disk = v.clone();
            }
            "--output" => {
                let Some(v) = iter.next() else {
                    eprintln!("run-dual-elysia-chaos: --output requires a path");
                    return Err(2);
                };
                output = Some(v.clone());
            }
            "--skip-live-probe" => {}
            other => {
                eprintln!("run-dual-elysia-chaos: unknown flag: {other}");
                return Err(2);
            }
        }
    }

    let report = match run_dual_elysia_chaos(&virtual_disk) {
        Ok(r) => r,
        Err(e) => {
            eprintln!("run-dual-elysia-chaos: {e}");
            return Err(2);
        }
    };
    let rendered = format!("{}\n", Json::Object(report.clone()).to_json_string(Some(2)));
    if let Some(out_raw) = output {
        let safe = match validate_chaos_path(&out_raw, true) {
            Ok(p) => p,
            Err(e) => {
                eprintln!("run-dual-elysia-chaos: {e}");
                return Err(2);
            }
        };
        if let Err(e) = atomic_write_no_symlink(&safe, &rendered) {
            eprintln!("run-dual-elysia-chaos: {e}");
            return Err(2);
        }
    } else {
        print!("{rendered}");
    }
    let failed = report
        .get("totals")
        .and_then(Json::as_object)
        .and_then(|t| t.get("scenarios_failed"))
        .and_then(Json::as_non_neg_u64)
        .unwrap_or(1);
    let deny_ok = report
        .get("denylist_guards")
        .and_then(Json::as_object)
        .and_then(|d| d.get("status"))
        .and_then(Json::as_str)
        == Some("pass");
    if failed == 0 && deny_ok {
        Ok(())
    } else {
        Err(1)
    }
}

fn cmd_bench_4fs_zen5(repo_root: &Path, flags: &[String]) -> Result<(), u8> {
    let mut mode = "plan".to_string();
    let mut rounds = ZEN5_DEFAULT_ROUNDS;
    let mut output: Option<PathBuf> = None;
    let mut check_baseline: Option<PathBuf> = None;

    let mut iter = flags.iter();
    while let Some(flag) = iter.next() {
        match flag.as_str() {
            "--mode" => {
                let Some(v) = iter.next() else {
                    eprintln!("ERROR: --mode requires plan or run");
                    return Err(2);
                };
                mode = v.clone();
            }
            "--rounds" => {
                let Some(v) = iter.next() else {
                    eprintln!("ERROR: --rounds requires an integer");
                    return Err(2);
                };
                let Ok(n) = v.parse::<i64>() else {
                    eprintln!("ERROR: invalid --rounds value: {v}");
                    return Err(2);
                };
                rounds = n;
            }
            "--output" => {
                let Some(v) = iter.next() else {
                    eprintln!("ERROR: --output requires a path");
                    return Err(2);
                };
                output = Some(PathBuf::from(v));
            }
            "--check-baseline" => {
                let Some(v) = iter.next() else {
                    eprintln!("ERROR: --check-baseline requires a path");
                    return Err(2);
                };
                check_baseline = Some(PathBuf::from(v));
            }
            other => {
                eprintln!("ERROR: unknown bench-4fs-zen5 flag: {other}");
                return Err(2);
            }
        }
    }

    if let Some(base_path) = check_baseline {
        let resolved = if base_path.is_absolute() {
            base_path
        } else {
            repo_root.join(base_path)
        };
        return match check_4fs_baseline_file(&resolved) {
            Ok(count) => {
                println!("baseline: OK ({count} entries)");
                Ok(())
            }
            Err(errs) => {
                for e in &errs {
                    eprintln!("ERROR: {e}");
                }
                Err(1)
            }
        };
    }

    if rounds < 1 {
        eprintln!("ERROR: --rounds must be >= 1");
        return Err(2);
    }
    if mode != "plan" {
        eprintln!(
            "ERROR: live '--mode run' requires dedicated hardware execution; use '--mode plan' or '--check-baseline'"
        );
        return Err(2);
    }
    let rendered = format!(
        "{}\n",
        Json::Object(build_4fs_plan(rounds)).to_json_string(Some(2))
    );
    if let Some(out_path) = output {
        let resolved = if out_path.is_absolute() {
            out_path
        } else {
            repo_root.join(out_path)
        };
        if let Err(e) = atomic_write_no_symlink(&resolved, &rendered) {
            eprintln!("ERROR: {e}");
            return Err(2);
        }
    } else {
        print!("{rendered}");
    }
    Ok(())
}

fn cmd_audit_openssl_symbols(flags: &[String]) -> Result<(), u8> {
    let mut elf_paths: Vec<PathBuf> = Vec::new();
    let mut json_input: Option<PathBuf> = None;
    let mut backend = "both".to_string();
    let mut format = "json".to_string();
    let mut output: Option<PathBuf> = None;
    let mut follow_symlinks = false;
    let mut fail_on_deprecated = false;

    let mut iter = flags.iter();
    while let Some(flag) = iter.next() {
        match flag.as_str() {
            "--elf" => {
                let mut saw = false;
                while let Some(next) = iter.clone().next() {
                    if next.starts_with('-') {
                        break;
                    }
                    if let Some(v) = iter.next() {
                        elf_paths.push(PathBuf::from(v));
                        saw = true;
                    }
                }
                if !saw {
                    eprintln!("audit-openssl-symbols: error: --elf requires at least one path");
                    return Err(1);
                }
            }
            "--json-input" => {
                let Some(v) = iter.next() else {
                    eprintln!("audit-openssl-symbols: error: --json-input requires a path");
                    return Err(1);
                };
                json_input = Some(PathBuf::from(v));
            }
            "--backend" => {
                let Some(v) = iter.next() else {
                    eprintln!("audit-openssl-symbols: error: --backend requires a value");
                    return Err(1);
                };
                if !matches!(v.as_str(), "rustls-openssl-compat" | "rustyssl" | "both") {
                    eprintln!("audit-openssl-symbols: error: unsupported backend: {v}");
                    return Err(1);
                }
                backend = v.clone();
            }
            "--format" => {
                let Some(v) = iter.next() else {
                    eprintln!("audit-openssl-symbols: error: --format requires json or markdown");
                    return Err(1);
                };
                if !matches!(v.as_str(), "json" | "markdown") {
                    eprintln!("audit-openssl-symbols: error: unsupported format: {v}");
                    return Err(1);
                }
                format = v.clone();
            }
            "--output" => {
                let Some(v) = iter.next() else {
                    eprintln!("audit-openssl-symbols: error: --output requires a path");
                    return Err(1);
                };
                output = Some(PathBuf::from(v));
            }
            "--follow-symlinks" => follow_symlinks = true,
            "--fail-on-deprecated" => fail_on_deprecated = true,
            other => {
                eprintln!("audit-openssl-symbols: error: unknown flag: {other}");
                return Err(1);
            }
        }
    }

    if json_input.is_some() == !elf_paths.is_empty() {
        eprintln!("audit-openssl-symbols: error: specify exactly one of --elf or --json-input");
        return Err(1);
    }

    let records = if let Some(path) = json_input {
        load_openssl_json_fixture(&path, follow_symlinks)
    } else {
        let mut recs = Vec::with_capacity(elf_paths.len());
        let mut err_msg = None;
        for path in &elf_paths {
            let label = path.to_string_lossy();
            match read_regular_file_bounded(path, OPENSSL_MAX_ELF_BYTES, follow_symlinks)
                .and_then(|blob| parse_elf64_openssl_demand(&blob, &label))
            {
                Ok(r) => recs.push(r),
                Err(e) => {
                    err_msg = Some(e);
                    break;
                }
            }
        }
        match err_msg {
            Some(e) => Err(e),
            None => Ok(recs),
        }
    };
    let records = match records {
        Ok(r) => r,
        Err(e) => {
            eprintln!("audit-openssl-symbols: error: {e}");
            return Err(1);
        }
    };
    let report = build_openssl_report(&records, &backend);
    let rendered = if format == "json" {
        format!("{}\n", Json::Object(report.clone()).to_json_string(Some(2)))
    } else {
        render_openssl_markdown(&report)
    };
    if let Some(out_path) = output {
        if let Err(e) = atomic_write_no_symlink(&out_path, &rendered) {
            eprintln!("audit-openssl-symbols: error: {e}");
            return Err(1);
        }
    } else {
        print!("{rendered}");
    }
    let has_dep = report
        .get("summary")
        .and_then(Json::as_object)
        .and_then(|s| s.get("deprecated_symbols"))
        .and_then(Json::as_array)
        .is_some_and(|a| !a.is_empty());
    if fail_on_deprecated && has_dep {
        Err(2)
    } else {
        Ok(())
    }
}

fn cmd_profile_l1_runtime(flags: &[String]) -> Result<(), u8> {
    let mut dry_run = false;
    let mut offline_fixture: Option<PathBuf> = None;
    let mut format = "json".to_string();
    let mut output: Option<PathBuf> = None;

    let mut iter = flags.iter();
    while let Some(flag) = iter.next() {
        match flag.as_str() {
            "--dry-run" => dry_run = true,
            "--offline-fixture" => {
                let Some(v) = iter.next() else {
                    eprintln!("profile-l1-runtime: --offline-fixture requires a path");
                    return Err(2);
                };
                offline_fixture = Some(PathBuf::from(v));
            }
            "--format" => {
                let Some(v) = iter.next() else {
                    eprintln!("profile-l1-runtime: --format requires json or markdown");
                    return Err(2);
                };
                if !matches!(v.as_str(), "json" | "markdown") {
                    eprintln!("profile-l1-runtime: unsupported format: {v}");
                    return Err(2);
                }
                format = v.clone();
            }
            "--output" => {
                let Some(v) = iter.next() else {
                    eprintln!("profile-l1-runtime: --output requires a path");
                    return Err(2);
                };
                output = Some(PathBuf::from(v));
            }
            other => {
                eprintln!("profile-l1-runtime: unknown flag: {other}");
                return Err(2);
            }
        }
    }

    let report = if dry_run {
        build_pending_profile_report("dry_run", "PendingLive", None)
    } else if let Some(path) = offline_fixture {
        let raw_bytes = match read_regular_file_bounded(&path, BATCH9_MAX_JSON_BYTES, false) {
            Ok(b) => b,
            Err(e) => {
                eprintln!("profile-l1-runtime: {e}");
                return Err(2);
            }
        };
        let text = match String::from_utf8(raw_bytes) {
            Ok(t) => t,
            Err(_) => {
                eprintln!("profile-l1-runtime: fixture is not valid UTF-8");
                return Err(2);
            }
        };
        let parsed = match xtask::mini_json::parse_json(&text) {
            Ok(Json::Object(map)) => map,
            Ok(_) => {
                eprintln!("profile-l1-runtime: offline fixture must be a JSON object");
                return Err(2);
            }
            Err(e) => {
                eprintln!("profile-l1-runtime: {e}");
                return Err(2);
            }
        };
        let raw_map: std::collections::BTreeMap<String, String> = parsed
            .into_iter()
            .filter_map(|(k, v)| match v {
                Json::Str(s) => Some((k, s)),
                _ => None,
            })
            .collect();
        parse_raw_l1_snapshot(&raw_map, "offline_fixture", false)
    } else {
        eprintln!("profile-l1-runtime: specify --dry-run or --offline-fixture PATH");
        return Err(2);
    };

    let rendered = if format == "json" {
        format!("{}\n", Json::Object(report).to_json_string(Some(2)))
    } else {
        render_profile_markdown(&report)
    };
    if let Some(out_path) = output {
        if let Err(e) = atomic_write_no_symlink(&out_path, &rendered) {
            eprintln!("profile-l1-runtime: {e}");
            return Err(2);
        }
    } else {
        print!("{rendered}");
    }
    Ok(())
}

fn cmd_smoke_l1_elysia_root(flags: &[String]) -> Result<(), u8> {
    let mut philia_efi: Option<PathBuf> = None;
    let mut elysia_efi: Option<PathBuf> = None;
    let mut ovmf_code: Option<PathBuf> = None;
    let mut ovmf_vars: Option<PathBuf> = None;
    let mut timeout_secs: u64 = 20;
    let mut work_root = PathBuf::from("/agents/elysian/host/tmp");
    let mut out_path: Option<PathBuf> = None;

    let mut iter = flags.iter();
    while let Some(flag) = iter.next() {
        match flag.as_str() {
            "--philia-efi" => philia_efi = iter.next().map(PathBuf::from),
            "--elysia-efi" => elysia_efi = iter.next().map(PathBuf::from),
            "--ovmf-code" => ovmf_code = iter.next().map(PathBuf::from),
            "--ovmf-vars" => ovmf_vars = iter.next().map(PathBuf::from),
            "--timeout" => {
                let Some(Ok(n)) = iter.next().map(|v| v.parse::<u64>()) else {
                    eprintln!("smoke-l1-elysia-root: invalid --timeout");
                    return Err(2);
                };
                timeout_secs = n;
            }
            "--work-root" => {
                let Some(v) = iter.next() else {
                    eprintln!("smoke-l1-elysia-root: --work-root requires a path");
                    return Err(2);
                };
                work_root = PathBuf::from(v);
            }
            "--out" => out_path = iter.next().map(PathBuf::from),
            other => {
                eprintln!("smoke-l1-elysia-root: unknown flag: {other}");
                return Err(2);
            }
        }
    }

    let (Some(p_efi), Some(e_efi), Some(code), Some(vars), Some(out)) =
        (philia_efi, elysia_efi, ovmf_code, ovmf_vars, out_path)
    else {
        eprintln!(
            "smoke-l1-elysia-root: --philia-efi, --elysia-efi, --ovmf-code, --ovmf-vars, and --out are required"
        );
        return Err(2);
    };
    let report =
        match run_smoke_l1_elysia_root(&p_efi, &e_efi, &code, &vars, timeout_secs, &work_root) {
            Ok(r) => r,
            Err(e) => {
                eprintln!("smoke-l1-elysia-root: {e}");
                return Err(2);
            }
        };
    let rendered = format!("{}\n", Json::Object(report.clone()).to_json_string(Some(2)));
    if let Err(e) = atomic_write_no_symlink(&out, &rendered) {
        eprintln!("smoke-l1-elysia-root: {e}");
        return Err(2);
    }
    print!("{rendered}");
    if report.get("status").and_then(Json::as_str) == Some("pass") {
        Ok(())
    } else {
        Err(1)
    }
}

fn cmd_verify_l1_dogfood(repo_root: &Path, flags: &[String]) -> Result<(), u8> {
    let mut baseline = PathBuf::from("tests/l1-dogfood-baseline.json");
    let mut iter = flags.iter();
    while let Some(flag) = iter.next() {
        match flag.as_str() {
            "--baseline" => {
                let Some(v) = iter.next() else {
                    eprintln!("verify-l1-dogfood: --baseline requires a path");
                    return Err(EXIT_INCOMPLETE);
                };
                baseline = PathBuf::from(v);
            }
            other => {
                eprintln!("verify-l1-dogfood: unknown flag: {other}");
                return Err(EXIT_INCOMPLETE);
            }
        }
    }
    let resolved = if baseline.is_absolute() {
        baseline
    } else {
        repo_root.join(baseline)
    };
    let doc = match load_bounded_json_object(&resolved, MAX_BATCH10_JSON_BYTES) {
        Ok(d) => d,
        Err(e) => {
            eprintln!("FAIL: {e}");
            return Err(EXIT_FAIL);
        }
    };
    let errors = validate_l1_dogfood_baseline(&doc);
    if !errors.is_empty() {
        for err in &errors {
            eprintln!("FAIL: {err}");
        }
        return Err(EXIT_FAIL);
    }
    println!("{}", summarize_l1_dogfood(&doc));
    Ok(())
}

fn cmd_run_win_gdk_oracle(repo_root: &Path, flags: &[String]) -> Result<(), u8> {
    let mut root = repo_root.to_path_buf();
    let mut self_test = false;
    let mut run_cargo = false;
    let mut write_baseline: Option<PathBuf> = None;
    let mut baseline: Option<PathBuf> = None;
    let mut larp_bin_dir = env::var("ELYSIAN_LARP_BIN_DIR").ok();
    let mut expected_sha256 = env::var("ELYSIAN_LARP_SHA256").ok();
    let mut prefix = WIN_GDK_DEFAULT_PREFIX.to_string();

    let mut iter = flags.iter();
    while let Some(flag) = iter.next() {
        match flag.as_str() {
            "--root" => {
                let Some(v) = iter.next() else {
                    eprintln!("run-win-gdk-oracle: --root requires a path");
                    return Err(EXIT_INCOMPLETE);
                };
                root = PathBuf::from(v);
            }
            "--self-test" => self_test = true,
            "--run-cargo" => run_cargo = true,
            "--write-baseline" => {
                let Some(v) = iter.next() else {
                    eprintln!("run-win-gdk-oracle: --write-baseline requires a path");
                    return Err(EXIT_INCOMPLETE);
                };
                write_baseline = Some(PathBuf::from(v));
            }
            "--baseline" => {
                let Some(v) = iter.next() else {
                    eprintln!("run-win-gdk-oracle: --baseline requires a path");
                    return Err(EXIT_INCOMPLETE);
                };
                baseline = Some(PathBuf::from(v));
            }
            "--larp-bin-dir" => {
                let Some(v) = iter.next() else {
                    eprintln!("run-win-gdk-oracle: --larp-bin-dir requires a path");
                    return Err(EXIT_INCOMPLETE);
                };
                larp_bin_dir = Some(v.clone());
            }
            "--expected-sha256" => {
                let Some(v) = iter.next() else {
                    eprintln!("run-win-gdk-oracle: --expected-sha256 requires a digest");
                    return Err(EXIT_INCOMPLETE);
                };
                expected_sha256 = Some(v.clone());
            }
            "--prefix" => {
                let Some(v) = iter.next() else {
                    eprintln!("run-win-gdk-oracle: --prefix requires a path");
                    return Err(EXIT_INCOMPLETE);
                };
                prefix = v.clone();
            }
            other => {
                eprintln!("run-win-gdk-oracle: unknown flag: {other}");
                return Err(EXIT_INCOMPLETE);
            }
        }
    }

    if self_test {
        return match run_win_gdk_self_test(&root) {
            Ok(msg) => {
                println!("{msg}");
                Ok(())
            }
            Err(e) => {
                eprintln!("ERROR: {e}");
                Err(EXIT_FAIL)
            }
        };
    }

    let report = match build_win_gdk_report(&WinGdkReportOptions {
        root: &root,
        larp_bin_dir: larp_bin_dir.as_deref(),
        expected_sha256: expected_sha256.as_deref(),
        prefix_path: &prefix,
        run_cargo,
    }) {
        Ok(r) => r,
        Err(e) => {
            eprintln!("ERROR: {e}");
            return Err(EXIT_FAIL);
        }
    };

    if let Some(base_path) = baseline {
        let resolved_base = if base_path.is_absolute() {
            base_path
        } else {
            root.join(base_path)
        };
        let base_doc = match load_bounded_json_object(&resolved_base, MAX_BATCH10_JSON_BYTES) {
            Ok(d) => d,
            Err(e) => {
                eprintln!("ERROR: {e}");
                return Err(EXIT_FAIL);
            }
        };
        let cur_m1 = report.get("mode1_synthetic").and_then(Json::as_object);
        let base_m1 = base_doc.get("mode1_synthetic").and_then(Json::as_object);
        let cur_count = cur_m1
            .and_then(|o| o.get("check_count"))
            .and_then(Json::as_non_neg_u64)
            .unwrap_or(0);
        let base_count = base_m1
            .and_then(|o| o.get("check_count"))
            .and_then(Json::as_non_neg_u64)
            .unwrap_or(u64::MAX);
        let cur_pass = cur_m1.and_then(|o| o.get("status")).and_then(Json::as_str) == Some("pass");
        if cur_count < base_count || !cur_pass {
            eprintln!("ERROR: Mode-1 regression vs baseline");
            return Err(EXIT_FAIL);
        }
    }

    if let Some(out_path) = write_baseline {
        let resolved_out = if out_path.is_absolute() {
            out_path
        } else {
            root.join(out_path)
        };
        if let Err(e) = write_json_report_atomic(&resolved_out, &report) {
            eprintln!("ERROR: {e}");
            return Err(EXIT_FAIL);
        }
        println!("run-win-gdk-oracle: WROTE {}", resolved_out.display());
        return Ok(());
    }
    println!("{}", Json::Object(report).to_json_string(Some(2)));
    Ok(())
}

fn cmd_run_m59_dogfood_corpus(repo_root: &Path, args: &[String]) -> Result<(), u8> {
    let Some((subcmd, rest)) = args.split_first() else {
        eprintln!(
            "error: run-m59-dogfood-corpus requires subcommand: list|plan|validate|run|self-test"
        );
        return Err(EXIT_INCOMPLETE);
    };

    let mut root = repo_root.to_path_buf();
    let mut suite_names: Vec<String> = Vec::new();
    let mut work_dir = M59_DEFAULT_WORK_DIR.to_string();
    let mut ext_dir: Option<String> = None;
    let mut timeout_secs = M59_DEFAULT_TIMEOUT_SECS;
    let mut dry_run = false;
    let mut strict = false;
    let mut as_json = false;
    let python_bin = "python3";

    let mut iter = rest.iter();
    while let Some(flag) = iter.next() {
        match flag.as_str() {
            "--root" => {
                let Some(v) = iter.next() else {
                    eprintln!("error: --root requires a path");
                    return Err(EXIT_INCOMPLETE);
                };
                root = PathBuf::from(v);
            }
            "--suite" => {
                let Some(v) = iter.next() else {
                    eprintln!("error: --suite requires a suite name");
                    return Err(EXIT_INCOMPLETE);
                };
                suite_names.push(v.clone());
            }
            "--work-dir" => {
                let Some(v) = iter.next() else {
                    eprintln!("error: --work-dir requires a path");
                    return Err(EXIT_INCOMPLETE);
                };
                work_dir = v.clone();
            }
            "--external-corpus-dir" => {
                let Some(v) = iter.next() else {
                    eprintln!("error: --external-corpus-dir requires a path");
                    return Err(EXIT_INCOMPLETE);
                };
                ext_dir = Some(v.clone());
            }
            "--timeout" => {
                let Some(Ok(n)) = iter.next().map(|v| v.parse::<i64>()) else {
                    eprintln!("error: --timeout must be an integer");
                    return Err(EXIT_INCOMPLETE);
                };
                timeout_secs = n;
            }
            "--dry-run" => dry_run = true,
            "--strict" => strict = true,
            "--json" => as_json = true,
            other => {
                eprintln!("error: unknown run-m59-dogfood-corpus flag: {other}");
                return Err(EXIT_INCOMPLETE);
            }
        }
    }

    match subcmd.as_str() {
        "list" => {
            if as_json {
                let payload = build_m59_list_payload();
                println!("{}", Json::Object(payload).to_json_string(Some(2)));
            } else {
                for s in &M59_SUITES {
                    println!(
                        "{:<22} {:<12} {:<11} {}",
                        s.name, s.milestone, s.live_status, s.description
                    );
                }
            }
            Ok(())
        }
        "self-test" => match run_m59_self_test(&root, python_bin) {
            Ok(msg) => {
                println!("{msg}");
                Ok(())
            }
            Err(errs) => {
                for e in &errs {
                    eprintln!("FAIL: {e}");
                }
                Err(EXIT_FAIL)
            }
        },
        "plan" | "validate" | "run" => {
            let safe_work = match validate_confined_path(&work_dir, "work-dir") {
                Ok(p) => p,
                Err(e) => {
                    eprintln!("error: {e}");
                    return Err(EXIT_INCOMPLETE);
                }
            };
            let safe_ext = match ext_dir.as_deref() {
                Some(raw) => match validate_confined_path(raw, "external-corpus-dir") {
                    Ok(p) => Some(p),
                    Err(e) => {
                        eprintln!("error: {e}");
                        return Err(EXIT_INCOMPLETE);
                    }
                },
                None => None,
            };
            let specs = match select_m59_suites(&suite_names) {
                Ok(s) => s,
                Err(e) => {
                    eprintln!("error: {e}");
                    return Err(EXIT_INCOMPLETE);
                }
            };
            if subcmd == "plan" {
                let plan =
                    make_m59_plan(&root, &specs, &safe_work, safe_ext.as_deref(), python_bin);
                let has_missing = plan
                    .get("missing_paths")
                    .and_then(Json::as_array)
                    .is_some_and(|a| !a.is_empty());
                if as_json {
                    println!("{}", Json::Object(plan).to_json_string(Some(2)));
                } else if let Some(suites) = plan.get("suites").and_then(Json::as_array) {
                    for item in suites {
                        if let Some(o) = item.as_object() {
                            let name = o.get("suite").and_then(Json::as_str).unwrap_or("");
                            let cmds = o
                                .get("commands")
                                .and_then(Json::as_array)
                                .map_or(0, <[Json]>::len);
                            let miss = o
                                .get("missing_paths")
                                .and_then(Json::as_array)
                                .map_or(0, <[Json]>::len);
                            let live = o.get("live_l1_l2").and_then(Json::as_str).unwrap_or("");
                            println!("{name:<22} cmds={cmds} missing={miss} live={live}");
                        }
                    }
                }
                return if has_missing { Err(EXIT_FAIL) } else { Ok(()) };
            }
            let valid_timeout = match validate_timeout(timeout_secs) {
                Ok(t) => t,
                Err(e) => {
                    eprintln!("error: {e}");
                    return Err(EXIT_INCOMPLETE);
                }
            };
            if subcmd == "validate" {
                let reports: Vec<Json> = specs
                    .iter()
                    .map(|s| {
                        Json::Object(validate_m59_suite(
                            &root,
                            s,
                            python_bin,
                            valid_timeout,
                            &safe_work,
                        ))
                    })
                    .collect();
                let all_ok = reports.iter().all(|r| {
                    r.as_object()
                        .and_then(|o| o.get("mode1_offline"))
                        .and_then(Json::as_str)
                        == Some("pass")
                });
                if as_json {
                    let mut payload = std::collections::BTreeMap::new();
                    payload.insert(
                        "schema".to_string(),
                        Json::Str(M59_CORPUS_SCHEMA.to_string()),
                    );
                    payload.insert("action".to_string(), Json::Str("validate".to_string()));
                    payload.insert("passed".to_string(), Json::Bool(all_ok));
                    payload.insert(
                        "mode2_external".to_string(),
                        Json::Str("skipped_absent".to_string()),
                    );
                    payload.insert("suites".to_string(), Json::Array(reports));
                    println!("{}", Json::Object(payload).to_json_string(Some(2)));
                } else {
                    for r in &reports {
                        if let Some(o) = r.as_object() {
                            let mode1 = o
                                .get("mode1_offline")
                                .and_then(Json::as_str)
                                .unwrap_or("")
                                .to_ascii_uppercase();
                            let name = o.get("suite").and_then(Json::as_str).unwrap_or("");
                            let m2 = o.get("mode2_external").and_then(Json::as_str).unwrap_or("");
                            let live = o.get("live_l1_l2").and_then(Json::as_str).unwrap_or("");
                            let hw = o
                                .get("silicon_hardware")
                                .and_then(Json::as_str)
                                .unwrap_or("");
                            println!("{mode1:<4} {name:<22} mode2={m2} live={live} hw={hw}");
                        }
                    }
                }
                return if all_ok { Ok(()) } else { Err(EXIT_FAIL) };
            }
            let (report, code) = run_m59_suites(&RunSuitesOptions {
                root: &root,
                specs: &specs,
                work_dir: &safe_work,
                timeout_secs: valid_timeout,
                external_corpus_dir: safe_ext.as_deref(),
                dry_run,
                strict,
                python_bin,
            });
            if as_json {
                println!("{}", Json::Object(report).to_json_string(Some(2)));
            } else if let Some(suites) = report.get("suites").and_then(Json::as_array) {
                for item in suites {
                    if let Some(o) = item.as_object() {
                        let st = o
                            .get("status")
                            .and_then(Json::as_str)
                            .unwrap_or("")
                            .to_ascii_uppercase();
                        let name = o.get("suite").and_then(Json::as_str).unwrap_or("");
                        let live = o.get("live_l1_l2").and_then(Json::as_str).unwrap_or("");
                        println!("{st:<15} {name:<22} live={live}");
                    }
                }
            }
            if code == 0 { Ok(()) } else { Err(code) }
        }
        other => {
            eprintln!("error: unknown command: {other}");
            Err(EXIT_INCOMPLETE)
        }
    }
}

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    if args.is_empty() {
        usage();
        return ExitCode::FAILURE;
    }

    let repo_root = match find_repo_root() {
        Ok(r) => r,
        Err(e) => {
            eprintln!("xtask error: {e}");
            return ExitCode::FAILURE;
        }
    };

    let slice: Vec<&str> = args.iter().map(String::as_str).collect();
    match slice.as_slice() {
        ["check-semver", ..] => {
            return match cmd_check_semver(&repo_root, &args[1..]) {
                Ok(()) => ExitCode::SUCCESS,
                Err(code) => ExitCode::from(code),
            };
        }
        ["cuda-ecosystem-ratchet", ..] => {
            return match cmd_cuda_ecosystem_ratchet(&repo_root, &args[1..]) {
                Ok(()) => ExitCode::SUCCESS,
                Err(code) => ExitCode::from(code),
            };
        }
        ["elygit-tap-ratchet", ..] => {
            return match cmd_elygit_tap_ratchet(&repo_root, &args[1..]) {
                Ok(()) => ExitCode::SUCCESS,
                Err(code) => ExitCode::from(code),
            };
        }
        ["audit-zero-c-elf", ..] => {
            return match cmd_audit_zero_c_elf(&args[1..]) {
                Ok(()) => ExitCode::SUCCESS,
                Err(code) => ExitCode::from(code),
            };
        }
        ["cuda-conformance-gate", ..] => {
            return match cmd_cuda_conformance_gate(&repo_root, &args[1..]) {
                Ok(()) => ExitCode::SUCCESS,
                Err(code) => ExitCode::from(code),
            };
        }
        ["compare-4fs-zen5", ..] => {
            return match cmd_compare_4fs_zen5(&repo_root, &args[1..]) {
                Ok(()) => ExitCode::SUCCESS,
                Err(code) => ExitCode::from(code),
            };
        }
        ["audit-corelibs-symbols", ..] => {
            return match cmd_audit_corelibs_symbols(&repo_root, &args[1..]) {
                Ok(()) => ExitCode::SUCCESS,
                Err(code) => ExitCode::from(code),
            };
        }
        ["audit-compression-symbols", ..] => {
            return match cmd_audit_compression_symbols(&repo_root, &args[1..]) {
                Ok(()) => ExitCode::SUCCESS,
                Err(code) => ExitCode::from(code),
            };
        }
        ["sass-diff-oracle", ..] => {
            return match cmd_sass_diff_oracle(&args[1..]) {
                Ok(()) => ExitCode::SUCCESS,
                Err(code) => ExitCode::from(code),
            };
        }
        ["run-dual-elysia-chaos", ..] => {
            return match cmd_run_dual_elysia_chaos(&args[1..]) {
                Ok(()) => ExitCode::SUCCESS,
                Err(code) => ExitCode::from(code),
            };
        }
        ["bench-4fs-zen5", ..] => {
            return match cmd_bench_4fs_zen5(&repo_root, &args[1..]) {
                Ok(()) => ExitCode::SUCCESS,
                Err(code) => ExitCode::from(code),
            };
        }
        ["audit-openssl-symbols", ..] => {
            return match cmd_audit_openssl_symbols(&args[1..]) {
                Ok(()) => ExitCode::SUCCESS,
                Err(code) => ExitCode::from(code),
            };
        }
        ["profile-l1-runtime", ..] => {
            return match cmd_profile_l1_runtime(&args[1..]) {
                Ok(()) => ExitCode::SUCCESS,
                Err(code) => ExitCode::from(code),
            };
        }
        ["smoke-l1-elysia-root", ..] => {
            return match cmd_smoke_l1_elysia_root(&args[1..]) {
                Ok(()) => ExitCode::SUCCESS,
                Err(code) => ExitCode::from(code),
            };
        }
        ["verify-l1-dogfood", ..] => {
            return match cmd_verify_l1_dogfood(&repo_root, &args[1..]) {
                Ok(()) => ExitCode::SUCCESS,
                Err(code) => ExitCode::from(code),
            };
        }
        ["run-win-gdk-oracle", ..] => {
            return match cmd_run_win_gdk_oracle(&repo_root, &args[1..]) {
                Ok(()) => ExitCode::SUCCESS,
                Err(code) => ExitCode::from(code),
            };
        }
        ["run-m59-dogfood-corpus", ..] => {
            return match cmd_run_m59_dogfood_corpus(&repo_root, &args[1..]) {
                Ok(()) => ExitCode::SUCCESS,
                Err(code) => ExitCode::from(code),
            };
        }
        _ => {}
    }

    let res = match slice.as_slice() {
        ["check"] => cmd_check(&repo_root),
        ["check-subcrate-readmes", ..] => {
            parse_root_flag(&args[1..], &repo_root).and_then(|r| cmd_check_subcrate_readmes(&r))
        }
        ["check-flake-no-leaks", ..] => {
            parse_root_flag(&args[1..], &repo_root).and_then(|r| cmd_check_flake_no_leaks(&r))
        }
        ["check-repo-ownership", ..] => {
            parse_root_flag(&args[1..], &repo_root).and_then(|r| cmd_check_repo_ownership(&r))
        }
        ["check-zero-c-deps", ..] => cmd_check_zero_c_deps(&repo_root, &args[1..]),
        ["verify-ledger", ..] => cmd_verify_ledger(&repo_root, &args[1..]),
        ["verify-ecosystem-matrix", ..] => cmd_verify_ecosystem_matrix(&repo_root, &args[1..]),
        ["verify-redeploy-playbook", ..] => cmd_verify_redeploy_playbook(&repo_root, &args[1..]),
        ["run-zluda-differential-oracle", ..] => cmd_run_zluda_oracle(&repo_root, &args[1..]),
        ["run-degraded-soak", ..] => cmd_run_degraded_soak(&repo_root, &args[1..]),
        ["simpipe-diff-verify", ..] => cmd_simpipe_diff_verify(&repo_root, &args[1..]),
        ["pipewire-abi-oracle", ..] => cmd_pipewire_abi_oracle(&repo_root, &args[1..]),
        ["proofs", "verify", ..] => cmd_proofs_verify(&repo_root, &args[2..]),
        ["hooks", "install", ..] => cmd_hooks_install(&repo_root, &args[2..]),
        ["-h" | "--help" | "help"] => {
            usage();
            Ok(())
        }
        _ => {
            usage();
            Err(format!("unknown command: {}", args.join(" ")))
        }
    };

    match res {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("xtask error: {e}");
            ExitCode::FAILURE
        }
    }
}
