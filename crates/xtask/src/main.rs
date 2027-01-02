//! CLI entrypoint for `elysian-realm` workspace `xtask`.

#![forbid(unsafe_code)]

use std::env;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode};
use xtask::batch2::{check_zero_c_deps_lockfile, check_zero_c_deps_workspace, validate_ledger};
use xtask::checks::{
    ALLOWED_REALM_CRATES, CONSOLIDATED_MODULES, LEGACY_KERNEL_CRATES, MAX_LEGACY_KERNEL_CRATES,
    check_flake_no_leaks, check_repo_ownership, check_subcrate_readmes,
};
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
           proofs verify [--verus] [--lean] [--kani] [--loom] [--miri]\n\
           hooks install [--dry-run] [--force]"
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
    for f in flags {
        match f.as_str() {
            "--dry-run" => dry_run = true,
            "--force" => force = true,
            other => return Err(format!("unknown hooks install flag: {other}")),
        }
    }
    let msg = install_pre_commit_hook(repo_root, dry_run, force)?;
    println!("{msg}");
    Ok(())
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

    let res = match args
        .iter()
        .map(String::as_str)
        .collect::<Vec<_>>()
        .as_slice()
    {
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
