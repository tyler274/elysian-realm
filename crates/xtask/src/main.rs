//! CLI entrypoint for `elysian-realm` workspace `xtask`.

#![forbid(unsafe_code)]

use std::env;
use std::process::{Command, ExitCode};
use xtask::{
    check_all_manifests, check_proof_ratchet, discover_proof_files, find_repo_root,
    install_pre_commit_hook, normalize_rel, run_command,
};

fn usage() {
    eprintln!(
        "usage: cargo run --offline -p xtask -- <command>\n\
         commands:\n\
           check\n\
           proofs verify [--verus] [--lean] [--kani] [--loom] [--miri]\n\
           hooks install [--dry-run] [--force]"
    );
}

fn cmd_check(repo_root: &std::path::Path) -> Result<(), String> {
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
