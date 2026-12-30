//! CLI entrypoint for `elysian-unsafe-audit`.

#![forbid(unsafe_code)]

use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use elysian_unsafe_audit::ratchet::{
    evaluate_ratchet, format_repo_report_json, parse_ratchet_json,
};
use elysian_unsafe_audit::run_self_test;
use elysian_unsafe_audit::scanner::scan_repo;

fn usage() {
    eprintln!(
        "Usage:\n  \
         elysian-unsafe-audit scan <repo-root> [--repo <name>] [--json]\n  \
         elysian-unsafe-audit check --root <repo-root> --baseline <json> --repo <name>\n  \
         elysian-unsafe-audit self-test"
    );
}

fn cmd_scan(args: &[String]) -> Result<(), String> {
    if args.is_empty() {
        return Err("scan requires <repo-root>".to_string());
    }
    let root = PathBuf::from(&args[0]);
    let mut repo_name = root
        .file_name()
        .map(|s| s.to_string_lossy().to_string())
        .unwrap_or_else(|| "repo".to_string());
    let mut json = false;

    let mut i = 1usize;
    while i < args.len() {
        match args[i].as_str() {
            "--repo" => {
                i += 1;
                repo_name = args
                    .get(i)
                    .ok_or_else(|| "--repo requires a value".to_string())?
                    .clone();
            }
            "--json" => json = true,
            other => return Err(format!("unknown scan option: {other}")),
        }
        i += 1;
    }

    let report = scan_repo(&root, &repo_name).map_err(|e| format!("scan failed: {e}"))?;
    if json {
        print!("{}", format_repo_report_json(&report));
    } else {
        let t = &report.totals;
        println!(
            "repo={} crates={} forbid_crates={} prod_loc={} blocks={} fns={} impls={} traits={} externs={} unsafe_lines={} missing_safety={}",
            report.repo,
            report.crates.len(),
            report.forbid_crates,
            t.prod_loc,
            t.unsafe_blocks,
            t.unsafe_fns,
            t.unsafe_impls,
            t.unsafe_traits,
            t.unsafe_externs,
            t.unsafe_lines,
            t.missing_safety
        );
        for (ck, st) in &report.crates {
            if st.total_items() > 0 {
                println!(
                    "  {ck}: blk={} fn={} impl={} tr={} ext={} ln={} nosaf={} all_forbid={}",
                    st.unsafe_blocks,
                    st.unsafe_fns,
                    st.unsafe_impls,
                    st.unsafe_traits,
                    st.unsafe_externs,
                    st.unsafe_lines,
                    st.missing_safety,
                    st.all_targets_forbid
                );
            }
        }
    }
    Ok(())
}

fn cmd_check(args: &[String]) -> Result<(), String> {
    let mut root: Option<PathBuf> = None;
    let mut baseline_path: Option<PathBuf> = None;
    let mut repo_name: Option<String> = None;

    let mut i = 0usize;
    while i < args.len() {
        match args[i].as_str() {
            "--root" => {
                i += 1;
                root = Some(PathBuf::from(
                    args.get(i)
                        .ok_or_else(|| "--root requires a path".to_string())?,
                ));
            }
            "--baseline" => {
                i += 1;
                baseline_path = Some(PathBuf::from(
                    args.get(i)
                        .ok_or_else(|| "--baseline requires a path".to_string())?,
                ));
            }
            "--repo" => {
                i += 1;
                repo_name = Some(
                    args.get(i)
                        .ok_or_else(|| "--repo requires a name".to_string())?
                        .clone(),
                );
            }
            other => return Err(format!("unknown check option: {other}")),
        }
        i += 1;
    }

    let root = root.ok_or_else(|| "--root is required".to_string())?;
    let baseline_path = baseline_path.ok_or_else(|| "--baseline is required".to_string())?;
    let repo_name = repo_name.ok_or_else(|| "--repo is required".to_string())?;

    let raw = fs::read_to_string(&baseline_path)
        .map_err(|e| format!("failed to read {}: {e}", baseline_path.display()))?;
    let doc = parse_ratchet_json(&raw)?;
    let baseline = doc.repos.get(&repo_name).ok_or_else(|| {
        format!(
            "repo '{repo_name}' not found in {}",
            baseline_path.display()
        )
    })?;

    let report =
        scan_repo(Path::new(&root), &repo_name).map_err(|e| format!("scan failed: {e}"))?;
    let violations = evaluate_ratchet(baseline, &report);
    if violations.is_empty() {
        let t = &report.totals;
        println!(
            "OK: {repo_name} passed unsafe ratchet (crates={}, forbid={}, blk={}, fn={}, impl={}, ln={}, nosaf={})",
            report.crates.len(),
            report.forbid_crates,
            t.unsafe_blocks,
            t.unsafe_fns,
            t.unsafe_impls,
            t.unsafe_lines,
            t.missing_safety
        );
        Ok(())
    } else {
        for v in &violations {
            eprintln!("FAIL [{}]: {}", v.crate_key, v.reason);
        }
        Err(format!("{} unsafe ratchet violation(s)", violations.len()))
    }
}

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    if args.is_empty() {
        usage();
        return ExitCode::FAILURE;
    }
    let result = match args[0].as_str() {
        "scan" => cmd_scan(&args[1..]),
        "check" => cmd_check(&args[1..]),
        "self-test" => run_self_test().map(|()| {
            println!("OK: elysian-unsafe-audit self-test passed");
        }),
        "-h" | "--help" => {
            usage();
            return ExitCode::SUCCESS;
        }
        other => Err(format!("unknown subcommand: {other}")),
    };

    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::FAILURE
        }
    }
}
