//! CLI frontend for `elysian-release-guard`.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

use std::env;
use std::process::{Command, ExitCode};

use elysian_release_guard::commits::{apply_min_bump, min_bump_from_commits};
use elysian_release_guard::manifest::{check_doc_file, check_workspace_report, parse_crate_meta};
use elysian_release_guard::semver::{SemVer, check_monotonic};
use elysian_release_guard::tiers::{
    parse_member_info, parse_publish_tiers, parse_workspace_members, validate_workspace_tiers,
};
use elysian_release_guard::topo::{CrateNode, topo_publish_order};

fn is_safe_arg(s: &str) -> bool {
    !s.is_empty() && !s.starts_with('-') && !s.bytes().any(|b| b < 0x20 || b == 0x7f)
}

fn run() -> Result<(), String> {
    let args: Vec<String> = env::args().skip(1).collect();
    let Some(cmd) = args.first().map(String::as_str) else {
        return Err(
            "usage: elysian-release-guard <check-semver|min-bump|check-workspace|check-tiers|topo-order|semver-checks> ..."
                .to_owned(),
        );
    };
    match cmd {
        "check-semver" => {
            if args.len() < 3 {
                return Err("usage: check-semver <prev> <next> [--allow-equal]".to_owned());
            }
            let prev = SemVer::parse(args[1].trim_start_matches('v')).map_err(|e| e.to_string())?;
            let next = SemVer::parse(args[2].trim_start_matches('v')).map_err(|e| e.to_string())?;
            let allow_equal = args.iter().skip(3).any(|a| a == "--allow-equal");
            check_monotonic(&prev, &next, allow_equal).map_err(|e| e.to_string())?;
            println!("OK: {prev} -> {next}");
            Ok(())
        }
        "min-bump" => {
            if args.len() < 3 {
                return Err("usage: min-bump <current> <commit-subject...>".to_owned());
            }
            let cur = SemVer::parse(args[1].trim_start_matches('v')).map_err(|e| e.to_string())?;
            let refs: Vec<&str> = args[2..].iter().map(String::as_str).collect();
            let bump = min_bump_from_commits(&refs);
            let next = apply_min_bump(&cur, bump).map_err(|e| e.to_string())?;
            println!("{next}");
            Ok(())
        }
        "check-workspace" => {
            if args.len() < 2 {
                return Err("usage: check-workspace <manifest-path> [expected-version]".to_owned());
            }
            let manifest_path = std::path::Path::new(&args[1]);
            let text = std::fs::read_to_string(manifest_path).map_err(|e| e.to_string())?;
            let meta = parse_crate_meta(&text, None);
            let expected = args
                .get(2)
                .map(String::as_str)
                .unwrap_or(meta.version.as_str());
            let report = check_workspace_report(expected, std::slice::from_ref(&meta), &[]);
            if !report.errors.is_empty() {
                let msgs: Vec<String> = report.errors.iter().map(ToString::to_string).collect();
                return Err(msgs.join("; "));
            }
            if let Some(parent) = manifest_path.parent() {
                let readme = parent.join("README.md");
                if readme.exists() {
                    check_doc_file(&readme, None).map_err(|e| e.to_string())?;
                }
            }
            println!("OK: {} {}", meta.name, meta.version);
            Ok(())
        }
        "check-tiers" => {
            if args.len() < 3 {
                return Err(
                    "usage: check-tiers <tiers-manifest> <workspace-cargo-toml> [--emit-live]"
                        .to_owned(),
                );
            }
            let tiers_path = std::path::Path::new(&args[1]);
            let root_cargo_path = std::path::Path::new(&args[2]);
            let emit_live = args.iter().skip(3).any(|a| a == "--emit-live");
            let tiers_text = std::fs::read_to_string(tiers_path).map_err(|e| e.to_string())?;
            let root_cargo_text =
                std::fs::read_to_string(root_cargo_path).map_err(|e| e.to_string())?;
            let manifest = parse_publish_tiers(&tiers_text)?;
            let member_rels = parse_workspace_members(&root_cargo_text)?;
            let ws_root = root_cargo_path
                .parent()
                .filter(|p| !p.as_os_str().is_empty())
                .unwrap_or_else(|| std::path::Path::new("."));
            let mut members = Vec::with_capacity(member_rels.len());
            for rel in &member_rels {
                let cpath = ws_root.join(rel).join("Cargo.toml");
                let ctext = std::fs::read_to_string(&cpath)
                    .map_err(|e| format!("failed to read {}: {e}", cpath.display()))?;
                members.push(parse_member_info(rel, &ctext)?);
            }
            let report = validate_workspace_tiers(&manifest, &members, Some(ws_root));
            if !report.errors.is_empty() {
                return Err(report.errors.join("; "));
            }
            if emit_live {
                for entry in manifest.live_crates() {
                    println!("{} {}", entry.tier, entry.name);
                }
            } else {
                for w in &report.warnings {
                    eprintln!("WARN: {w}");
                }
                println!(
                    "OK: tiers validated (members={}, publishable={}, non_publishable={}, live={})",
                    report.total_members,
                    report.publishable_count,
                    report.non_publishable_count,
                    report.live_count,
                );
            }
            Ok(())
        }
        "topo-order" => {
            let mut nodes = Vec::new();
            for spec in &args[1..] {
                let (name, deps_raw) = spec.split_once(':').unwrap_or((spec.as_str(), ""));
                let deps = if deps_raw.is_empty() {
                    Vec::new()
                } else {
                    deps_raw.split(',').map(ToOwned::to_owned).collect()
                };
                nodes.push(CrateNode {
                    name: name.to_owned(),
                    deps,
                });
            }
            let order = topo_publish_order(&nodes).map_err(|e| e.to_string())?;
            for name in order {
                println!("{name}");
            }
            Ok(())
        }
        "semver-checks" => {
            if args.len() < 2 || !is_safe_arg(&args[1]) {
                return Err("usage: semver-checks <crate> [baseline-rev]".to_owned());
            }
            let mut cmd = Command::new("cargo");
            cmd.args(["semver-checks", "check-release", "-p", &args[1]]);
            if let Some(rev) = args.get(2) {
                if !is_safe_arg(rev) {
                    return Err("invalid baseline-rev argument".to_owned());
                }
                cmd.args(["--baseline-rev", rev]);
            }
            let status = cmd
                .status()
                .map_err(|e| format!("failed to run cargo semver-checks: {e}"))?;
            if status.success() {
                Ok(())
            } else {
                Err(format!("cargo semver-checks exited with {status}"))
            }
        }
        other => Err(format!("unknown subcommand: {other}")),
    }
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(msg) => {
            eprintln!("error: {msg}");
            ExitCode::FAILURE
        }
    }
}
