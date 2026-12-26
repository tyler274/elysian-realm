// SPDX-FileCopyrightText: Copyright 2026 Tyler Port
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Thin binary entrypoint for `elygit-shadow` (`DAB-1481`).

#![forbid(unsafe_code)]
#![warn(missing_docs)]

use elygit::shadow::{default_scratch_dir, run_shadow_parity_suite};
use std::fs;
use std::path::PathBuf;

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let mut git_bin = PathBuf::from("git");
    let mut elygit_bin = std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(|d| d.join("elygit")))
        .unwrap_or_else(|| PathBuf::from("elygit"));
    let mut emit_path: Option<PathBuf> = None;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--git" => {
                if let Some(v) = args.get(i + 1) {
                    git_bin = PathBuf::from(v);
                    i += 1;
                }
            }
            "--elygit" => {
                if let Some(v) = args.get(i + 1) {
                    elygit_bin = PathBuf::from(v);
                    i += 1;
                }
            }
            "--emit-parity" => {
                if let Some(v) = args.get(i + 1) {
                    emit_path = Some(PathBuf::from(v));
                    i += 1;
                }
            }
            _ => {}
        }
        i += 1;
    }

    match run_shadow_parity_suite(&git_bin, &elygit_bin, &default_scratch_dir()) {
        Ok(report) => {
            let json = report.to_json();
            if let Some(out) = emit_path {
                if let Some(parent) = out.parent() {
                    let _ = fs::create_dir_all(parent);
                }
                if let Err(err) = fs::write(&out, &json) {
                    eprintln!("fatal: failed to write {}: {err}", out.display());
                    std::process::exit(128);
                }
            } else {
                print!("{json}");
            }
            let failed = report.checks.iter().any(|c| !c.ok);
            std::process::exit(if failed { 1 } else { 0 });
        }
        Err(err) => {
            eprintln!("{err}");
            std::process::exit(err.exit_code());
        }
    }
}
