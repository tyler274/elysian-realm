//! `elynix-cargo-cas` dual-mode CLI: Cargo `RUSTC_WRAPPER` and CAS management tool.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

use elynix_cargo_cas::json::{self, Value};
use elynix_cargo_cas::storage::{CasStore, now_unix};
use std::env;
use std::path::PathBuf;
use std::process::ExitCode;

fn default_cas_dir() -> PathBuf {
    if let Ok(p) = env::var("ELYX_CAS_DIR")
        && !p.is_empty()
    {
        return PathBuf::from(p);
    }
    if let Ok(xdg) = env::var("XDG_CACHE_HOME")
        && !xdg.is_empty()
    {
        return PathBuf::from(xdg).join("elynix-cargo-cas");
    }
    if let Ok(home) = env::var("HOME")
        && !home.is_empty()
    {
        return PathBuf::from(home).join(".cache/elynix-cargo-cas");
    }
    env::temp_dir().join("elynix-cargo-cas")
}

fn flag_value(args: &[String], name: &str) -> Option<String> {
    let mut i = 0;
    while i < args.len() {
        if args[i] == name {
            return args.get(i + 1).cloned();
        }
        if let Some(v) = args[i].strip_prefix(&format!("{name}=")) {
            return Some(v.to_string());
        }
        i += 1;
    }
    None
}

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    let Some(first) = args.first() else {
        eprintln!("usage: elynix-cargo-cas <stats|seed-target|gc|verify|info> | <rustc> <args...>");
        return ExitCode::from(2);
    };

    match first.as_str() {
        "stats" => {
            let cas_dir = flag_value(&args[1..], "--cas-dir")
                .map(PathBuf::from)
                .unwrap_or_else(default_cas_dir);
            let store = CasStore::new(cas_dir);
            match store.stats() {
                Ok(s) => {
                    println!(
                        "{}",
                        json::obj([
                            ("schema", Value::Str("elynix-cargo-cas-stats/v1".into())),
                            ("hits", Value::Int(s.hits as i64)),
                            ("misses", Value::Int(s.misses as i64)),
                            ("poisoned_rejected", Value::Int(s.poisoned_rejected as i64)),
                            ("hit_bytes", Value::Int(s.hit_bytes as i64)),
                            ("unique_blob_count", Value::Int(s.unique_blob_count as i64)),
                            ("unique_blob_bytes", Value::Int(s.unique_blob_bytes as i64)),
                            ("saved_bytes", Value::Int(s.saved_bytes as i64)),
                            ("active_leases", Value::Int(s.active_leases as i64)),
                        ])
                        .to_json()
                    );
                    ExitCode::SUCCESS
                }
                Err(err) => {
                    eprintln!("elynix-cargo-cas stats failed: {err}");
                    ExitCode::FAILURE
                }
            }
        }
        "seed-target" => {
            let Some(src) = flag_value(&args[1..], "--source").map(PathBuf::from) else {
                eprintln!("seed-target requires --source <DIR>");
                return ExitCode::from(2);
            };
            let Some(dst) = flag_value(&args[1..], "--dest").map(PathBuf::from) else {
                eprintln!("seed-target requires --dest <DIR>");
                return ExitCode::from(2);
            };
            let wt = flag_value(&args[1..], "--worktree").unwrap_or_else(|| "default".into());
            let cas_dir = flag_value(&args[1..], "--cas-dir")
                .map(PathBuf::from)
                .unwrap_or_else(default_cas_dir);
            let pinned = args[1..].iter().any(|a| a == "--pinned");
            let ttl = flag_value(&args[1..], "--ttl-secs")
                .and_then(|s| s.parse::<u64>().ok())
                .unwrap_or(86_400);
            let store = CasStore::new(cas_dir);
            match store.seed_target(&src, &dst, &wt, pinned, ttl) {
                Ok(r) => {
                    println!(
                        "{}",
                        json::obj([
                            ("schema", Value::Str("elynix-cargo-cas-seed/v1".into())),
                            ("backend", Value::Str(r.backend.as_str().into())),
                            ("files_seeded", Value::Int(r.files_seeded as i64)),
                            ("logical_bytes", Value::Int(r.logical_bytes as i64)),
                            ("zero_copy_used", Value::Bool(r.zero_copy_used)),
                        ])
                        .to_json()
                    );
                    ExitCode::SUCCESS
                }
                Err(err) => {
                    eprintln!("elynix-cargo-cas seed-target failed: {err}");
                    ExitCode::FAILURE
                }
            }
        }
        "gc" => {
            let cas_dir = flag_value(&args[1..], "--cas-dir")
                .map(PathBuf::from)
                .unwrap_or_else(default_cas_dir);
            let dry_run = !args[1..].iter().any(|a| a == "--apply");
            let store = CasStore::new(cas_dir);
            match store.gc(dry_run, now_unix()) {
                Ok(r) => {
                    println!(
                        "{}",
                        json::obj([
                            ("schema", Value::Str("elynix-cargo-cas-gc/v1".into())),
                            ("dry_run", Value::Bool(r.dry_run)),
                            ("leases_retained", Value::Int(r.leases_retained as i64)),
                            ("leases_expired", Value::Int(r.leases_expired as i64)),
                            ("blobs_retained", Value::Int(r.blobs_retained as i64)),
                            ("blobs_evicted", Value::Int(r.blobs_evicted as i64)),
                            ("bytes_reclaimed", Value::Int(r.bytes_reclaimed as i64)),
                        ])
                        .to_json()
                    );
                    ExitCode::SUCCESS
                }
                Err(err) => {
                    eprintln!("elynix-cargo-cas gc failed: {err}");
                    ExitCode::FAILURE
                }
            }
        }
        "verify" => {
            let cas_dir = flag_value(&args[1..], "--cas-dir")
                .map(PathBuf::from)
                .unwrap_or_else(default_cas_dir);
            let store = CasStore::new(cas_dir);
            match store.verify_all_blobs() {
                Ok((ok, bad)) => {
                    let bad_vals: Vec<Value> = bad
                        .iter()
                        .map(|p| Value::Str(p.to_string_lossy().into_owned()))
                        .collect();
                    println!(
                        "{}",
                        json::obj([
                            ("schema", Value::Str("elynix-cargo-cas-verify/v1".into())),
                            ("verified_ok", Value::Int(ok as i64)),
                            ("corrupted", Value::Array(bad_vals)),
                            ("all_ok", Value::Bool(bad.is_empty())),
                        ])
                        .to_json()
                    );
                    if bad.is_empty() {
                        ExitCode::SUCCESS
                    } else {
                        ExitCode::FAILURE
                    }
                }
                Err(err) => {
                    eprintln!("elynix-cargo-cas verify failed: {err}");
                    ExitCode::FAILURE
                }
            }
        }
        "info" => {
            println!(
                "{}",
                json::obj([
                    ("name", Value::Str("elynix-cargo-cas".into())),
                    ("version", Value::Str(env!("CARGO_PKG_VERSION").into())),
                    (
                        "backends",
                        Value::Array(vec![
                            Value::Str("zfs-cow".into()),
                            Value::Str("reflink".into()),
                            Value::Str("hardlink".into()),
                            Value::Str("dmabuf-nvme".into()),
                            Value::Str("buffered-copy".into()),
                        ]),
                    ),
                ])
                .to_json()
            );
            ExitCode::SUCCESS
        }
        "--help" | "-h" => {
            println!(
                "usage: elynix-cargo-cas <stats|seed-target|gc|verify|info> | <rustc> <args...>"
            );
            ExitCode::SUCCESS
        }
        rustc_bin => {
            let cas_dir = default_cas_dir();
            elynix_cargo_cas::wrapper::run_rustc_wrapper(rustc_bin, &args[1..], &cas_dir)
        }
    }
}
