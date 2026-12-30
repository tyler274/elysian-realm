//! Real `RUSTC_WRAPPER` engine enabling cross-worktree content-addressed Cargo builds.

use crate::json::{self, Value};
use crate::key::{self, CompileKeyInput};
use crate::sha256::{Digest, sha256_file};
use crate::storage::CasStore;
use std::collections::{BTreeMap, BTreeSet};
use std::env;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode};

/// Runs `elynix-cargo-cas` in `RUSTC_WRAPPER` mode for `rustc_bin` and `args`.
///
/// Non-cacheable invocations (`-vV`, `--print=...`, build scripts writing to
/// arbitrary `OUT_DIR`, or invocations without `--out-dir`) pass straight through.
pub fn run_rustc_wrapper(rustc_bin: &str, args: &[String], cas_dir: &Path) -> ExitCode {
    if !is_cacheable_invocation(args) {
        return exec_passthrough(rustc_bin, args);
    }

    let store = CasStore::new(cas_dir.to_path_buf());
    let Some(parsed) = parse_compile_invocation(args) else {
        return exec_passthrough(rustc_bin, args);
    };

    let Ok(rustc_ver) = rustc_version_verbose(rustc_bin) else {
        return exec_passthrough(rustc_bin, args);
    };

    let Ok(cwd) = env::current_dir() else {
        return exec_passthrough(rustc_bin, args);
    };

    // Build worktree-independent normalized arguments and extern content digests.
    let (norm_args, externs, ok) = normalize_args_and_externs(args, &cwd);
    if !ok {
        return exec_passthrough(rustc_bin, args);
    }

    let target = parsed
        .target
        .clone()
        .or_else(|| env::var("TARGET").ok())
        .unwrap_or_else(|| host_triple(&rustc_ver));

    // Discover source inputs from entry file + sibling `.rs` files in crate src dir.
    let mut sources = collect_source_inputs(&parsed.source_path, &cwd);
    if sources.is_empty() {
        return exec_passthrough(rustc_bin, args);
    }
    sources.sort();

    let key_input = CompileKeyInput {
        rustc_version_verbose: rustc_ver,
        target_triple: target,
        normalized_args: norm_args,
        env_vars: key::filter_cache_env(env::vars()),
        sources: sources.clone(),
        externs,
    };
    let cache_key = key_input.compute_key();

    // Check cache hit first (re-verifies EVERY artifact SHA-256 and dep SHA-256).
    if let Some(hit_bytes) = try_serve_hit(
        &store,
        cache_key,
        &parsed.out_dir,
        &cwd,
        parsed.extra_filename.as_deref(),
    ) {
        store.record_event("hit", hit_bytes);
        return ExitCode::SUCCESS;
    }

    // Cache miss: snapshot existing matching outputs, invoke real `rustc`, publish artifacts.
    let before = snapshot_dir(&parsed.out_dir);
    let status = match Command::new(rustc_bin).args(args).status() {
        Ok(s) => s,
        Err(err) => {
            eprintln!("elynix-cargo-cas: failed to execute {rustc_bin}: {err}");
            return ExitCode::FAILURE;
        }
    };
    if !status.success() {
        return ExitCode::from(status.code().unwrap_or(1).clamp(1, 255) as u8);
    }

    let after = snapshot_dir(&parsed.out_dir);
    let produced = find_produced_artifacts(
        &before,
        &after,
        &parsed.crate_name,
        parsed.extra_filename.as_deref(),
        parsed.explicit_out.as_deref(),
        &parsed.out_dir,
    );

    if !produced.is_empty() {
        let _ = publish_manifest(
            &store,
            cache_key,
            &parsed.out_dir,
            &produced,
            &sources,
            &cwd,
            parsed.extra_filename.as_deref(),
        );
    }
    store.record_event("miss", 0);
    ExitCode::SUCCESS
}

fn exec_passthrough(rustc_bin: &str, args: &[String]) -> ExitCode {
    match Command::new(rustc_bin).args(args).status() {
        Ok(s) if s.success() => ExitCode::SUCCESS,
        Ok(s) => ExitCode::from(s.code().unwrap_or(1).clamp(1, 255) as u8),
        Err(err) => {
            eprintln!("elynix-cargo-cas: failed to invoke {rustc_bin}: {err}");
            ExitCode::FAILURE
        }
    }
}

fn is_cacheable_invocation(args: &[String]) -> bool {
    let mut has_crate_name = false;
    let mut has_out_dir = false;
    let mut has_rs_source = false;
    let mut i = 0;
    while i < args.len() {
        let a = args[i].as_str();
        if matches!(a, "-vV" | "-V" | "--version" | "-h" | "--help")
            || a.starts_with("--print")
            || a == "-"
        {
            return false;
        }
        if a == "--crate-name" {
            has_crate_name = true;
            if args.get(i + 1).is_some_and(|n| n == "___") {
                return false;
            }
            i += 2;
            continue;
        }
        if a.starts_with("--crate-name=") {
            has_crate_name = true;
            if a == "--crate-name=___" {
                return false;
            }
        } else if a == "--out-dir" {
            has_out_dir = true;
            i += 2;
            continue;
        } else if a.starts_with("--out-dir=") {
            has_out_dir = true;
        } else if a.ends_with(".rs") && !a.starts_with('-') {
            has_rs_source = true;
        }
        i += 1;
    }
    has_crate_name && has_out_dir && has_rs_source
}

struct ParsedInvocation {
    crate_name: String,
    out_dir: PathBuf,
    source_path: PathBuf,
    target: Option<String>,
    extra_filename: Option<String>,
    explicit_out: Option<PathBuf>,
}

fn parse_compile_invocation(args: &[String]) -> Option<ParsedInvocation> {
    let mut crate_name = None;
    let mut out_dir = None;
    let mut source_path = None;
    let mut target = None;
    let mut extra_filename = None;
    let mut explicit_out = None;

    let mut i = 0;
    while i < args.len() {
        let a = args[i].as_str();
        match a {
            "--crate-name" => {
                crate_name = args.get(i + 1).cloned();
                i += 2;
                continue;
            }
            "--out-dir" => {
                out_dir = args.get(i + 1).map(PathBuf::from);
                i += 2;
                continue;
            }
            "--target" => {
                target = args.get(i + 1).cloned();
                i += 2;
                continue;
            }
            "-o" => {
                explicit_out = args.get(i + 1).map(PathBuf::from);
                i += 2;
                continue;
            }
            "-C" => {
                if let Some(cval) = args.get(i + 1)
                    && let Some(ef) = cval.strip_prefix("extra-filename=")
                {
                    extra_filename = Some(ef.to_string());
                }
                i += 2;
                continue;
            }
            _ => {
                if let Some(v) = a.strip_prefix("--crate-name=") {
                    crate_name = Some(v.to_string());
                } else if let Some(v) = a.strip_prefix("--out-dir=") {
                    out_dir = Some(PathBuf::from(v));
                } else if let Some(v) = a.strip_prefix("--target=") {
                    target = Some(v.to_string());
                } else if let Some(v) = a.strip_prefix("-Cextra-filename=") {
                    extra_filename = Some(v.to_string());
                } else if a.ends_with(".rs") && !a.starts_with('-') {
                    source_path = Some(PathBuf::from(a));
                }
            }
        }
        i += 1;
    }

    Some(ParsedInvocation {
        crate_name: crate_name?,
        out_dir: out_dir?,
        source_path: source_path?,
        target,
        extra_filename,
        explicit_out,
    })
}

fn rustc_version_verbose(rustc_bin: &str) -> io::Result<String> {
    let out = Command::new(rustc_bin).arg("-vV").output()?;
    if !out.status.success() {
        return Err(io::Error::other("rustc -vV failed"));
    }
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}

fn host_triple(rustc_ver: &str) -> String {
    for line in rustc_ver.lines() {
        if let Some(h) = line.strip_prefix("host:") {
            return h.trim().to_string();
        }
    }
    "unknown".to_string()
}

fn normalize_args_and_externs(
    args: &[String],
    cwd: &Path,
) -> (Vec<String>, Vec<(String, Digest)>, bool) {
    let mut norm = Vec::with_capacity(args.len());
    let mut externs = Vec::new();
    let cwd_str = cwd.to_string_lossy();
    let mut i = 0;
    while i < args.len() {
        let a = args[i].as_str();
        if matches!(a, "--out-dir" | "-o") {
            norm.push(a.to_string());
            norm.push("<OUT>".to_string());
            i += 2;
            continue;
        }
        if a.starts_with("--out-dir=") {
            norm.push("--out-dir=<OUT>".to_string());
            i += 1;
            continue;
        }
        if a == "-L" {
            // Strip absolute search directory paths; extern content hashes capture ABI identity.
            norm.push("-L".to_string());
            if let Some(val) = args.get(i + 1) {
                if let Some((kind, _)) = val.split_once('=') {
                    norm.push(format!("{kind}=<LIB>"));
                } else {
                    norm.push("<LIB>".to_string());
                }
            }
            i += 2;
            continue;
        }
        if a == "-C" {
            if let Some(cval) = args.get(i + 1) {
                if cval.starts_with("metadata=") {
                    norm.push("-C".to_string());
                    norm.push("metadata=<META>".to_string());
                } else if cval.starts_with("extra-filename=") {
                    norm.push("-C".to_string());
                    norm.push("extra-filename=<EXTRA>".to_string());
                } else {
                    norm.push("-C".to_string());
                    norm.push(cval.clone());
                }
            }
            i += 2;
            continue;
        }
        if a.starts_with("-Cmetadata=") {
            norm.push("-Cmetadata=<META>".to_string());
            i += 1;
            continue;
        }
        if a.starts_with("-Cextra-filename=") {
            norm.push("-Cextra-filename=<EXTRA>".to_string());
            i += 1;
            continue;
        }
        if a == "--extern" {
            if let Some(spec) = args.get(i + 1) {
                if let Some((name, path_str)) = spec.split_once('=') {
                    let p = Path::new(path_str);
                    if !p.is_file() {
                        return (norm, externs, false);
                    }
                    let Ok(d) = sha256_file(p) else {
                        return (norm, externs, false);
                    };
                    externs.push((name.to_string(), d));
                    norm.push("--extern".to_string());
                    norm.push(format!("{name}=<EXT>"));
                } else {
                    norm.push("--extern".to_string());
                    norm.push(spec.clone());
                }
            }
            i += 2;
            continue;
        }
        if let Some(spec) = a.strip_prefix("--extern=") {
            if let Some((name, path_str)) = spec.split_once('=') {
                let p = Path::new(path_str);
                if !p.is_file() {
                    return (norm, externs, false);
                }
                let Ok(d) = sha256_file(p) else {
                    return (norm, externs, false);
                };
                externs.push((name.to_string(), d));
                norm.push(format!("--extern={name}=<EXT>"));
            } else {
                norm.push(a.to_string());
            }
            i += 1;
            continue;
        }
        if a.starts_with(cwd_str.as_ref()) {
            norm.push(format!("<CWD>{}", &a[cwd_str.len()..]));
        } else {
            norm.push(a.to_string());
        }
        i += 1;
    }
    externs.sort();
    (norm, externs, true)
}

fn collect_source_inputs(source_path: &Path, cwd: &Path) -> Vec<(String, Digest)> {
    let abs = if source_path.is_absolute() {
        source_path.to_path_buf()
    } else {
        cwd.join(source_path)
    };
    let mut out = Vec::new();
    let Some(parent) = abs.parent() else {
        return out;
    };
    let mut files = Vec::new();
    if visit_rs_files(parent, &mut files).is_err() {
        return out;
    }
    files.sort();
    for f in files {
        let Ok(d) = sha256_file(&f) else {
            continue;
        };
        let rel = f
            .strip_prefix(cwd)
            .unwrap_or(&f)
            .to_string_lossy()
            .into_owned();
        out.push((rel, d));
    }
    out
}

fn visit_rs_files(dir: &Path, out: &mut Vec<PathBuf>) -> io::Result<()> {
    if !dir.is_dir() {
        return Ok(());
    }
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let p = entry.path();
        if entry.file_type()?.is_dir() {
            visit_rs_files(&p, out)?;
        } else if p.extension().and_then(|e| e.to_str()) == Some("rs") {
            out.push(p);
        }
    }
    Ok(())
}

fn snapshot_dir(dir: &Path) -> BTreeMap<String, (u64, u128)> {
    let mut map = BTreeMap::new();
    let Ok(entries) = fs::read_dir(dir) else {
        return map;
    };
    for entry in entries.flatten() {
        let p = entry.path();
        if !p.is_file() {
            continue;
        }
        let Ok(meta) = entry.metadata() else {
            continue;
        };
        let mtime = meta
            .modified()
            .ok()
            .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        map.insert(
            entry.file_name().to_string_lossy().into_owned(),
            (meta.len(), mtime),
        );
    }
    map
}

fn find_produced_artifacts(
    before: &BTreeMap<String, (u64, u128)>,
    after: &BTreeMap<String, (u64, u128)>,
    crate_name: &str,
    extra_filename: Option<&str>,
    explicit_out: Option<&Path>,
    out_dir: &Path,
) -> Vec<String> {
    let mut out = BTreeSet::new();
    let lib_prefix = format!("lib{crate_name}");
    for (name, sig) in after {
        let changed = before.get(name) != Some(sig);
        if !changed {
            continue;
        }
        let matches_extra = extra_filename.is_some_and(|ef| !ef.is_empty() && name.contains(ef));
        let matches_crate = name == crate_name
            || name.starts_with(&format!("{crate_name}-"))
            || name.starts_with(&format!("{crate_name}."))
            || name.starts_with(&format!("{lib_prefix}-"))
            || name.starts_with(&format!("{lib_prefix}."));
        if matches_extra || matches_crate {
            out.insert(name.clone());
        }
    }
    if let Some(exp) = explicit_out
        && exp.parent() == Some(out_dir)
        && let Some(fname) = exp.file_name().and_then(|n| n.to_str())
        && after.contains_key(fname)
    {
        out.insert(fname.to_string());
    }
    out.into_iter().collect()
}

fn publish_manifest(
    store: &CasStore,
    key: Digest,
    out_dir: &Path,
    artifact_names: &[String],
    sources: &[(String, Digest)],
    cwd: &Path,
    extra_filename: Option<&str>,
) -> io::Result<()> {
    let cwd_str = cwd.to_string_lossy();
    let ef = extra_filename.unwrap_or("");
    let mut artifacts_json = Vec::new();
    for name in artifact_names {
        let path = out_dir.join(name);
        if !path.is_file() {
            continue;
        }
        let is_dep_info = name.ends_with(".d");
        let (digest, size) = if is_dep_info {
            let mut text = fs::read_to_string(&path)?.replace(cwd_str.as_ref(), "<CWD>");
            if !ef.is_empty() {
                text = text.replace(ef, "<EXTRA>");
            }
            let d = crate::sha256::sha256(text.as_bytes());
            store.put_blob_bytes(d, text.as_bytes())?;
            (d, text.len() as u64)
        } else {
            store.put_blob_file(&path)?
        };
        let norm_name = if !ef.is_empty() {
            name.replace(ef, "<EXTRA>")
        } else {
            name.clone()
        };
        artifacts_json.push(json::obj([
            ("name", Value::Str(norm_name)),
            ("sha256", Value::Str(digest.to_hex())),
            ("size", Value::Int(size.min(i64::MAX as u64) as i64)),
            ("is_dep_info", Value::Bool(is_dep_info)),
        ]));
    }
    let deps_json: Vec<Value> = sources
        .iter()
        .map(|(rel, d)| {
            json::obj([
                ("rel_path", Value::Str(rel.clone())),
                ("sha256", Value::Str(d.to_hex())),
            ])
        })
        .collect();
    let body = json::obj([
        ("schema", Value::Str("elynix-cargo-cas-manifest/v1".into())),
        ("key", Value::Str(key.to_hex())),
        ("artifacts", Value::Array(artifacts_json)),
        ("deps", Value::Array(deps_json)),
    ])
    .to_json();
    store.put_manifest(key, &body)?;
    Ok(())
}

fn try_serve_hit(
    store: &CasStore,
    key: Digest,
    out_dir: &Path,
    cwd: &Path,
    extra_filename: Option<&str>,
) -> Option<u64> {
    let mp = store.manifest_path(key);
    let text = fs::read_to_string(mp).ok()?;
    let val = json::parse(&text).ok()?;
    let deps = val.get("deps").and_then(Value::as_array)?;
    for dep in deps {
        let rel = dep.get("rel_path").and_then(Value::as_str)?;
        let expected_hex = dep.get("sha256").and_then(Value::as_str)?;
        let expected = Digest::from_hex(expected_hex)?;
        let actual = sha256_file(&cwd.join(rel)).ok()?;
        if actual != expected {
            return None;
        }
    }

    let artifacts = val.get("artifacts").and_then(Value::as_array)?;
    if artifacts.is_empty() {
        return None;
    }
    let cwd_str = cwd.to_string_lossy();
    let ef = extra_filename.unwrap_or("");
    let mut total_bytes = 0u64;
    for art in artifacts {
        let raw_name = art.get("name").and_then(Value::as_str)?;
        let name = raw_name.replace("<EXTRA>", ef);
        let expected_hex = art.get("sha256").and_then(Value::as_str)?;
        let expected = Digest::from_hex(expected_hex)?;
        let size = art.get("size").and_then(Value::as_u64)?;
        let is_dep_info = art
            .get("is_dep_info")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let dst = out_dir.join(&name);
        if is_dep_info {
            let Ok(bytes) = store.read_verified_blob(expected, size) else {
                store.record_event("poisoned", size);
                return None;
            };
            let Ok(text) = std::str::from_utf8(&bytes) else {
                store.record_event("poisoned", size);
                return None;
            };
            let restored = text
                .replace("<CWD>", cwd_str.as_ref())
                .replace("<EXTRA>", ef);
            fs::create_dir_all(out_dir).ok()?;
            fs::write(&dst, restored.as_bytes()).ok()?;
            total_bytes = total_bytes.saturating_add(size);
        } else {
            if store.materialize_blob(expected, size, &dst).is_err() {
                store.record_event("poisoned", size);
                return None;
            }
            total_bytes = total_bytes.saturating_add(size);
        }
    }
    Some(total_bytes)
}
