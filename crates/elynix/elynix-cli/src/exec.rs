//! Command execution wired directly to the pure-safe ElyNix crate stack.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;

use elynix_build::{SandboxPolicy, plan_build_order, plan_sandbox};
use elynix_cache::protocol::{is_valid_priority, is_valid_store_dir};
use elynix_cache::{
    CacheInfo, fetch_and_verify_narinfo, validate_cache_rel_path, verify_nar_stream,
};
use elynix_compat::{Sha256, StorePath, encode_hex, encode_nix_base32};
use elynix_drv::{parse_drv, to_aterm};
use elynix_eval::{eval_str, eval_to_json, to_json_string};
use elynix_lang::flake::{parse_flake_lock, parse_flake_metadata};
use elynix_lang::parse_expr;
use elynix_nar::{decode_nar, dump_path_stats, hash_nar_node};
use elynix_narinfo::{parse_narinfo, parse_trusted_key};
use elynix_store::{GcAction, PROTOCOL_VERSION_1_37, collect_garbage, decode_snapshot};

use crate::dispatch::{CliError, Command, EXIT_OK, EnvAction, HashMode, parse_args, usage_for};
use crate::scheduler::JobLedger;

/// Captured CLI invocation result for pure in-process testing and `main()`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CliOutput {
    /// Process exit code (`0` on success).
    pub exit_code: u8,
    /// Standard output text.
    pub stdout: String,
    /// Standard error text.
    pub stderr: String,
}

impl CliOutput {
    fn ok(stdout: String) -> Self {
        Self {
            exit_code: EXIT_OK,
            stdout,
            stderr: String::new(),
        }
    }

    fn err(err: CliError) -> Self {
        let mut msg = err.message;
        if !msg.ends_with('\n') {
            msg.push('\n');
        }
        Self {
            exit_code: err.exit_code,
            stdout: String::new(),
            stderr: msg,
        }
    }
}

/// Parse and execute a full CLI invocation (`args[0]` is `argv[0]`).
#[must_use]
pub fn run_cli(args: &[String]) -> CliOutput {
    match parse_args(args).and_then(execute_command) {
        Ok(out) => CliOutput::ok(out),
        Err(err) => CliOutput::err(err),
    }
}

/// Execute a validated [`Command`] and return formatted stdout text.
pub fn execute_command(cmd: Command) -> Result<String, CliError> {
    match cmd {
        Command::Help { personality } => Ok(usage_for(personality).to_string()),
        Command::Version => Ok(format!(
            "elynix {} (nix-daemon-protocol 0x{PROTOCOL_VERSION_1_37:04x})\n",
            env!("CARGO_PKG_VERSION")
        )),
        Command::Eval { expr, file, json } => exec_eval(expr, file, json),
        Command::Build {
            drv_file,
            expr,
            out_link,
            dry_run,
            jobs,
        } => exec_build(drv_file, expr, out_link, dry_run, jobs),
        Command::Instantiate {
            expr,
            file,
            parse_only,
        } => exec_instantiate(expr, file, parse_only),
        Command::StoreInfo { path } => exec_store_info(&path),
        Command::StoreVerify {
            narinfo_file,
            trusted_key,
            nar_file,
        } => exec_store_verify(&narinfo_file, trusted_key.as_deref(), nar_file.as_deref()),
        Command::StoreGc {
            dry_run,
            snapshot_file,
        } => exec_store_gc(dry_run, snapshot_file.as_deref()),
        Command::StoreLs { snapshot_file } => exec_store_ls(&snapshot_file),
        Command::Hash {
            algo: _,
            mode,
            file,
            literal,
            base32,
        } => exec_hash(mode, file.as_deref(), literal.as_deref(), base32),
        Command::NarDump { path } => exec_nar_dump(&path),
        Command::NarVerify { file } => exec_nar_verify(&file),
        Command::DrvShow { file } => exec_drv_show(&file),
        Command::DrvPlan { files } => exec_drv_plan(&files),
        Command::FlakeMetadata { file, lock_file } => {
            exec_flake_metadata(&file, lock_file.as_deref())
        }
        Command::CacheInfo {
            priority,
            store_dir,
            want_mass_query,
        } => exec_cache_info(priority, store_dir, want_mass_query),
        Command::CacheVerifyPath { path } => exec_cache_verify_path(&path),
        Command::Shell {
            expr,
            command,
            pure,
        } => exec_shell(expr.as_deref(), command.as_deref(), pure),
        Command::Env { action, dry_run } => exec_env(action, dry_run),
        Command::CopyClosure {
            target,
            path,
            dry_run,
        } => exec_copy_closure(&target, &path, dry_run),
        Command::NixosRebuild {
            action,
            flake_ref,
            dry_run,
        } => {
            let plan = format!(
                "plan: nixos-rebuild {} flake={} dry_run={dry_run}\n",
                action.as_str(),
                flake_ref.as_deref().unwrap_or("<default>")
            );
            if dry_run {
                Ok(plan)
            } else {
                Err(CliError::unsupported(format!(
                    "{plan}error: live nixos-rebuild activation requires daemon/root runtime (use --dry-run)"
                )))
            }
        }
        Command::NixosInstall {
            root,
            flake_ref,
            no_root_passwd,
            dry_run,
        } => {
            let plan = format!(
                "plan: nixos-install root={root} flake={} no_root_passwd={no_root_passwd} dry_run={dry_run}\n",
                flake_ref.as_deref().unwrap_or("<default>")
            );
            if dry_run {
                Ok(plan)
            } else {
                Err(CliError::unsupported(format!(
                    "{plan}error: live nixos-install requires privileged target root (use --dry-run)"
                )))
            }
        }
        Command::NixosEnter {
            root,
            command,
            dry_run,
        } => {
            let plan = format!(
                "plan: nixos-enter root={root} command={} dry_run={dry_run}\n",
                command.as_deref().unwrap_or("<interactive>")
            );
            if dry_run {
                Ok(plan)
            } else {
                Err(CliError::unsupported(format!(
                    "{plan}error: live nixos-enter requires namespace/chroot runtime (use --dry-run)"
                )))
            }
        }
    }
}

fn read_text(path: &str) -> Result<String, CliError> {
    fs::read_to_string(path).map_err(|e| CliError::io(format!("failed to read {path}: {e}")))
}

fn read_bytes(path: &str) -> Result<Vec<u8>, CliError> {
    fs::read(path).map_err(|e| CliError::io(format!("failed to read {path}: {e}")))
}

fn load_source(expr: Option<String>, file: Option<String>) -> Result<String, CliError> {
    match (expr, file) {
        (Some(e), _) => Ok(e),
        (None, Some(f)) => read_text(&f),
        (None, None) => Err(CliError::usage("expected expression or file")),
    }
}

fn exec_eval(expr: Option<String>, file: Option<String>, json: bool) -> Result<String, CliError> {
    let src = load_source(expr, file)?;
    if json {
        let mut rendered =
            eval_to_json(&src).map_err(|e| CliError::general(format!("eval error: {e}")))?;
        rendered.push('\n');
        Ok(rendered)
    } else {
        let (mut vm, root) =
            eval_str(&src).map_err(|e| CliError::general(format!("eval error: {e}")))?;
        let jval = vm
            .value_to_json(root)
            .map_err(|e| CliError::general(format!("eval value error: {e}")))?;
        Ok(format!("{}\n", to_json_string(&jval)))
    }
}

fn exec_instantiate(
    expr: Option<String>,
    file: Option<String>,
    parse_only: bool,
) -> Result<String, CliError> {
    let src = load_source(expr, file)?;
    let ast = parse_expr(&src).map_err(|e| CliError::general(format!("parse error: {e}")))?;
    if parse_only {
        return Ok(format!("parsed: {:?}\n", ast.kind));
    }
    let json = eval_to_json(&src).map_err(|e| CliError::general(format!("eval error: {e}")))?;
    Ok(format!("{json}\n"))
}

fn exec_build(
    drv_file: Option<String>,
    expr: Option<String>,
    out_link: Option<String>,
    dry_run: bool,
    jobs: usize,
) -> Result<String, CliError> {
    if let Some(src) = expr {
        let json = eval_to_json(&src).map_err(|e| CliError::general(format!("eval error: {e}")))?;
        return Ok(format!(
            "plan: build expr dry_run={dry_run} jobs={jobs} out_link={} result={json}\n",
            out_link.as_deref().unwrap_or("<none>")
        ));
    }
    let drv_path = drv_file.ok_or_else(|| CliError::usage("build requires .drv or --expr"))?;
    let text = read_text(&drv_path)?;
    let drv = parse_drv(&text).map_err(|e| CliError::general(format!("invalid .drv: {e}")))?;
    let policy = SandboxPolicy::default();
    let spec = plan_sandbox(&drv, &policy)
        .map_err(|e| CliError::general(format!("sandbox plan failed: {e}")))?;
    let ledger: JobLedger<1> = JobLedger::new();
    let _claimed = ledger.try_claim(0);
    let _done = ledger.mark_done(0);
    let summary = ledger.summary();

    let mut out = format!(
        "drv={drv_path}\nbuilder={}\nplatform={}\nnetwork_enabled={}\nread_only_store={}\nuid={}\ngid={}\njobs={jobs}\ndry_run={dry_run}\nledger_done={}\n",
        drv.builder,
        drv.platform,
        spec.network_enabled,
        spec.read_only_store,
        spec.uid,
        spec.gid,
        summary.done
    );
    if !dry_run {
        return Err(CliError::unsupported(format!(
            "{out}error: live sandboxed builder execution requires daemon runtime (use --dry-run)"
        )));
    }
    if let Some(link) = out_link {
        out.push_str(&format!("out_link={link}\n"));
    }
    Ok(out)
}

fn exec_store_info(path: &str) -> Result<String, CliError> {
    let sp =
        StorePath::parse(path).map_err(|e| CliError::usage(format!("invalid store path: {e}")))?;
    Ok(format!(
        "store_dir={}\nhash={}\nname={}\n",
        sp.store_dir(),
        sp.hash_part(),
        sp.name()
    ))
}

fn exec_store_verify(
    narinfo_file: &str,
    trusted_key: Option<&str>,
    nar_file: Option<&str>,
) -> Result<String, CliError> {
    let text = read_text(narinfo_file)?;
    let info = match trusted_key {
        Some(raw_key) => {
            let key = parse_trusted_key(raw_key)
                .map_err(|e| CliError::verify(format!("invalid trusted key: {e}")))?;
            fetch_and_verify_narinfo(&text, &[key])
                .map_err(|e| CliError::verify(format!("narinfo verification failed: {e}")))?
        }
        None => {
            let parsed = parse_narinfo(&text)
                .map_err(|e| CliError::verify(format!("invalid narinfo: {e}")))?;
            validate_cache_rel_path(&parsed.url)
                .map_err(|e| CliError::verify(format!("invalid narinfo url: {e}")))?;
            parsed
        }
    };
    if let Some(nar_path) = nar_file {
        let nar_bytes = read_bytes(nar_path)?;
        verify_nar_stream(&info, &nar_bytes)
            .map_err(|e| CliError::verify(format!("nar stream verification failed: {e}")))?;
    }
    Ok(format!(
        "ok: store_path={} nar_size={} sig_verified={} nar_verified={}\n",
        info.store_path.to_full_path(),
        info.nar_size,
        trusted_key.is_some(),
        nar_file.is_some()
    ))
}

fn exec_store_gc(dry_run: bool, snapshot_file: Option<&str>) -> Result<String, CliError> {
    let Some(path) = snapshot_file else {
        return Ok(format!(
            "gc: dry_run={dry_run} live=0 dead=0 freed_bytes=0\n"
        ));
    };
    let bytes = read_bytes(path)?;
    let mut db = decode_snapshot(&bytes)
        .map_err(|e| CliError::verify(format!("corrupt store snapshot: {e}")))?;
    let roots = BTreeSet::new();
    let action = if dry_run {
        GcAction::ReturnDead
    } else {
        GcAction::DeleteDead
    };
    let report = collect_garbage(&mut db, &roots, action)
        .map_err(|e| CliError::general(format!("gc failed: {e}")))?;
    Ok(format!(
        "gc: dry_run={dry_run} live={} dead={} freed_bytes={}\n",
        report.live_paths.len(),
        report.dead_paths.len(),
        report.freed_bytes
    ))
}

fn exec_store_ls(snapshot_file: &str) -> Result<String, CliError> {
    let bytes = read_bytes(snapshot_file)?;
    let db = decode_snapshot(&bytes)
        .map_err(|e| CliError::verify(format!("corrupt store snapshot: {e}")))?;
    let mut out = String::new();
    for p in db.all_paths() {
        out.push_str(&p);
        out.push('\n');
    }
    Ok(out)
}

fn exec_hash(
    mode: HashMode,
    file: Option<&str>,
    literal: Option<&str>,
    base32: bool,
) -> Result<String, CliError> {
    let digest = match (mode, literal, file) {
        (HashMode::Flat, Some(s), _) => Sha256::digest(s.as_bytes()),
        (HashMode::Flat, None, Some(path)) => {
            let bytes = read_bytes(path)?;
            Sha256::digest(&bytes)
        }
        (HashMode::Recursive, None, Some(path)) => {
            let stats = dump_path_stats(Path::new(path))
                .map_err(|e| CliError::io(format!("nar dump failed for {path}: {e}")))?;
            stats.sha256
        }
        (HashMode::Recursive, Some(_), _) => {
            return Err(CliError::usage("--recursive requires a filesystem path"));
        }
        (_, None, None) => return Err(CliError::usage("hash requires --literal or path")),
    };
    let rendered = if base32 {
        encode_nix_base32(&digest)
    } else {
        encode_hex(&digest)
    };
    Ok(format!("{rendered}\n"))
}

fn exec_nar_dump(path: &str) -> Result<String, CliError> {
    let stats = dump_path_stats(Path::new(path))
        .map_err(|e| CliError::io(format!("nar dump failed: {e}")))?;
    Ok(format!(
        "size={}\nsha256={}\n",
        stats.byte_len,
        encode_nix_base32(&stats.sha256)
    ))
}

fn exec_nar_verify(file: &str) -> Result<String, CliError> {
    let bytes = read_bytes(file)?;
    let node = decode_nar(&bytes).map_err(|e| CliError::verify(format!("invalid NAR: {e}")))?;
    let stats =
        hash_nar_node(&node).map_err(|e| CliError::verify(format!("NAR hash error: {e}")))?;
    Ok(format!(
        "ok: size={} sha256={}\n",
        stats.byte_len,
        encode_nix_base32(&stats.sha256)
    ))
}

fn exec_drv_show(file: &str) -> Result<String, CliError> {
    let text = read_text(file)?;
    let drv = parse_drv(&text).map_err(|e| CliError::general(format!("invalid .drv: {e}")))?;
    Ok(format!("{}\n", to_aterm(&drv)))
}

fn exec_drv_plan(files: &[String]) -> Result<String, CliError> {
    let mut map = BTreeMap::new();
    for path in files {
        let text = read_text(path)?;
        let drv =
            parse_drv(&text).map_err(|e| CliError::general(format!("invalid .drv {path}: {e}")))?;
        map.insert(path.clone(), drv);
    }
    let root = &files[0];
    let order = plan_build_order(root, &map)
        .map_err(|e| CliError::general(format!("build plan failed: {e}")))?;
    let mut out = String::new();
    for p in order {
        out.push_str(&p);
        out.push('\n');
    }
    Ok(out)
}

fn exec_flake_metadata(file: &str, lock_file: Option<&str>) -> Result<String, CliError> {
    let src = read_text(file)?;
    let meta =
        parse_flake_metadata(&src).map_err(|e| CliError::general(format!("flake error: {e}")))?;
    let mut out = format!(
        "description={}\ninputs={}\n",
        meta.description.as_deref().unwrap_or(""),
        meta.inputs.len()
    );
    if let Some(lock_path) = lock_file {
        let lock_src = read_text(lock_path)?;
        let lock = parse_flake_lock(&lock_src)
            .map_err(|e| CliError::general(format!("flake.lock error: {e}")))?;
        out.push_str(&format!(
            "lock_version={}\nlock_nodes={}\n",
            lock.version,
            lock.nodes.len()
        ));
    }
    Ok(out)
}

fn exec_cache_info(
    priority: u32,
    store_dir: String,
    want_mass_query: bool,
) -> Result<String, CliError> {
    if !is_valid_priority(priority) {
        return Err(CliError::usage(format!(
            "priority must be within 0..=1000, got {priority}"
        )));
    }
    if !is_valid_store_dir(&store_dir) {
        return Err(CliError::usage(format!("invalid store_dir: {store_dir}")));
    }
    let info = CacheInfo {
        store_dir,
        want_mass_query,
        priority,
    };
    Ok(info.render())
}

fn exec_cache_verify_path(path: &str) -> Result<String, CliError> {
    validate_cache_rel_path(path)
        .map_err(|e| CliError::verify(format!("invalid cache path: {e}")))?;
    Ok(format!("ok: {path}\n"))
}

fn exec_shell(expr: Option<&str>, command: Option<&str>, pure: bool) -> Result<String, CliError> {
    let eval_out = match expr {
        Some(src) => {
            eval_to_json(src).map_err(|e| CliError::general(format!("eval error: {e}")))?
        }
        None => "null".to_string(),
    };
    Ok(format!(
        "plan: shell pure={pure} command={} expr_result={eval_out}\n",
        command.unwrap_or("<interactive>")
    ))
}

fn exec_env(action: EnvAction, dry_run: bool) -> Result<String, CliError> {
    let desc = match action {
        EnvAction::List => "list".to_string(),
        EnvAction::Install(p) => format!("install {p}"),
        EnvAction::Uninstall(p) => format!("uninstall {p}"),
    };
    let plan = format!("plan: nix-env {desc} dry_run={dry_run}\n");
    if dry_run {
        Ok(plan)
    } else {
        Err(CliError::unsupported(format!(
            "{plan}error: live profile mutation requires daemon runtime (use --dry-run)"
        )))
    }
}

fn exec_copy_closure(target: &str, path: &str, dry_run: bool) -> Result<String, CliError> {
    let sp =
        StorePath::parse(path).map_err(|e| CliError::usage(format!("invalid store path: {e}")))?;
    let plan = format!(
        "plan: copy-closure to={target} path={} dry_run={dry_run}\n",
        sp.to_full_path()
    );
    if dry_run {
        Ok(plan)
    } else {
        Err(CliError::unsupported(format!(
            "{plan}error: live remote closure transfer requires transport runtime (use --dry-run)"
        )))
    }
}
