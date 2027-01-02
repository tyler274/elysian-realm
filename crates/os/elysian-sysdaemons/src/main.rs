//! Multicall binary for `systemd-tmpfiles`, `systemd-sysusers`,
//! `elysian-hostnamed`, `elysian-timedated`, and `elysian-resolved`.

#![forbid(unsafe_code)]

use std::env;
use std::fs;
use std::net::UdpSocket;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use elysian_sysdaemons::exec::{
    TmpfilesAction, apply_sysusers, bind_safe_unix_listener, execute_tmpfiles, parse_sysusers,
    serve_hostnamed_listener, serve_resolved_udp, serve_resolved_unix, serve_timedated_listener,
};
use elysian_sysdaemons::{ChassisKind, DnsCache, HostnameState, TimedateState, parse_tmpfiles};

fn parse_chassis(raw: &str) -> Result<ChassisKind, String> {
    match raw {
        "desktop" => Ok(ChassisKind::Desktop),
        "laptop" => Ok(ChassisKind::Laptop),
        "server" => Ok(ChassisKind::Server),
        "vm" => Ok(ChassisKind::Vm),
        "container" => Ok(ChassisKind::Container),
        _ => Err(format!("invalid chassis kind: {raw}")),
    }
}

fn parse_bool(raw: &str) -> Result<bool, String> {
    match raw {
        "true" | "1" | "yes" => Ok(true),
        "false" | "0" | "no" => Ok(false),
        _ => Err(format!("invalid boolean value: {raw}")),
    }
}

fn next_arg(args: &[String], i: &mut usize, flag: &str) -> Result<String, String> {
    *i += 1;
    args.get(*i)
        .cloned()
        .ok_or_else(|| format!("missing value for {flag}"))
}

fn run_tmpfiles(args: &[String]) -> Result<(), String> {
    let mut action = TmpfilesAction::Create;
    let mut root = PathBuf::from("/");
    let mut config: Option<PathBuf> = None;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--create" => action = TmpfilesAction::Create,
            "--clean" => action = TmpfilesAction::Clean,
            "--remove" => action = TmpfilesAction::Remove,
            "--root" => root = PathBuf::from(next_arg(args, &mut i, "--root")?),
            "--config" => config = Some(PathBuf::from(next_arg(args, &mut i, "--config")?)),
            other => return Err(format!("unknown tmpfiles option: {other}")),
        }
        i += 1;
    }
    let cfg_path = config.ok_or_else(|| "tmpfiles requires --config <path>".to_string())?;
    let text = fs::read_to_string(&cfg_path)
        .map_err(|e| format!("read {}: {e}", cfg_path.display()))?;
    let rules = parse_tmpfiles(&text).map_err(|e| e.to_string())?;
    let report = execute_tmpfiles(&root, &rules, action)?;
    println!(
        "tmpfiles ok applied={} removed={} skipped={}",
        report.applied, report.removed, report.skipped
    );
    Ok(())
}

fn run_sysusers(args: &[String]) -> Result<(), String> {
    let mut root = PathBuf::from("/");
    let mut config: Option<PathBuf> = None;
    let mut dry_run = false;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--root" => root = PathBuf::from(next_arg(args, &mut i, "--root")?),
            "--config" => config = Some(PathBuf::from(next_arg(args, &mut i, "--config")?)),
            "--dry-run" => dry_run = true,
            other => return Err(format!("unknown sysusers option: {other}")),
        }
        i += 1;
    }
    let cfg_path = config.ok_or_else(|| "sysusers requires --config <path>".to_string())?;
    let text = fs::read_to_string(&cfg_path)
        .map_err(|e| format!("read {}: {e}", cfg_path.display()))?;
    let specs = parse_sysusers(&text).map_err(|e| e.to_string())?;
    let report = apply_sysusers(&root, &specs, dry_run)?;
    println!(
        "sysusers ok users={} groups={} members={} dry_run={}",
        report.users.len(),
        report.groups.len(),
        report.members.len(),
        report.dry_run
    );
    Ok(())
}

fn run_hostnamed(args: &[String]) -> Result<(), String> {
    let mut socket = PathBuf::from("/run/elysian-systemd/hostnamed.sock");
    let mut static_name = "elysian".to_string();
    let mut pretty_name = "Elysian".to_string();
    let mut chassis = ChassisKind::Desktop;
    let mut max_requests: Option<usize> = None;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--socket" => socket = PathBuf::from(next_arg(args, &mut i, "--socket")?),
            "--static-hostname" => {
                static_name = next_arg(args, &mut i, "--static-hostname")?;
            }
            "--pretty-hostname" => {
                pretty_name = next_arg(args, &mut i, "--pretty-hostname")?;
            }
            "--chassis" => chassis = parse_chassis(&next_arg(args, &mut i, "--chassis")?)?,
            "--max-requests" => {
                let raw = next_arg(args, &mut i, "--max-requests")?;
                max_requests = Some(
                    raw.parse::<usize>()
                        .map_err(|_| format!("invalid max-requests: {raw}"))?,
                );
            }
            other => return Err(format!("unknown hostnamed option: {other}")),
        }
        i += 1;
    }
    let mut state =
        HostnameState::new(&static_name, &pretty_name, chassis).map_err(|e| e.to_string())?;
    let listener = bind_safe_unix_listener(&socket)?;
    let _ = serve_hostnamed_listener(&listener, &mut state, max_requests)?;
    let _ = fs::remove_file(&socket);
    Ok(())
}

fn run_timedated(args: &[String]) -> Result<(), String> {
    let mut socket = PathBuf::from("/run/elysian-systemd/timedated.sock");
    let mut timezone = "UTC".to_string();
    let mut ntp = true;
    let mut rtc_local = false;
    let mut max_requests: Option<usize> = None;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--socket" => socket = PathBuf::from(next_arg(args, &mut i, "--socket")?),
            "--timezone" => timezone = next_arg(args, &mut i, "--timezone")?,
            "--ntp" => ntp = parse_bool(&next_arg(args, &mut i, "--ntp")?)?,
            "--rtc-local" => rtc_local = parse_bool(&next_arg(args, &mut i, "--rtc-local")?)?,
            "--max-requests" => {
                let raw = next_arg(args, &mut i, "--max-requests")?;
                max_requests = Some(
                    raw.parse::<usize>()
                        .map_err(|_| format!("invalid max-requests: {raw}"))?,
                );
            }
            other => return Err(format!("unknown timedated option: {other}")),
        }
        i += 1;
    }
    let mut state = TimedateState::new(&timezone, ntp, rtc_local).map_err(|e| e.to_string())?;
    let listener = bind_safe_unix_listener(&socket)?;
    let _ = serve_timedated_listener(&listener, &mut state, max_requests)?;
    let _ = fs::remove_file(&socket);
    Ok(())
}

fn run_resolved(args: &[String]) -> Result<(), String> {
    let mut udp_bind: Option<String> = None;
    let mut socket: Option<PathBuf> = None;
    let mut max_requests: Option<usize> = None;
    let mut cache = DnsCache::new();
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--udp-bind" => udp_bind = Some(next_arg(args, &mut i, "--udp-bind")?),
            "--socket" => socket = Some(PathBuf::from(next_arg(args, &mut i, "--socket")?)),
            "--host" => {
                let raw = next_arg(args, &mut i, "--host")?;
                let (name, ip) = raw
                    .split_once('=')
                    .ok_or_else(|| format!("expected name=ip for --host, got {raw}"))?;
                cache
                    .insert(name, ip, 0, u64::MAX / 2)
                    .map_err(|e| e.to_string())?;
            }
            "--max-requests" => {
                let raw = next_arg(args, &mut i, "--max-requests")?;
                max_requests = Some(
                    raw.parse::<usize>()
                        .map_err(|_| format!("invalid max-requests: {raw}"))?,
                );
            }
            other => return Err(format!("unknown resolved option: {other}")),
        }
        i += 1;
    }
    if let Some(addr) = udp_bind {
        let sock = UdpSocket::bind(&addr).map_err(|e| format!("bind udp {addr}: {e}"))?;
        let _ = serve_resolved_udp(&sock, &mut cache, max_requests)?;
        return Ok(());
    }
    if let Some(path) = socket {
        let listener = bind_safe_unix_listener(&path)?;
        let _ = serve_resolved_unix(&listener, &mut cache, max_requests)?;
        let _ = fs::remove_file(&path);
        return Ok(());
    }
    Err("resolved requires --udp-bind <addr> or --socket <path>".to_string())
}

fn dispatch(argv: &[String]) -> Result<(), String> {
    let prog = argv
        .first()
        .and_then(|s| Path::new(s).file_name())
        .and_then(|s| s.to_str())
        .unwrap_or("elysian-sysdaemons");
    match prog {
        "systemd-tmpfiles" | "tmpfiles" => run_tmpfiles(&argv[1..]),
        "systemd-sysusers" | "sysusers" => run_sysusers(&argv[1..]),
        "elysian-hostnamed" | "hostnamed" => run_hostnamed(&argv[1..]),
        "elysian-timedated" | "timedated" => run_timedated(&argv[1..]),
        "elysian-resolved" | "resolved" => run_resolved(&argv[1..]),
        _ => {
            let Some(applet) = argv.get(1) else {
                return Err(
                    "usage: elysian-sysdaemons \
                     <tmpfiles|sysusers|hostnamed|timedated|resolved> [args]"
                        .to_string(),
                );
            };
            match applet.as_str() {
                "--help" | "-h" => {
                    println!(
                        "elysian-sysdaemons: systemd-tmpfiles, systemd-sysusers, \
                         elysian-hostnamed, elysian-timedated, elysian-resolved"
                    );
                    Ok(())
                }
                "systemd-tmpfiles" | "tmpfiles" => run_tmpfiles(&argv[2..]),
                "systemd-sysusers" | "sysusers" => run_sysusers(&argv[2..]),
                "elysian-hostnamed" | "hostnamed" => run_hostnamed(&argv[2..]),
                "elysian-timedated" | "timedated" => run_timedated(&argv[2..]),
                "elysian-resolved" | "resolved" => run_resolved(&argv[2..]),
                other => Err(format!("unknown applet: {other}")),
            }
        }
    }
}

fn main() -> ExitCode {
    let args: Vec<String> = env::args().collect();
    match dispatch(&args) {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("elysian-sysdaemons: {err}");
            ExitCode::FAILURE
        }
    }
}
