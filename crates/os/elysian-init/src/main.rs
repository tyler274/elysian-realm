//! Clean-room pure-safe PID 1 supervisor entrypoint (`DAB-3463`, `M55.2`).

#![forbid(unsafe_code)]

use std::env;
use std::fs;
use std::io::Read;
use std::path::Path;
use std::process::ExitCode;

#[cfg(unix)]
use std::os::unix::net::UnixDatagram;

use elysian_init::PID1;
use elysian_init::early_mount::{default_early_boot_mounts, validate_early_mount};
use elysian_init::notify::{MAX_NOTIFY_PAYLOAD_BYTES, parse_notify_payload};
use elysian_init::supervisor::{Pid1Supervisor, RestartConfig};
use elysian_systemd_core::parser::UnitFile;
use elysian_systemd_core::{MAX_UNIT_FILE_BYTES, MAX_UNITS, UnitKind};

const DEFAULT_SLICE: &str = "system.slice";
const EXIT_USAGE: u8 = 2;

struct CliConfig {
    dry_run: bool,
    print_mounts: bool,
    unit_dir: Option<String>,
    notify_socket: Option<String>,
    max_events: usize,
}

fn is_safe_abs_path(path: &str) -> bool {
    !path.is_empty()
        && path.starts_with('/')
        && !path.contains("..")
        && !path.contains('\\')
        && !path.bytes().any(|b| b < 0x21 || b == 0x7f)
}

fn parse_args<I>(mut args: I) -> Result<Option<CliConfig>, String>
where
    I: Iterator<Item = String>,
{
    let mut cfg = CliConfig {
        dry_run: false,
        print_mounts: false,
        unit_dir: None,
        notify_socket: None,
        max_events: 64,
    };
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--help" | "-h" => {
                println!(
                    "Usage: elysian-init [--dry-run] [--print-mounts] [--unit-dir DIR] [--notify-socket PATH] [--max-events N]"
                );
                return Ok(None);
            }
            "--version" | "-V" => {
                println!("elysian-init {}", env!("CARGO_PKG_VERSION"));
                return Ok(None);
            }
            "--dry-run" => cfg.dry_run = true,
            "--print-mounts" => cfg.print_mounts = true,
            "--unit-dir" => {
                let dir = args
                    .next()
                    .ok_or_else(|| "missing value for --unit-dir".to_string())?;
                if !is_safe_abs_path(&dir) {
                    return Err(format!("unsafe --unit-dir path: {dir}"));
                }
                cfg.unit_dir = Some(dir);
            }
            "--notify-socket" => {
                let sock = args
                    .next()
                    .ok_or_else(|| "missing value for --notify-socket".to_string())?;
                if !is_safe_abs_path(&sock) || sock.len() > 107 {
                    return Err(format!("unsafe --notify-socket path: {sock}"));
                }
                cfg.notify_socket = Some(sock);
            }
            "--max-events" => {
                let raw = args
                    .next()
                    .ok_or_else(|| "missing value for --max-events".to_string())?;
                let parsed = raw
                    .parse::<usize>()
                    .map_err(|_| format!("invalid --max-events value: {raw}"))?;
                cfg.max_events = parsed.min(4_096);
            }
            other => return Err(format!("unknown argument: {other}")),
        }
    }
    Ok(Some(cfg))
}

fn load_units(dir: &str, supervisor: &mut Pid1Supervisor) -> Result<usize, String> {
    let entries = fs::read_dir(Path::new(dir))
        .map_err(|err| format!("failed to read unit directory {dir}: {err}"))?;
    let mut loaded = 0usize;
    let mut names = Vec::new();
    for item in entries {
        let entry = item.map_err(|err| format!("failed to iterate {dir}: {err}"))?;
        let fname = entry.file_name();
        let Some(name) = fname.to_str() else {
            continue;
        };
        if !name.ends_with(".service") {
            continue;
        }
        names.push((name.to_string(), entry.path()));
        if names.len() >= MAX_UNITS {
            break;
        }
    }
    names.sort_by(|a, b| a.0.cmp(&b.0));

    for (name, path) in names {
        let file = fs::File::open(&path)
            .map_err(|err| format!("failed to open unit {}: {err}", path.display()))?;
        let mut contents = String::new();
        let mut bounded = file.take((MAX_UNIT_FILE_BYTES as u64).saturating_add(1));
        bounded
            .read_to_string(&mut contents)
            .map_err(|err| format!("failed to read unit {}: {err}", path.display()))?;
        if contents.len() > MAX_UNIT_FILE_BYTES {
            return Err(format!("unit file exceeds MAX_UNIT_FILE_BYTES: {name}"));
        }
        let parsed = UnitFile::parse(&name, &contents)
            .map_err(|err| format!("failed to parse unit {name}: {err}"))?;
        if parsed.kind == UnitKind::Service {
            supervisor
                .register_service(&parsed.name, DEFAULT_SLICE, RestartConfig::default())
                .map_err(|err| format!("failed to register unit {name}: {err}"))?;
            loaded = loaded.saturating_add(1);
        }
    }
    Ok(loaded)
}

#[cfg(unix)]
fn serve_notify_socket(path: &str, max_events: usize) -> Result<usize, String> {
    let sock_path = Path::new(path);
    if sock_path.exists() {
        fs::remove_file(sock_path)
            .map_err(|err| format!("failed to remove stale notify socket {path}: {err}"))?;
    }
    let sock = UnixDatagram::bind(sock_path)
        .map_err(|err| format!("failed to bind notify socket {path}: {err}"))?;
    let mut buf = [0u8; MAX_NOTIFY_PAYLOAD_BYTES];
    let mut processed = 0usize;
    while processed < max_events {
        let n = sock
            .recv(&mut buf)
            .map_err(|err| format!("notify socket recv failed: {err}"))?;
        let text = std::str::from_utf8(&buf[..n])
            .map_err(|_| "notify payload was not valid UTF-8".to_string())?;
        let msg =
            parse_notify_payload(text).map_err(|err| format!("invalid notify payload: {err}"))?;
        processed = processed.saturating_add(1);
        if msg.stopping {
            break;
        }
    }
    let _ = fs::remove_file(sock_path);
    Ok(processed)
}

#[cfg(not(unix))]
fn serve_notify_socket(_path: &str, _max_events: usize) -> Result<usize, String> {
    let _ = parse_notify_payload;
    Err("unix NOTIFY_SOCKET is unsupported on this platform".to_string())
}

fn run() -> Result<ExitCode, (u8, String)> {
    let Some(cfg) = parse_args(env::args().skip(1)).map_err(|e| (EXIT_USAGE, e))? else {
        return Ok(ExitCode::SUCCESS);
    };

    let mounts = default_early_boot_mounts();
    for entry in &mounts {
        validate_early_mount(entry).map_err(|err| (1, err.to_string()))?;
        if cfg.print_mounts {
            println!(
                "{} {} {} {}",
                entry.fstype, entry.source, entry.target, entry.options
            );
        }
    }
    if cfg.print_mounts {
        return Ok(ExitCode::SUCCESS);
    }

    let mut supervisor = Pid1Supervisor::new();
    let loaded_units = if let Some(dir) = cfg.unit_dir.as_deref() {
        load_units(dir, &mut supervisor).map_err(|err| (1, err))?
    } else {
        0
    };

    let pid = std::process::id();
    let is_pid1 = pid == PID1;
    if cfg.dry_run || !is_pid1 {
        println!(
            "elysian-init pid={pid} is_pid1={is_pid1} mounts={} units={loaded_units} notify_socket={}",
            mounts.len(),
            cfg.notify_socket.as_deref().unwrap_or("none")
        );
        return Ok(ExitCode::SUCCESS);
    }

    if let Some(sock) = cfg.notify_socket.as_deref() {
        let events = serve_notify_socket(sock, cfg.max_events).map_err(|err| (1, err))?;
        println!(
            "elysian-init pid={pid} mounts={} units={loaded_units} notify_events={events}",
            mounts.len()
        );
    } else {
        println!(
            "elysian-init pid={pid} mounts={} units={loaded_units} notify_socket=none",
            mounts.len()
        );
    }
    Ok(ExitCode::SUCCESS)
}

fn main() -> ExitCode {
    match run() {
        Ok(code) => code,
        Err((code, msg)) => {
            eprintln!("elysian-init: {msg}");
            ExitCode::from(code)
        }
    }
}
