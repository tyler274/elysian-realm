//! Clean-room pure-safe PID 1 supervisor entrypoint (`DAB-3463`, `M55.2`, `DAB-3661`, `M55.4`).

#![forbid(unsafe_code)]

use std::env;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use elysian_init::PID1;
use elysian_init::early_mount::{default_early_boot_mounts, validate_early_mount};
use elysian_init::runtime::{
    DEFAULT_CONTROL_SOCKET, RuntimeSupervisor, SupervisorConfig, is_safe_abs_path,
    is_supported_unit_file, load_unit_directory, validate_unix_socket_path,
};

const EXIT_USAGE: u8 = 2;

struct CliConfig {
    dry_run: bool,
    print_mounts: bool,
    run_supervisor: bool,
    unit_dir: Option<String>,
    control_socket: Option<String>,
    notify_socket: Option<String>,
    default_target: Option<String>,
    max_events: Option<usize>,
    max_ticks: Option<usize>,
}

fn parse_args<I>(mut args: I) -> Result<Option<CliConfig>, String>
where
    I: Iterator<Item = String>,
{
    let mut cfg = CliConfig {
        dry_run: false,
        print_mounts: false,
        run_supervisor: false,
        unit_dir: None,
        control_socket: None,
        notify_socket: None,
        default_target: None,
        max_events: None,
        max_ticks: None,
    };
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--help" | "-h" => {
                println!(
                    "Usage: elysian-init [--dry-run] [--print-mounts] [--run-supervisor] [--unit-dir DIR] [--control-socket PATH] [--notify-socket PATH] [--default-target UNIT] [--max-events N] [--max-ticks N]"
                );
                return Ok(None);
            }
            "--version" | "-V" => {
                println!("elysian-init {}", env!("CARGO_PKG_VERSION"));
                return Ok(None);
            }
            "--dry-run" => cfg.dry_run = true,
            "--print-mounts" => cfg.print_mounts = true,
            "--run-supervisor" => cfg.run_supervisor = true,
            "--unit-dir" => {
                let dir = args
                    .next()
                    .ok_or_else(|| "missing value for --unit-dir".to_string())?;
                if !is_safe_abs_path(&dir) {
                    return Err(format!("unsafe --unit-dir path: {dir}"));
                }
                cfg.unit_dir = Some(dir);
            }
            "--control-socket" => {
                let sock = args
                    .next()
                    .ok_or_else(|| "missing value for --control-socket".to_string())?;
                validate_unix_socket_path(&sock)?;
                cfg.control_socket = Some(sock);
            }
            "--notify-socket" => {
                let sock = args
                    .next()
                    .ok_or_else(|| "missing value for --notify-socket".to_string())?;
                validate_unix_socket_path(&sock)?;
                cfg.notify_socket = Some(sock);
            }
            "--default-target" => {
                let unit = args
                    .next()
                    .ok_or_else(|| "missing value for --default-target".to_string())?;
                if !is_supported_unit_file(&unit) {
                    return Err(format!("unsupported --default-target unit: {unit}"));
                }
                cfg.default_target = Some(unit);
            }
            "--max-events" => {
                let raw = args
                    .next()
                    .ok_or_else(|| "missing value for --max-events".to_string())?;
                let parsed = raw
                    .parse::<usize>()
                    .map_err(|_| format!("invalid --max-events value: {raw}"))?;
                cfg.max_events = Some(parsed.min(4_096));
            }
            "--max-ticks" => {
                let raw = args
                    .next()
                    .ok_or_else(|| "missing value for --max-ticks".to_string())?;
                let parsed = raw
                    .parse::<usize>()
                    .map_err(|_| format!("invalid --max-ticks value: {raw}"))?;
                cfg.max_ticks = Some(parsed.min(1_000_000));
            }
            other => return Err(format!("unknown argument: {other}")),
        }
    }
    Ok(Some(cfg))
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

    let pid = std::process::id();
    let is_pid1 = pid == PID1;
    let active_control_socket = cfg
        .control_socket
        .clone()
        .or_else(|| {
            if is_pid1 || cfg.run_supervisor {
                Some(DEFAULT_CONTROL_SOCKET.to_string())
            } else {
                None
            }
        });

    if cfg.dry_run || (!is_pid1 && !cfg.run_supervisor) {
        let loaded_units = if let Some(dir) = cfg.unit_dir.as_deref() {
            load_unit_directory(Path::new(dir))
                .map_err(|err| (1, err))?
                .len()
        } else {
            0
        };
        println!(
            "elysian-init pid={pid} is_pid1={is_pid1} mounts={} units={loaded_units} control_socket={} notify_socket={}",
            mounts.len(),
            active_control_socket.as_deref().unwrap_or("none"),
            cfg.notify_socket.as_deref().unwrap_or("none")
        );
        return Ok(ExitCode::SUCCESS);
    }

    let sup_cfg = SupervisorConfig {
        unit_dir: cfg.unit_dir.map(PathBuf::from),
        control_socket: active_control_socket.map(PathBuf::from),
        notify_socket: cfg.notify_socket.map(PathBuf::from),
        default_target: cfg.default_target,
        max_events: cfg.max_events,
        max_ticks: cfg.max_ticks,
        ..SupervisorConfig::default()
    };
    let mut runtime = RuntimeSupervisor::new(sup_cfg);
    let reason = runtime.run_loop().map_err(|err| (1, err))?;
    println!(
        "elysian-init pid={pid} mounts={} units={} notify_events={} control_requests={} shutdown={}",
        mounts.len(),
        runtime.unit_count(),
        runtime.notify_events(),
        runtime.control_requests(),
        reason.map_or("none", |r| r.as_str())
    );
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
