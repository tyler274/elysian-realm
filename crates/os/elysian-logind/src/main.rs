//! `elysian-logind` seat, session, runtime-directory, and inhibitor daemon.

#![forbid(unsafe_code)]

use std::env;
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::{Arc, Mutex};

use elysian_logind::LogindManager;
use elysian_logind::ipc::{
    DEFAULT_SEAT, LogindConfig, LogindService, bind_hardened_socket, serve_listener,
    validate_runtime_base, validate_socket_path,
};

fn parse_args(args: impl IntoIterator<Item = String>) -> Result<(LogindConfig, bool), String> {
    let mut cfg = LogindConfig::default();
    let mut explicit_seats = Vec::new();
    let mut check_only = false;
    let mut iter = args.into_iter();
    while let Some(flag) = iter.next() {
        match flag.as_str() {
            "--socket" => {
                let val = iter
                    .next()
                    .ok_or_else(|| "missing value for --socket".to_string())?;
                cfg.socket_path = PathBuf::from(val);
            }
            "--runtime-base" => {
                let val = iter
                    .next()
                    .ok_or_else(|| "missing value for --runtime-base".to_string())?;
                cfg.runtime_base = PathBuf::from(val);
            }
            "--seat" => {
                let val = iter
                    .next()
                    .ok_or_else(|| "missing value for --seat".to_string())?;
                explicit_seats.push(val);
            }
            "--max-accepts" => {
                let val = iter
                    .next()
                    .ok_or_else(|| "missing value for --max-accepts".to_string())?;
                let parsed = val
                    .parse::<usize>()
                    .map_err(|_| "invalid value for --max-accepts".to_string())?;
                cfg.max_accepts = Some(parsed);
            }
            "--check-config" => {
                check_only = true;
            }
            "--help" | "-h" => {
                return Err(
                    "usage: elysian-logind [--socket PATH] [--runtime-base PATH] [--seat ID]... [--max-accepts N] [--check-config]"
                        .to_string(),
                );
            }
            other => return Err(format!("unknown argument: {other}")),
        }
    }
    if !explicit_seats.is_empty() {
        cfg.seats = explicit_seats;
    } else if cfg.seats.is_empty() {
        cfg.seats.push(DEFAULT_SEAT.to_string());
    }
    Ok((cfg, check_only))
}

fn run() -> Result<(), String> {
    let (cfg, check_only) = parse_args(env::args().skip(1))?;
    validate_socket_path(&cfg.socket_path)?;
    validate_runtime_base(&cfg.runtime_base)?;

    let mut manager = LogindManager::new();
    for seat in &cfg.seats {
        manager
            .add_seat(seat)
            .map_err(|e| format!("invalid seat '{seat}': {e}"))?;
    }

    if check_only {
        println!(
            "elysian-logind config ok: socket={} runtime_base={} seats={}",
            cfg.socket_path.display(),
            cfg.runtime_base.display(),
            cfg.seats.join(",")
        );
        return Ok(());
    }

    let listener = bind_hardened_socket(&cfg.socket_path)?;
    let service = Arc::new(Mutex::new(LogindService::new(manager, cfg.runtime_base)));
    serve_listener(listener, service, cfg.max_accepts)
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(msg) => {
            eprintln!("elysian-logind: {msg}");
            ExitCode::FAILURE
        }
    }
}
