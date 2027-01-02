//! Pure-safe CLI entrypoint for `elysian-journald`.

#![forbid(unsafe_code)]

use std::env;
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::Duration;

use elysian_journald::storage::{
    DEFAULT_MAX_SEGMENT_BYTES, DEFAULT_SOCKET_TIMEOUT, DaemonConfig, JournalDaemonHandle,
    MAX_SEGMENT_BYTES_LIMIT, validate_socket_path,
};
use elysian_journald::{MAX_JOURNAL_BYTES, MAX_JOURNAL_ENTRIES, MAX_ROTATED_SEGMENTS};

const DEFAULT_JOURNAL_SOCKET: &str = "/run/systemd/journal/socket";
const DEFAULT_SYSLOG_SOCKET: &str = "/run/systemd/journal/dev-log";
const DEFAULT_QUERY_SOCKET: &str = "/run/systemd/journal/query.sock";
const DEFAULT_STORAGE_DIR: &str = "/var/log/journal/elysian";

fn print_help() {
    println!(
        "elysian-journald - pure-safe structured journal daemon\n\
         \n\
         Usage: elysian-journald [OPTIONS]\n\
         \n\
         Options:\n\
         \x20 --journal-socket PATH     Native journal datagram socket ({DEFAULT_JOURNAL_SOCKET})\n\
         \x20 --syslog-socket PATH      RFC 3164 syslog datagram socket ({DEFAULT_SYSLOG_SOCKET})\n\
         \x20 --query-socket PATH       Query IPC stream socket ({DEFAULT_QUERY_SOCKET})\n\
         \x20 --storage-dir PATH        Append-only segment directory ({DEFAULT_STORAGE_DIR})\n\
         \x20 --max-entries N           Active ring entry limit (default: {MAX_JOURNAL_ENTRIES})\n\
         \x20 --max-bytes N             Total retained payload byte limit (default: {MAX_JOURNAL_BYTES})\n\
         \x20 --max-segments N          Rotated segment retention limit (default: {MAX_ROTATED_SEGMENTS})\n\
         \x20 --max-segment-bytes N     Per-segment rotation size (default: {DEFAULT_MAX_SEGMENT_BYTES})\n\
         \x20 --timeout-ms N            Query client I/O timeout in ms (default: {})\n\
         \x20 --run-for-ms N            Stop cleanly after N milliseconds (optional)\n\
         \x20 --check-config            Validate arguments without binding sockets\n\
         \x20 -h, --help                Show this help text",
        DEFAULT_SOCKET_TIMEOUT.as_millis()
    );
}

fn next_arg(args: &mut impl Iterator<Item = String>, flag: &str) -> Result<String, String> {
    args.next()
        .ok_or_else(|| format!("missing value for {flag}"))
}

fn parse_u64_arg(args: &mut impl Iterator<Item = String>, flag: &str) -> Result<u64, String> {
    let raw = next_arg(args, flag)?;
    raw.parse::<u64>()
        .map_err(|_| format!("invalid integer for {flag}: {raw}"))
}

fn parse_usize_arg(args: &mut impl Iterator<Item = String>, flag: &str) -> Result<usize, String> {
    let raw = next_arg(args, flag)?;
    raw.parse::<usize>()
        .map_err(|_| format!("invalid integer for {flag}: {raw}"))
}

struct CliArgs {
    config: DaemonConfig,
    check_config: bool,
    run_for_ms: Option<u64>,
    show_help: bool,
}

fn parse_args() -> Result<CliArgs, String> {
    let mut config = DaemonConfig {
        journal_socket: Some(PathBuf::from(DEFAULT_JOURNAL_SOCKET)),
        syslog_socket: Some(PathBuf::from(DEFAULT_SYSLOG_SOCKET)),
        query_socket: Some(PathBuf::from(DEFAULT_QUERY_SOCKET)),
        storage_dir: Some(PathBuf::from(DEFAULT_STORAGE_DIR)),
        ..DaemonConfig::default()
    };
    let mut check_config = false;
    let mut run_for_ms = None;
    let mut show_help = false;

    let mut args = env::args().skip(1);
    while let Some(flag) = args.next() {
        match flag.as_str() {
            "-h" | "--help" => show_help = true,
            "--check-config" => check_config = true,
            "--journal-socket" => {
                config.journal_socket = Some(PathBuf::from(next_arg(&mut args, &flag)?));
            }
            "--syslog-socket" => {
                config.syslog_socket = Some(PathBuf::from(next_arg(&mut args, &flag)?));
            }
            "--query-socket" => {
                config.query_socket = Some(PathBuf::from(next_arg(&mut args, &flag)?));
            }
            "--storage-dir" => {
                config.storage_dir = Some(PathBuf::from(next_arg(&mut args, &flag)?));
            }
            "--max-entries" => config.max_entries = parse_usize_arg(&mut args, &flag)?,
            "--max-bytes" => config.max_bytes = parse_usize_arg(&mut args, &flag)?,
            "--max-segments" => config.max_segments = parse_usize_arg(&mut args, &flag)?,
            "--max-segment-bytes" => config.max_segment_bytes = parse_u64_arg(&mut args, &flag)?,
            "--timeout-ms" => {
                let ms = parse_u64_arg(&mut args, &flag)?;
                if ms == 0 {
                    return Err("--timeout-ms must be > 0".to_string());
                }
                config.io_timeout = Duration::from_millis(ms);
            }
            "--run-for-ms" => run_for_ms = Some(parse_u64_arg(&mut args, &flag)?),
            other => return Err(format!("unknown argument: {other}")),
        }
    }

    if !show_help {
        for path in [
            config.journal_socket.as_deref(),
            config.syslog_socket.as_deref(),
            config.query_socket.as_deref(),
        ]
        .into_iter()
        .flatten()
        {
            validate_socket_path(path).map_err(|e| e.to_string())?;
        }
    }

    Ok(CliArgs {
        config,
        check_config,
        run_for_ms,
        show_help,
    })
}

fn main() -> ExitCode {
    let parsed = match parse_args() {
        Ok(p) => p,
        Err(msg) => {
            eprintln!("elysian-journald: {msg}");
            return ExitCode::from(2);
        }
    };
    if parsed.show_help {
        print_help();
        return ExitCode::SUCCESS;
    }
    if parsed.check_config {
        if let Err(err) = elysian_journald::JournalRing::new(
            parsed.config.max_entries,
            parsed.config.max_bytes,
            parsed.config.max_segments,
        ) {
            eprintln!("elysian-journald: {err}");
            return ExitCode::from(2);
        }
        if parsed.config.max_segment_bytes == 0
            || parsed.config.max_segment_bytes > MAX_SEGMENT_BYTES_LIMIT
        {
            eprintln!("elysian-journald: max_segment_bytes out of bounds");
            return ExitCode::from(2);
        }
        println!("elysian-journald: configuration valid");
        return ExitCode::SUCCESS;
    }

    let handle = match JournalDaemonHandle::spawn(parsed.config) {
        Ok(h) => h,
        Err(err) => {
            eprintln!("elysian-journald: failed to start: {err}");
            return ExitCode::FAILURE;
        }
    };
    if let Some(ms) = parsed.run_for_ms {
        std::thread::sleep(Duration::from_millis(ms));
    } else {
        loop {
            std::thread::sleep(Duration::from_secs(60));
        }
    }
    let stats = handle.join();
    println!(
        "elysian-journald: stopped (native={}, syslog={}, rejected={}, queries={}, active={}, next_seq={})",
        stats.native_ingested,
        stats.syslog_ingested,
        stats.rejected_datagrams,
        stats.queries_served,
        stats.active_entries,
        stats.next_seq
    );
    ExitCode::SUCCESS
}
