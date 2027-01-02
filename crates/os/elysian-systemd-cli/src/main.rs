//! Clean-room pure-safe multicall CLI entrypoint (`DAB-3463`, `M55.2`).

#![forbid(unsafe_code)]

use std::env;
use std::io::{self, Write};
use std::path::Path;
use std::process::ExitCode;

use elysian_systemd_cli::{CliTool, IpcConfig, SystemState, dispatch_with_ipc};

const EXIT_USAGE: u8 = 2;

const TOOL_NAMES: &[&str] = &[
    "systemctl",
    "journalctl",
    "systemd-run",
    "udevadm",
    "loginctl",
    "hostnamectl",
    "timedatectl",
    "resolvectl",
    "systemd-tmpfiles",
    "systemd-sysusers",
    "systemd-analyze",
    "systemd-notify",
];

fn basename(arg0: &str) -> &str {
    Path::new(arg0)
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or(arg0)
}

fn print_usage() {
    println!(
        "Usage: elysian-systemd-cli <tool> [--offline] [args...] | --list-tools | --version | --help"
    );
    println!("Multicall aliases: {}", TOOL_NAMES.join(", "));
}

fn resolve_invocation(args: &[String]) -> Result<Option<(CliTool, &[String])>, String> {
    let Some(arg0) = args.first() else {
        return Err("missing argv[0]".to_string());
    };
    let name0 = basename(arg0);
    if let Some(tool) = CliTool::from_name(name0) {
        return Ok(Some((tool, &args[1..])));
    }
    let Some(first) = args.get(1) else {
        print_usage();
        return Ok(None);
    };
    match first.as_str() {
        "--help" | "-h" => {
            print_usage();
            Ok(None)
        }
        "--version" | "-V" => {
            println!("elysian-systemd-cli {}", env!("CARGO_PKG_VERSION"));
            Ok(None)
        }
        "--list-tools" => {
            for tool in TOOL_NAMES {
                println!("{tool}");
            }
            Ok(None)
        }
        other => {
            let tool = CliTool::from_name(other)
                .ok_or_else(|| format!("unknown systemd CLI tool: {other}"))?;
            Ok(Some((tool, &args[2..])))
        }
    }
}

fn main() -> ExitCode {
    let raw_args: Vec<String> = env::args().collect();
    let Some((tool, tool_args)) = (match resolve_invocation(&raw_args) {
        Ok(val) => val,
        Err(msg) => {
            eprintln!("elysian-systemd-cli: {msg}");
            return ExitCode::from(EXIT_USAGE);
        }
    }) else {
        return ExitCode::SUCCESS;
    };

    let hostname = env::var("ELYSIAN_HOSTNAME").unwrap_or_else(|_| "elysia".to_string());
    let mut state = SystemState::new(&hostname);
    let cfg = IpcConfig::from_env();
    let refs: Vec<&str> = tool_args.iter().map(String::as_str).collect();
    let output = dispatch_with_ipc(tool, &refs, &mut state, &cfg);
    if !output.stdout.is_empty() {
        let _ = io::stdout().write_all(output.stdout.as_bytes());
    }
    if !output.stderr.is_empty() {
        let _ = io::stderr().write_all(output.stderr.as_bytes());
    }
    let code = u8::try_from(output.exit_code).unwrap_or(1);
    ExitCode::from(code)
}
