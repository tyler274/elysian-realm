//! `elynix-mcp` stdio JSON-RPC 2.0 MCP server entrypoint.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

use elynix_mcp::server::{McpServer, ServerConfig};
use std::env;
use std::io;
use std::path::PathBuf;
use std::process::ExitCode;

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
    if args.iter().any(|a| a == "--help" || a == "-h") {
        println!(
            "usage: elynix-mcp [--workspace DIR] [--cas-dir DIR] [--ra-cow-target DIR] [--cas-wrapper BIN] [--lsp-bin BIN] [--lsp-arg ARG]... [--allow-write]"
        );
        return ExitCode::SUCCESS;
    }

    let workspace_root = flag_value(&args, "--workspace")
        .map(PathBuf::from)
        .or_else(|| env::current_dir().ok())
        .unwrap_or_else(|| PathBuf::from("."));
    let cas_dir = flag_value(&args, "--cas-dir")
        .map(PathBuf::from)
        .or_else(|| env::var("ELYX_CAS_DIR").ok().map(PathBuf::from))
        .unwrap_or_else(|| workspace_root.join(".elynix-cas"));
    let ra_cow_target = flag_value(&args, "--ra-cow-target")
        .map(PathBuf::from)
        .unwrap_or_else(|| workspace_root.join("target/ra-cow"));
    let cas_wrapper_bin =
        flag_value(&args, "--cas-wrapper").unwrap_or_else(|| "elynix-cargo-cas".into());
    let lsp_bin = flag_value(&args, "--lsp-bin").unwrap_or_else(|| "rust-analyzer".into());
    let allow_write = args.iter().any(|a| a == "--allow-write");

    let mut lsp_args = Vec::new();
    let mut i = 0;
    while i < args.len() {
        if args[i] == "--lsp-arg" {
            if let Some(v) = args.get(i + 1) {
                lsp_args.push(v.clone());
            }
            i += 2;
            continue;
        }
        i += 1;
    }

    let mut server = McpServer::new(ServerConfig {
        workspace_root,
        cas_dir,
        ra_cow_target,
        cas_wrapper_bin,
        lsp_bin,
        lsp_args,
        allow_write,
    });

    let stdin = io::stdin();
    let stdout = io::stdout();
    let mut reader = stdin.lock();
    let mut writer = stdout.lock();
    if let Err(err) = server.run_stdio(&mut reader, &mut writer) {
        eprintln!("elynix-mcp failed: {err}");
        return ExitCode::FAILURE;
    }
    ExitCode::SUCCESS
}
