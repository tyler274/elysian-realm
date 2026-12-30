//! Pure-safe CLI entrypoint for `elysian-eda-lsp` (`DAB-3500`, M25).

#![forbid(unsafe_code)]

use std::env;
use std::process::ExitCode;

use elysian_eda_lsp::{
    AtomicLspQueryLatch, MAX_CACHE_ENTRIES, MAX_FORMAT_BYTES, MAX_FORMAT_LINES, MIN_CDC_SYNC_STAGES,
};

fn main() -> ExitCode {
    match env::args().nth(1).as_deref() {
        Some("--help" | "-h") => {
            println!("Usage: elysian-eda-lsp [--info | --version | --help]");
            ExitCode::SUCCESS
        }
        Some("--version" | "-V") => {
            println!("elysian-eda-lsp {}", env!("CARGO_PKG_VERSION"));
            ExitCode::SUCCESS
        }
        Some("--info") | None => {
            let latch = AtomicLspQueryLatch::new();
            let snap = latch.load();
            println!(
                "elysian-eda-lsp ok max_cache_entries={MAX_CACHE_ENTRIES} max_format_bytes={MAX_FORMAT_BYTES} max_format_lines={MAX_FORMAT_LINES} min_cdc_sync_stages={MIN_CDC_SYNC_STAGES} initial_epoch={}",
                snap.epoch
            );
            ExitCode::SUCCESS
        }
        Some(other) => {
            eprintln!("elysian-eda-lsp: unknown argument: {other}");
            ExitCode::from(2)
        }
    }
}
