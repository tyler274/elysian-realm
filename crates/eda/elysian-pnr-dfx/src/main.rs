//! Pure-safe CLI entrypoint for `elysian-pnr-dfx` (`DAB-3500`, M26).

#![forbid(unsafe_code)]

use std::env;
use std::process::ExitCode;

use elysian_pnr_dfx::{DEFAULT_FRAME_ALIGN, MAX_FRAME_WORDS, MAX_GRID_DIM, MAX_PARTITIONS};

fn main() -> ExitCode {
    match env::args().nth(1).as_deref() {
        Some("--help" | "-h") => {
            println!("Usage: elysian-pnr-dfx [--info | --version | --help]");
            ExitCode::SUCCESS
        }
        Some("--version" | "-V") => {
            println!("elysian-pnr-dfx {}", env!("CARGO_PKG_VERSION"));
            ExitCode::SUCCESS
        }
        Some("--info") | None => {
            println!(
                "elysian-pnr-dfx ok frame_align={DEFAULT_FRAME_ALIGN} max_frame_words={MAX_FRAME_WORDS} max_grid_dim={MAX_GRID_DIM} max_partitions={MAX_PARTITIONS}"
            );
            ExitCode::SUCCESS
        }
        Some(other) => {
            eprintln!("elysian-pnr-dfx: unknown argument: {other}");
            ExitCode::from(2)
        }
    }
}
