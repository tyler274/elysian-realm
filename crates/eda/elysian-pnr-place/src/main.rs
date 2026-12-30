//! Pure-safe CLI entrypoint for `elysian-pnr-place` (`DAB-3500`, M26).

#![forbid(unsafe_code)]

use std::env;
use std::process::ExitCode;

use elysian_pnr_place::{MAX_CELLS, MAX_GRID_DIM, MAX_NETS, MAX_REGIONS};

fn main() -> ExitCode {
    match env::args().nth(1).as_deref() {
        Some("--help" | "-h") => {
            println!("Usage: elysian-pnr-place [--info | --version | --help]");
            ExitCode::SUCCESS
        }
        Some("--version" | "-V") => {
            println!("elysian-pnr-place {}", env!("CARGO_PKG_VERSION"));
            ExitCode::SUCCESS
        }
        Some("--info") | None => {
            println!(
                "elysian-pnr-place ok max_grid_dim={MAX_GRID_DIM} max_cells={MAX_CELLS} max_nets={MAX_NETS} max_regions={MAX_REGIONS}"
            );
            ExitCode::SUCCESS
        }
        Some(other) => {
            eprintln!("elysian-pnr-place: unknown argument: {other}");
            ExitCode::from(2)
        }
    }
}
