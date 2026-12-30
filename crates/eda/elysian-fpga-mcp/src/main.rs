//! Pure-safe CLI entrypoint for `elysian-fpga-mcp` (`DAB-3500`, M27).

#![forbid(unsafe_code)]

use std::env;
use std::process::ExitCode;

use elysian_fpga_mcp::closure::{
    ClosureBudgets, MAX_CELL_BUDGET, MAX_CLOSURE_ITERS, MAX_RUNTIME_MS, clamp_budgets,
};

fn main() -> ExitCode {
    match env::args().nth(1).as_deref() {
        Some("--help" | "-h") => {
            println!("Usage: elysian-fpga-mcp [--info | --version | --help]");
            ExitCode::SUCCESS
        }
        Some("--version" | "-V") => {
            println!("elysian-fpga-mcp {}", env!("CARGO_PKG_VERSION"));
            ExitCode::SUCCESS
        }
        Some("--info") | None => {
            let b = clamp_budgets(ClosureBudgets::default());
            println!(
                "elysian-fpga-mcp ok max_iters={MAX_CLOSURE_ITERS} max_runtime_ms={MAX_RUNTIME_MS} max_cells={MAX_CELL_BUDGET} default_iters={}",
                b.max_iters
            );
            ExitCode::SUCCESS
        }
        Some(other) => {
            eprintln!("elysian-fpga-mcp: unknown argument: {other}");
            ExitCode::from(2)
        }
    }
}
