//! Pure-safe CLI entrypoint for `elysian-sta` (`DAB-3500`, M26).

#![forbid(unsafe_code)]

use std::env;
use std::process::ExitCode;

use elysian_sta::{
    MAX_CLOCK_PERIOD_PS, MAX_SDC_CONSTRAINTS, MAX_SDC_INPUT_BYTES, MAX_SDF_OUTPUT_BYTES,
};

fn main() -> ExitCode {
    match env::args().nth(1).as_deref() {
        Some("--help" | "-h") => {
            println!("Usage: elysian-sta [--info | --version | --help]");
            ExitCode::SUCCESS
        }
        Some("--version" | "-V") => {
            println!("elysian-sta {}", env!("CARGO_PKG_VERSION"));
            ExitCode::SUCCESS
        }
        Some("--info") | None => {
            println!(
                "elysian-sta ok max_clock_period_ps={MAX_CLOCK_PERIOD_PS} max_sdc_constraints={MAX_SDC_CONSTRAINTS} max_sdc_bytes={MAX_SDC_INPUT_BYTES} max_sdf_bytes={MAX_SDF_OUTPUT_BYTES}"
            );
            ExitCode::SUCCESS
        }
        Some(other) => {
            eprintln!("elysian-sta: unknown argument: {other}");
            ExitCode::from(2)
        }
    }
}
