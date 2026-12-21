#![forbid(unsafe_code)]

use std::process::ExitCode;

fn main() -> ExitCode {
    elysian_realm::cli::run_ctr_from_env()
}
