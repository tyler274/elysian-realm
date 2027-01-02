//! `elysian-dm` binary entrypoint (`DAB-3663`, Milestone M65.1).

#![forbid(unsafe_code)]
#![warn(missing_docs)]

use std::process::ExitCode;

fn main() -> ExitCode {
    println!("elysian-dm: scaffold ready");
    ExitCode::SUCCESS
}
