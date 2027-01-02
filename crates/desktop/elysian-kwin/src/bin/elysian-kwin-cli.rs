//! `elysian-kwin-cli` binary entrypoint (`DAB-3669`, Milestone M66.4).

#![forbid(unsafe_code)]
#![warn(missing_docs)]

use std::process::ExitCode;

fn main() -> ExitCode {
    println!("elysian-kwin-cli: scaffold ready");
    ExitCode::SUCCESS
}
