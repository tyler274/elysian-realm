//! `elysian-kwin` binary entrypoint (`DAB-3669`, Milestone M66.4).

#![forbid(unsafe_code)]
#![warn(missing_docs)]

use std::process::ExitCode;

fn main() -> ExitCode {
    println!("elysian-kwin: scaffold ready");
    ExitCode::SUCCESS
}
