//! `elysian-greeter` binary entrypoint (`DAB-3664`, Milestone M65.2).

#![forbid(unsafe_code)]
#![warn(missing_docs)]

use std::process::ExitCode;

fn main() -> ExitCode {
    println!("elysian-greeter: scaffold ready");
    ExitCode::SUCCESS
}
