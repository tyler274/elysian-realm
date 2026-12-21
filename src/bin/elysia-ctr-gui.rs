#![forbid(unsafe_code)]

use std::process::ExitCode;

fn main() -> ExitCode {
    elysian_realm::ctr_gui::run_gui_from_env()
}
