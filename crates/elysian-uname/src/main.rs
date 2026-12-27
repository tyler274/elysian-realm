//! Clean-room pure-safe `uname` CLI binary reporting `ElyOS` on Elysia kernels.

#![forbid(unsafe_code)]

use elysian_uname::{HELP_TEXT, ParseOutcome, UtsInfo, VERSION_TEXT, format_uname, parse_args};
use std::process::ExitCode;

#[cfg(any(target_os = "linux", target_os = "android"))]
fn read_uts() -> UtsInfo {
    let u = rustix::system::uname();
    UtsInfo::sanitized(
        &u.sysname().to_string_lossy(),
        &u.nodename().to_string_lossy(),
        &u.release().to_string_lossy(),
        &u.version().to_string_lossy(),
        &u.machine().to_string_lossy(),
    )
}

#[cfg(not(any(target_os = "linux", target_os = "android")))]
fn read_uts() -> UtsInfo {
    UtsInfo::sanitized(
        std::env::consts::OS,
        "unknown",
        "unknown",
        "unknown",
        std::env::consts::ARCH,
    )
}

fn main() -> ExitCode {
    let owned: Vec<String> = std::env::args().skip(1).collect();
    let refs: Vec<&str> = owned.iter().map(String::as_str).collect();
    match parse_args(refs) {
        Ok(ParseOutcome::Help) => {
            println!("{HELP_TEXT}");
            ExitCode::SUCCESS
        }
        Ok(ParseOutcome::Version) => {
            println!("{VERSION_TEXT}");
            ExitCode::SUCCESS
        }
        Ok(ParseOutcome::Print(flags)) => {
            let info = read_uts();
            println!("{}", format_uname(&info, flags));
            ExitCode::SUCCESS
        }
        Err(err) => {
            eprintln!("{err}");
            eprintln!("Try 'uname --help' for more information.");
            ExitCode::FAILURE
        }
    }
}
