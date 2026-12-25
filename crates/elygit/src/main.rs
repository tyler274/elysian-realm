// SPDX-FileCopyrightText: Copyright 2026 Tyler Port
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Thin binary entrypoint for `elygit`.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let cwd = std::env::current_dir().unwrap_or_else(|_| std::path::PathBuf::from("."));
    std::process::exit(elygit::cli::run_cli(&args, &cwd));
}
