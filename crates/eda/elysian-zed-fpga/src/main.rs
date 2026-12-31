//! Pure-safe CLI entrypoint for `elysian-zed-fpga` (`DAB-3500`, M25).

#![forbid(unsafe_code)]

use std::env;
use std::process::ExitCode;

use elysian_zed_fpga::{
    GRAMMAR_SPECS, MAX_CONFIG_BYTES, MAX_PATH_BYTES, MAX_PROJECT_FILES, detect_language,
};

fn main() -> ExitCode {
    match env::args().nth(1).as_deref() {
        Some("--help" | "-h") => {
            println!("Usage: elysian-zed-fpga [--info | --version | --help]");
            ExitCode::SUCCESS
        }
        Some("--version" | "-V") => {
            println!("elysian-zed-fpga {}", env!("CARGO_PKG_VERSION"));
            ExitCode::SUCCESS
        }
        Some("--info") | None => {
            let sv_ok = detect_language("top.sv").is_some();
            println!(
                "elysian-zed-fpga ok grammars={} max_config_bytes={MAX_CONFIG_BYTES} max_path_bytes={MAX_PATH_BYTES} max_project_files={MAX_PROJECT_FILES} sv_detect={sv_ok}",
                GRAMMAR_SPECS.len()
            );
            ExitCode::SUCCESS
        }
        Some(other) => {
            eprintln!("elysian-zed-fpga: unknown argument: {other}");
            ExitCode::from(2)
        }
    }
}
