//! Pure-safe CLI entrypoint for `elysian-synth` (`DAB-3500`, M25).

#![forbid(unsafe_code)]

use std::env;
use std::process::ExitCode;

use elysian_synth::aig::{AigLit, MAX_AIG_NODES, MAX_REWRITE_FANIN, MAX_SYNTH_JOBS};

fn main() -> ExitCode {
    match env::args().nth(1).as_deref() {
        Some("--help" | "-h") => {
            println!("Usage: elysian-synth [--info | --version | --help]");
            ExitCode::SUCCESS
        }
        Some("--version" | "-V") => {
            println!("elysian-synth {}", env!("CARGO_PKG_VERSION"));
            ExitCode::SUCCESS
        }
        Some("--info") | None => {
            let const_ok = !AigLit::CONST0.is_compl() && AigLit::CONST1.is_compl();
            println!(
                "elysian-synth ok max_aig_nodes={MAX_AIG_NODES} max_rewrite_fanin={MAX_REWRITE_FANIN} max_jobs={MAX_SYNTH_JOBS} const_literals={const_ok}"
            );
            ExitCode::SUCCESS
        }
        Some(other) => {
            eprintln!("elysian-synth: unknown argument: {other}");
            ExitCode::from(2)
        }
    }
}
