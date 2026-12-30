//! CLI probe binary evaluating a Nix expression to canonical JSON.

use std::env;
use std::io::{self, Read};
use std::process::ExitCode;

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    let expr = if args.len() == 2 && args[0] == "--expr" {
        args[1].clone()
    } else if args.is_empty() {
        let mut buf = String::new();
        if let Err(err) = io::stdin().read_to_string(&mut buf) {
            eprintln!("failed to read stdin: {err}");
            return ExitCode::FAILURE;
        }
        buf
    } else {
        eprintln!("usage: eval_probe [--expr <nix-expr>]");
        return ExitCode::FAILURE;
    };

    match elynix_eval::eval_to_json(&expr) {
        Ok(json) => {
            println!("{json}");
            ExitCode::SUCCESS
        }
        Err(err) => {
            eprintln!("{err}");
            ExitCode::FAILURE
        }
    }
}
