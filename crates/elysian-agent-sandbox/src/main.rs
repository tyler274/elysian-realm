//! CLI entrypoint for `elysian-agent-sandbox`.

#![forbid(unsafe_code)]

use std::env;
use std::process::ExitCode;

use elysian_agent_sandbox::cli::{build_plan, parse_args};

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    let cmd = match parse_args(&args) {
        Ok(c) => c,
        Err(err) => {
            eprintln!("error: {err}");
            return ExitCode::from(2);
        }
    };
    let plan = match build_plan(&cmd) {
        Ok(p) => p,
        Err(err) => {
            eprintln!("error: {err}");
            return ExitCode::from(2);
        }
    };
    println!("action={}", plan.action);
    for step in &plan.argv_steps {
        println!("argv={}", step.join(" "));
    }
    if let Some(hook) = &plan.acp_hook {
        println!("acp_hook={hook}");
    }
    if let Some(ssh) = &plan.zed_ssh_config {
        print!("{ssh}");
    }
    ExitCode::SUCCESS
}
