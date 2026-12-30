//! CLI entrypoint for unified `elysian-oracle` runner.

#![forbid(unsafe_code)]

use elysian_oracle::{CheckKind, REGISTRY, json_escape, results_to_json, run_all, run_named};
use std::env;
use std::process::ExitCode;

fn usage() {
    eprintln!(
        "usage: elysian-oracle <command>\n\
         commands:\n\
           list [--json]\n\
           run <oracle> [--json]\n\
           audit <milestone> [--json]\n\
           run-all [--json]"
    );
}

fn print_list(json: bool) {
    if json {
        let mut out = String::from("{\"schema_version\":1,\"items\":[");
        for (i, d) in REGISTRY.iter().enumerate() {
            if i > 0 {
                out.push(',');
            }
            out.push_str(&format!(
                "{{\"name\":\"{}\",\"kind\":\"{}\",\"crate\":\"{}\",\"summary\":\"{}\"}}",
                json_escape(d.name),
                d.kind.as_str(),
                json_escape(d.crate_name),
                json_escape(d.summary)
            ));
        }
        out.push_str("]}");
        println!("{out}");
    } else {
        for d in REGISTRY {
            println!(
                "{:16} {:7} {:28} {}",
                d.name,
                d.kind.as_str(),
                d.crate_name,
                d.summary
            );
        }
    }
}

fn print_results(results: &[elysian_oracle::CheckResult], json: bool) -> ExitCode {
    if json {
        println!("{}", results_to_json(results));
    } else {
        for r in results {
            println!(
                "{:4} {:16} {:7} checks={} {}",
                if r.passed { "PASS" } else { "FAIL" },
                r.name,
                r.kind.as_str(),
                r.checks,
                r.detail
            );
        }
    }
    if results.iter().all(|r| r.passed) {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    if args.is_empty() {
        usage();
        return ExitCode::FAILURE;
    }

    match args
        .iter()
        .map(String::as_str)
        .collect::<Vec<_>>()
        .as_slice()
    {
        ["-h" | "--help" | "help"] => {
            usage();
            ExitCode::SUCCESS
        }
        ["list"] => {
            print_list(false);
            ExitCode::SUCCESS
        }
        ["list", "--json"] => {
            print_list(true);
            ExitCode::SUCCESS
        }
        ["run-all"] => print_results(&run_all(), false),
        ["run-all", "--json"] => print_results(&run_all(), true),
        ["run", name] => match run_named(name, Some(CheckKind::Oracle)) {
            Ok(res) => print_results(&[res], false),
            Err(e) => {
                eprintln!("elysian-oracle error: {e}");
                ExitCode::FAILURE
            }
        },
        ["run", name, "--json"] => match run_named(name, Some(CheckKind::Oracle)) {
            Ok(res) => print_results(&[res], true),
            Err(e) => {
                eprintln!("elysian-oracle error: {e}");
                ExitCode::FAILURE
            }
        },
        ["audit", name] => match run_named(name, Some(CheckKind::Audit)) {
            Ok(res) => print_results(&[res], false),
            Err(e) => {
                eprintln!("elysian-oracle error: {e}");
                ExitCode::FAILURE
            }
        },
        ["audit", name, "--json"] => match run_named(name, Some(CheckKind::Audit)) {
            Ok(res) => print_results(&[res], true),
            Err(e) => {
                eprintln!("elysian-oracle error: {e}");
                ExitCode::FAILURE
            }
        },
        _ => {
            usage();
            ExitCode::FAILURE
        }
    }
}
