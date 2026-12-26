//! CLI entry point for `elysian-degraded-soak`.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

use elysian_degraded_soak::{FULL_PASS_BPS, check_soak_non_regression, run_degraded_soak_suite};
use std::process::ExitCode;

fn print_usage() {
    eprintln!("usage:");
    eprintln!("  elysian-degraded-soak self-test");
    eprintln!("  elysian-degraded-soak run");
    eprintln!("  elysian-degraded-soak check-baseline <b_pass> <c_pass> <b_bps> <c_bps>");
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.is_empty() {
        print_usage();
        return ExitCode::from(2);
    }
    match args[0].as_str() {
        "self-test" if args.len() == 1 => {
            let report = run_degraded_soak_suite();
            if report.passed == report.total && report.pass_bps == FULL_PASS_BPS {
                println!(
                    "self-test OK: scenarios={} passed={} pass_bps={}",
                    report.total, report.passed, report.pass_bps
                );
                ExitCode::SUCCESS
            } else {
                eprintln!(
                    "self-test FAILED: passed={}/{} pass_bps={}",
                    report.passed, report.total, report.pass_bps
                );
                ExitCode::FAILURE
            }
        }
        "run" if args.len() == 1 => {
            let report = run_degraded_soak_suite();
            println!("{{");
            println!("  \"total\": {},", report.total);
            println!("  \"passed\": {},", report.passed);
            println!("  \"pass_bps\": {},", report.pass_bps);
            println!("  \"scenarios\": [");
            for (idx, r) in report.results.iter().enumerate() {
                let comma = if idx + 1 < report.results.len() {
                    ","
                } else {
                    ""
                };
                println!(
                    "    {{\"id\": \"{}\", \"passed\": {}, \"checks\": {}, \"health\": \"{:?}\"}}{comma}",
                    r.kind.as_str(),
                    r.passed,
                    r.checks,
                    r.health
                );
            }
            println!("  ]");
            println!("}}");
            if report.passed == report.total {
                ExitCode::SUCCESS
            } else {
                ExitCode::FAILURE
            }
        }
        "check-baseline" if args.len() == 5 => {
            let p = |s: &str| s.parse::<u32>().ok();
            let (Some(bp), Some(cp), Some(bb), Some(cb)) =
                (p(&args[1]), p(&args[2]), p(&args[3]), p(&args[4]))
            else {
                eprintln!("error: baseline arguments must be unsigned integers");
                return ExitCode::from(2);
            };
            if check_soak_non_regression(bp, cp, bb, cb) {
                println!("OK: {cp}/{cb}bps >= {bp}/{bb}bps");
                ExitCode::SUCCESS
            } else {
                eprintln!("REGRESSION: {cp}/{cb}bps < {bp}/{bb}bps");
                ExitCode::FAILURE
            }
        }
        _ => {
            print_usage();
            ExitCode::from(2)
        }
    }
}
