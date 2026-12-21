//! CLI frontend for `elysian-stage4-bench`.

use elysian_stage4_bench::{
    SCHEMA_VERSION, synthetic_offline_report, write_json, write_markdown_tables,
};

fn usage() -> &'static str {
    "usage: elysian-stage4-bench <plan|emit-json|emit-markdown|self-test> [--seed N]"
}

fn parse_seed(args: &[String]) -> Result<u64, String> {
    let mut seed = 28_666u64;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--seed" => {
                let next = args
                    .get(i + 1)
                    .ok_or_else(|| "missing value for --seed".to_string())?;
                seed = next
                    .parse::<u64>()
                    .map_err(|_| format!("invalid --seed value: {next}"))?;
                i += 2;
            }
            other => return Err(format!("unknown argument: {other}")),
        }
    }
    Ok(seed)
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let Some(cmd) = args.first().map(String::as_str) else {
        eprintln!("{}", usage());
        std::process::exit(1);
    };
    let seed = match parse_seed(&args[1..]) {
        Ok(s) => s,
        Err(err) => {
            eprintln!("error: {err}\n{}", usage());
            std::process::exit(1);
        }
    };

    let report = synthetic_offline_report(seed);
    match cmd {
        "plan" => {
            println!(
                "{{\"schema_version\": \"{SCHEMA_VERSION}\", \"evidence_kind\": \"synthetic-offline\", \"hardware_blocked\": true, \"domains\": [\"zen5-pmu-ibs\", \"allocators\", \"linkers\", \"nvme-zfs-storage\", \"rt-latency-histograms\", \"mitigation-matrix\"]}}"
            );
        }
        "emit-json" => {
            let mut buf = String::new();
            write_json(&report, &mut buf).expect("in-memory formatting cannot fail");
            print!("{buf}");
        }
        "emit-markdown" => {
            let mut buf = String::new();
            write_markdown_tables(&report, &mut buf).expect("in-memory formatting cannot fail");
            print!("{buf}");
        }
        "self-test" => {
            let mut a = String::new();
            let mut b = String::new();
            write_json(&report, &mut a).expect("json format");
            write_json(&synthetic_offline_report(seed), &mut b).expect("json format");
            assert_eq!(a, b, "non-deterministic JSON output");
            assert!(
                report.all_budgets_ok(),
                "synthetic baseline breached budget"
            );
            println!(
                "{{\"ok\": true, \"schema_version\": \"{SCHEMA_VERSION}\", \"deterministic\": true}}"
            );
        }
        _ => {
            eprintln!("unknown command: {cmd}\n{}", usage());
            std::process::exit(1);
        }
    }
}
