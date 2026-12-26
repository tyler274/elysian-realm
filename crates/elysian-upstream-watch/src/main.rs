//! Offline CLI for `elysian-upstream-watch`.

#![forbid(unsafe_code)]

use std::env;
use std::process::ExitCode;

use elysian_upstream_watch::{
    AdvisoryKind, AdvisoryMetadata, AtomicWatchState, CveRatchet, UpstreamFamily,
    classify_advisory, evaluate_ratchet_step, generate_skeleton,
};

fn run_self_test() -> Result<(), String> {
    let samples = [
        (
            UpstreamFamily::Linux,
            "CVE-2026-1001",
            "mm",
            AdvisoryKind::MemorySafety,
            true,
            true,
            "MEMORY_SAFETY_PREVENTED",
        ),
        (
            UpstreamFamily::Bcachefs,
            "BCACHEFS-2026-0001",
            "btree",
            AdvisoryKind::ConcurrencyRace,
            true,
            true,
            "LOGIC_OR_CONCURRENCY_RELEVANT",
        ),
        (
            UpstreamFamily::OpenZfs,
            "ZFS-2026-0001",
            "dmu",
            AdvisoryKind::PerfImprovement,
            true,
            true,
            "PERF_OPTIMIZATION_CANDIDATE",
        ),
        (
            UpstreamFamily::FreeBsd,
            "FreeBSD-SA-26:01",
            "capsicum",
            AdvisoryKind::LogicDefect,
            true,
            true,
            "LOGIC_OR_CONCURRENCY_RELEVANT",
        ),
        (
            UpstreamFamily::OpenBsd,
            "OpenBSD-2026-0001",
            "pinsyscalls",
            AdvisoryKind::OutOfScope,
            true,
            true,
            "NOT_APPLICABLE",
        ),
        (
            UpstreamFamily::Ecosystem,
            "RUSTSEC-2026-0001",
            "linker",
            AdvisoryKind::MemorySafety,
            true,
            true,
            "MEMORY_SAFETY_PREVENTED",
        ),
    ];

    let counters = AtomicWatchState::new();
    for (family, id, subsystem, kind, present, forbid_unsafe, expected) in samples {
        let adv = AdvisoryMetadata {
            family,
            advisory_id: id.to_string(),
            subsystem: subsystem.to_string(),
            kind,
            summary: format!("Clean-room metadata smoke record for {family:?} {subsystem}."),
            copied_source_lines: 0,
            subsystem_present: present,
            rust_forbid_unsafe: forbid_unsafe,
        };
        let class = classify_advisory(&adv);
        if class.as_str() != expected {
            return Err(format!(
                "classification mismatch for {id}: got {}, expected {expected}",
                class.as_str()
            ));
        }
        let skeleton = generate_skeleton(&adv)
            .map_err(|err| format!("skeleton generation failed for {id}: {err:?}"))?;
        if !skeleton.issue_markdown.contains("<UNTRUSTED_ADVISORY") {
            return Err(format!("missing taint fence for {id}"));
        }
        counters.record(class);
    }

    let snap = counters.snapshot();
    if snap.ingested_total != 6 {
        return Err(format!(
            "expected 6 ingested advisories, got {}",
            snap.ingested_total
        ));
    }

    let prev = CveRatchet {
        open_unclassified: 0,
        open_logic_or_concurrency: 2,
        verified_regressions: 0,
        memory_safety_prevented_total: 2,
    };
    let next = CveRatchet {
        open_unclassified: 0,
        open_logic_or_concurrency: 2,
        verified_regressions: 1,
        memory_safety_prevented_total: 2,
    };
    evaluate_ratchet_step(&prev, &next)
        .map_err(|err| format!("ratchet self-test failed: {err:?}"))?;

    println!(
        "self-test OK: families=6 ingested={} prevented={} logic={} perf={} na={}",
        snap.ingested_total,
        snap.memory_safety_prevented,
        snap.logic_or_concurrency,
        snap.perf_candidate,
        snap.not_applicable
    );
    Ok(())
}

fn parse_bool(raw: &str) -> Result<bool, String> {
    match raw {
        "true" | "1" => Ok(true),
        "false" | "0" => Ok(false),
        _ => Err(format!("invalid boolean: {raw}")),
    }
}

fn run() -> Result<(), String> {
    let args: Vec<String> = env::args().collect();
    match args.get(1).map(String::as_str) {
        Some("self-test") => run_self_test(),
        Some("classify") if args.len() == 6 => {
            let family = UpstreamFamily::parse(&args[2]).map_err(|e| format!("{e:?}"))?;
            let kind = AdvisoryKind::parse(&args[3]).map_err(|e| format!("{e:?}"))?;
            let present = parse_bool(&args[4])?;
            let forbid_unsafe = parse_bool(&args[5])?;
            let adv = AdvisoryMetadata {
                family,
                advisory_id: "CLI-CHECK".to_string(),
                subsystem: "cli".to_string(),
                kind,
                summary: "CLI classification probe.".to_string(),
                copied_source_lines: 0,
                subsystem_present: present,
                rust_forbid_unsafe: forbid_unsafe,
            };
            println!("{}", classify_advisory(&adv).as_str());
            Ok(())
        }
        Some("scaffold") if args.len() == 7 => {
            let family = UpstreamFamily::parse(&args[2]).map_err(|e| format!("{e:?}"))?;
            let kind = AdvisoryKind::parse(&args[5]).map_err(|e| format!("{e:?}"))?;
            let adv = AdvisoryMetadata {
                family,
                advisory_id: args[3].clone(),
                subsystem: args[4].clone(),
                kind,
                summary: args[6].clone(),
                copied_source_lines: 0,
                subsystem_present: true,
                rust_forbid_unsafe: true,
            };
            let skel = generate_skeleton(&adv).map_err(|e| format!("{e:?}"))?;
            print!("{}", skel.issue_markdown);
            Ok(())
        }
        _ => Err(
            "usage: elysian-upstream-watch self-test | classify <family> <kind> <present> <forbid_unsafe> | scaffold <family> <id> <subsystem> <kind> <summary>"
                .to_string(),
        ),
    }
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(msg) => {
            eprintln!("error: {msg}");
            ExitCode::FAILURE
        }
    }
}
