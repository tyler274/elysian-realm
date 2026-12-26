//! CLI entry point for `elysian-proof-referee`.

#![forbid(unsafe_code)]

use std::env;
use std::fs;
use std::process::ExitCode;

use elysian_proof_referee::{
    RefereeError, build_proof_atlas, json_escape, parse_ndjson, probe_external_kernels,
    probes_to_json, verify_submission,
};

fn usage() -> &'static str {
    "usage: elysian-proof-referee <check|atlas|probe-kernels|self-test> [args]"
}

fn read_file(path: &str) -> Result<String, String> {
    fs::read_to_string(path).map_err(|e| format!("failed to read '{path}': {e}"))
}

fn run_check(args: &[String]) -> Result<(), String> {
    let mut challenge_path: Option<&str> = None;
    let mut solution_path: Option<&str> = None;
    let mut targets: Vec<String> = Vec::new();
    let mut as_json = false;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--challenge" => {
                i += 1;
                challenge_path = args.get(i).map(String::as_str);
            }
            "--solution" => {
                i += 1;
                solution_path = args.get(i).map(String::as_str);
            }
            "--theorem" => {
                i += 1;
                if let Some(t) = args.get(i) {
                    targets.push(t.clone());
                } else {
                    return Err("missing argument after --theorem".to_string());
                }
            }
            "--json" => as_json = true,
            other => return Err(format!("unknown flag '{other}'")),
        }
        i += 1;
    }

    let ch_p = challenge_path.ok_or("missing --challenge <path>")?;
    let sol_p = solution_path.ok_or("missing --solution <path>")?;

    let ch = parse_ndjson(&read_file(ch_p)?).map_err(|e| format!("challenge parse error: {e}"))?;
    let sol = parse_ndjson(&read_file(sol_p)?).map_err(|e| format!("solution parse error: {e}"))?;

    match verify_submission(&ch, &sol, &targets) {
        Ok(verdict) => {
            if as_json {
                let mut thms = String::new();
                for (k, t) in verdict.verified_theorems.iter().enumerate() {
                    if k > 0 {
                        thms.push(',');
                    }
                    thms.push_str(&json_escape(t));
                }
                let mut axs = String::new();
                for (k, a) in verdict.axioms_used.iter().enumerate() {
                    if k > 0 {
                        axs.push(',');
                    }
                    axs.push_str(&json_escape(a));
                }
                println!(
                    "{{\"ok\":true,\"verified_theorems\":[{thms}],\"axioms_used\":[{axs}],\"atlas\":{}}}",
                    verdict.atlas.to_json()
                );
            } else {
                println!(
                    "PASS: verified {} theorem(s), axioms used: {:?}",
                    verdict.verified_theorems.len(),
                    verdict.axioms_used
                );
            }
            Ok(())
        }
        Err(err) => {
            if as_json {
                println!(
                    "{{\"ok\":false,\"error\":{}}}",
                    json_escape(&err.to_string())
                );
                Err(String::new())
            } else {
                Err(err.to_string())
            }
        }
    }
}

fn run_atlas(args: &[String]) -> Result<(), String> {
    let mut input_path: Option<&str> = None;
    let mut format = "json";
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--input" => {
                i += 1;
                input_path = args.get(i).map(String::as_str);
            }
            "--format" => {
                i += 1;
                format = args
                    .get(i)
                    .map(String::as_str)
                    .ok_or("missing argument after --format")?;
            }
            other => return Err(format!("unknown flag '{other}'")),
        }
        i += 1;
    }
    let path = input_path.ok_or("missing --input <path>")?;
    let artifact = parse_ndjson(&read_file(path)?).map_err(|e| e.to_string())?;
    let atlas = build_proof_atlas(&artifact);
    match format {
        "json" => println!("{}", atlas.to_json()),
        "md" => print!("{}", atlas.to_markdown()),
        "dot" => print!("{}", atlas.to_dot()),
        other => {
            return Err(format!(
                "unknown atlas format '{other}' (expected json|md|dot)"
            ));
        }
    }
    Ok(())
}

fn sample_meta() -> &'static str {
    "{\"meta\":{\"format\":{\"version\":\"3.1.0\"},\"lean\":{\"version\":\"4.35.0\"}}}\n"
}

fn run_self_test() -> Result<(), String> {
    // Positive fixture: Prop -> Prop with renamed universe param & binder.
    let challenge = format!(
        "{}\
{{\"in\":1,\"str\":{{\"pre\":0,\"str\":\"target_thm\"}}}}\n\
{{\"in\":2,\"str\":{{\"pre\":0,\"str\":\"u\"}}}}\n\
{{\"in\":3,\"str\":{{\"pre\":0,\"str\":\"P\"}}}}\n\
{{\"il\":1,\"param\":2}}\n\
{{\"ie\":1,\"sort\":0}}\n\
{{\"ie\":2,\"bvar\":0}}\n\
{{\"ie\":3,\"forallE\":{{\"name\":3,\"type\":1,\"body\":2}}}}\n\
{{\"thm\":{{\"name\":1,\"levelParams\":[2],\"type\":3}}}}\n",
        sample_meta()
    );
    let valid_solution = format!(
        "{}\
{{\"in\":1,\"str\":{{\"pre\":0,\"str\":\"target_thm\"}}}}\n\
{{\"in\":2,\"str\":{{\"pre\":0,\"str\":\"v\"}}}}\n\
{{\"in\":3,\"str\":{{\"pre\":0,\"str\":\"Q\"}}}}\n\
{{\"in\":4,\"str\":{{\"pre\":0,\"str\":\"propext\"}}}}\n\
{{\"in\":5,\"str\":{{\"pre\":0,\"str\":\"helper_lemma\"}}}}\n\
{{\"il\":1,\"param\":2}}\n\
{{\"ie\":1,\"sort\":0}}\n\
{{\"ie\":2,\"bvar\":0}}\n\
{{\"ie\":3,\"forallE\":{{\"name\":3,\"type\":1,\"body\":2}}}}\n\
{{\"ie\":4,\"const\":{{\"name\":4,\"us\":[]}}}}\n\
{{\"ie\":5,\"const\":{{\"name\":5,\"us\":[]}}}}\n\
{{\"axiom\":{{\"name\":4,\"levelParams\":[],\"type\":1}}}}\n\
{{\"thm\":{{\"name\":5,\"levelParams\":[],\"type\":1,\"value\":4}}}}\n\
{{\"thm\":{{\"name\":1,\"levelParams\":[2],\"type\":3,\"value\":5}}}}\n",
        sample_meta()
    );

    let ch = parse_ndjson(&challenge).map_err(|e| e.to_string())?;
    let sol = parse_ndjson(&valid_solution).map_err(|e| e.to_string())?;
    verify_submission(&ch, &sol, &[]).map_err(|e| format!("positive gate failed: {e}"))?;

    // (a) Mutated / weakened statement.
    let mutated = format!(
        "{}\
{{\"in\":1,\"str\":{{\"pre\":0,\"str\":\"target_thm\"}}}}\n\
{{\"in\":2,\"str\":{{\"pre\":0,\"str\":\"u\"}}}}\n\
{{\"il\":1,\"param\":2}}\n\
{{\"ie\":1,\"sort\":0}}\n\
{{\"thm\":{{\"name\":1,\"levelParams\":[2],\"type\":1,\"value\":1}}}}\n",
        sample_meta()
    );
    let m_art = parse_ndjson(&mutated).map_err(|e| e.to_string())?;
    let mut_ok = matches!(
        verify_submission(&ch, &m_art, &[]),
        Err(RefereeError::StatementMismatch { .. })
    );

    // (b) Unpermitted custom axiom.
    let custom_ax = valid_solution.replace("\"propext\"", "\"evilCustomAxiom\"");
    let c_art = parse_ndjson(&custom_ax).map_err(|e| e.to_string())?;
    let custom_ok = matches!(
        verify_submission(&ch, &c_art, &[]),
        Err(RefereeError::ForbiddenAxiom { axiom, .. }) if axiom == "evilCustomAxiom"
    );

    // (c) sorryAx.
    let sorry_ax = valid_solution.replace("\"propext\"", "\"sorryAx\"");
    let s_art = parse_ndjson(&sorry_ax).map_err(|e| e.to_string())?;
    let sorry_ok = matches!(
        verify_submission(&ch, &s_art, &[]),
        Err(RefereeError::ForbiddenAxiom { axiom, .. }) if axiom == "sorryAx"
    );

    // (d) Cyclic declaration dependency.
    let cyclic = format!(
        "{}\
{{\"in\":1,\"str\":{{\"pre\":0,\"str\":\"target_thm\"}}}}\n\
{{\"in\":2,\"str\":{{\"pre\":0,\"str\":\"u\"}}}}\n\
{{\"in\":3,\"str\":{{\"pre\":0,\"str\":\"P\"}}}}\n\
{{\"in\":4,\"str\":{{\"pre\":0,\"str\":\"loop_b\"}}}}\n\
{{\"ie\":1,\"sort\":0}}\n\
{{\"ie\":2,\"bvar\":0}}\n\
{{\"ie\":3,\"forallE\":{{\"name\":3,\"type\":1,\"body\":2}}}}\n\
{{\"ie\":4,\"const\":{{\"name\":4,\"us\":[]}}}}\n\
{{\"ie\":5,\"const\":{{\"name\":1,\"us\":[]}}}}\n\
{{\"thm\":{{\"name\":1,\"levelParams\":[2],\"type\":3,\"value\":4}}}}\n\
{{\"thm\":{{\"name\":4,\"levelParams\":[],\"type\":1,\"value\":5}}}}\n",
        sample_meta()
    );
    let cyc_art = parse_ndjson(&cyclic).map_err(|e| e.to_string())?;
    let cycle_ok = matches!(
        verify_submission(&ch, &cyc_art, &[]),
        Err(RefereeError::CycleDetected(_))
    );

    let all_ok = mut_ok && custom_ok && sorry_ok && cycle_ok;
    println!(
        "{{\"all_ok\":{all_ok},\"positive_accepted\":true,\"mutated_statement_rejected\":{mut_ok},\"custom_axiom_rejected\":{custom_ok},\"sorry_ax_rejected\":{sorry_ok},\"cycle_rejected\":{cycle_ok}}}"
    );
    if all_ok {
        Ok(())
    } else {
        Err("one or more negative mutation gates failed".to_string())
    }
}

fn main() -> ExitCode {
    let args: Vec<String> = env::args().collect();
    if args.len() < 2 {
        eprintln!("{}", usage());
        return ExitCode::FAILURE;
    }

    let res = match args[1].as_str() {
        "check" => run_check(&args[2..]),
        "atlas" => run_atlas(&args[2..]),
        "probe-kernels" => {
            if args.get(2).map(String::as_str) == Some("--json") {
                println!("{}", probes_to_json(&probe_external_kernels()));
            } else {
                for p in probe_external_kernels() {
                    println!(
                        "{}: {} ({})",
                        p.name,
                        p.note,
                        p.version.as_deref().unwrap_or("n/a")
                    );
                }
            }
            Ok(())
        }
        "self-test" => run_self_test(),
        _ => Err(usage().to_string()),
    };

    match res {
        Ok(()) => ExitCode::SUCCESS,
        Err(msg) => {
            if !msg.is_empty() {
                eprintln!("error: {msg}");
            }
            ExitCode::FAILURE
        }
    }
}
