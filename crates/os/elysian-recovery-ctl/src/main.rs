//! CLI front-end for `elysian-recovery-ctl` (zero external dependencies).

#![forbid(unsafe_code)]

use elysian_recovery_ctl::{
    DisasterScenario, OperationMode, RepairAction, authorize_action, build_recovery_plan,
};
use std::env;
use std::process::ExitCode;

fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            c if c.is_control() => {}
            c => out.push(c),
        }
    }
    out
}

fn render_plan_json(plan: &elysian_recovery_ctl::RecoveryPlan) -> String {
    let mut out = String::new();
    out.push_str("{\n");
    out.push_str("  \"schema\": \"elysian-recovery-ctl/v1\",\n");
    out.push_str(&format!("  \"scenario\": \"{}\",\n", plan.scenario.slug()));
    out.push_str(&format!(
        "  \"forensic_first\": {},\n",
        plan.is_forensic_first()
    ));
    out.push_str("  \"steps\": [\n");
    for (idx, step) in plan.steps.iter().enumerate() {
        let args_json: Vec<String> = step
            .args
            .iter()
            .map(|a| format!("\"{}\"", json_escape(a)))
            .collect();
        let comma = if idx + 1 < plan.steps.len() { "," } else { "" };
        out.push_str(&format!(
            "    {{\"phase\":\"{}\",\"binary\":\"{}\",\"args\":[{}],\"mutating\":{},\"summary\":\"{}\"}}{comma}\n",
            step.phase,
            step.binary,
            args_json.join(","),
            step.mutating,
            json_escape(step.summary)
        ));
    }
    out.push_str("  ]\n");
    out.push('}');
    out
}

fn run_self_test() -> Result<(), String> {
    if authorize_action(
        OperationMode::ReadOnlyForensic,
        RepairAction::ImportForRepair {
            pool: "rpool",
            altroot: "/mnt",
        },
    )
    .is_ok()
    {
        return Err("read-only mode unexpectedly authorized ImportForRepair".to_string());
    }
    if authorize_action(
        OperationMode::Repair {
            confirm_mutating: true,
            confirm_protected: true,
            typed_pool_name: Some("rpool"),
        },
        RepairAction::DestroyPool { pool: "rpool" },
    )
    .is_ok()
    {
        return Err("DestroyPool unexpectedly authorized on protected rpool".to_string());
    }
    for scenario in [
        DisasterScenario::BrokenInitrd,
        DisasterScenario::FailedZfsRollback,
        DisasterScenario::LockedEncryptedPool,
        DisasterScenario::CorruptedEfiBls,
    ] {
        let p = build_recovery_plan(scenario, "rpool", "/mnt", OperationMode::ReadOnlyForensic);
        if !p.is_forensic_first() || p.steps.iter().any(|s| s.mutating) {
            return Err(format!("read-only plan violated for {}", scenario.slug()));
        }
    }
    Ok(())
}

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    let Some(cmd) = args.first().map(String::as_str) else {
        eprintln!(
            "usage: elysian-recovery-ctl <inspect|plan --scenario <slug>|self-test> [--pool <name>] [--altroot <path>] [--repair --confirm-mutating --confirm-protected --typed-pool <name>]"
        );
        return ExitCode::from(2);
    };

    if cmd == "self-test" {
        return match run_self_test() {
            Ok(()) => {
                println!("{{\"schema\":\"elysian-recovery-ctl/v1\",\"self_test\":\"ok\"}}");
                ExitCode::SUCCESS
            }
            Err(e) => {
                eprintln!(
                    "{{\"schema\":\"elysian-recovery-ctl/v1\",\"self_test\":\"fail\",\"error\":\"{}\"}}",
                    json_escape(&e)
                );
                ExitCode::FAILURE
            }
        };
    }

    let mut scenario = DisasterScenario::BrokenInitrd;
    let mut pool = "rpool".to_string();
    let mut altroot = "/mnt".to_string();
    let mut repair = false;
    let mut confirm_mutating = false;
    let mut confirm_protected = false;
    let mut typed_pool: Option<String> = None;

    let mut i = 1usize;
    while i < args.len() {
        match args[i].as_str() {
            "--scenario" => {
                i += 1;
                let Some(val) = args.get(i) else {
                    eprintln!("missing value for --scenario");
                    return ExitCode::from(2);
                };
                let Some(parsed) = DisasterScenario::parse(val) else {
                    eprintln!("unknown scenario: {val}");
                    return ExitCode::from(2);
                };
                scenario = parsed;
            }
            "--pool" => {
                i += 1;
                let Some(val) = args.get(i) else {
                    eprintln!("missing value for --pool");
                    return ExitCode::from(2);
                };
                pool = val.clone();
            }
            "--altroot" => {
                i += 1;
                let Some(val) = args.get(i) else {
                    eprintln!("missing value for --altroot");
                    return ExitCode::from(2);
                };
                altroot = val.clone();
            }
            "--repair" => repair = true,
            "--confirm-mutating" => confirm_mutating = true,
            "--confirm-protected" => confirm_protected = true,
            "--typed-pool" => {
                i += 1;
                let Some(val) = args.get(i) else {
                    eprintln!("missing value for --typed-pool");
                    return ExitCode::from(2);
                };
                typed_pool = Some(val.clone());
            }
            other => {
                eprintln!("unknown argument: {other}");
                return ExitCode::from(2);
            }
        }
        i += 1;
    }

    let mode = if cmd == "inspect" || !repair {
        OperationMode::ReadOnlyForensic
    } else {
        OperationMode::Repair {
            confirm_mutating,
            confirm_protected,
            typed_pool_name: typed_pool.as_deref(),
        }
    };

    let plan = build_recovery_plan(scenario, &pool, &altroot, mode);
    println!("{}", render_plan_json(&plan));
    ExitCode::SUCCESS
}
