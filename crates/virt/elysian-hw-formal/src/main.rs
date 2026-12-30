//! CLI entry point for `elysian-hw-formal`.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

use elysian_hw_formal::{
    AtomicVerificationLatch, BmcConfig, BmcResult, Circuit, LecKind, LecResult, PdrConfig,
    PdrResult, SolverConfig, TransitionSystem, VerificationOutcome, check_combinational_lec,
    export_lean4_obligation, export_verus_obligation, run_bmc, run_pdr, verify_counterexample,
    verify_inductive_invariant,
};
use std::process::ExitCode;

fn build_counter_ts() -> TransitionSystem {
    let mut c = Circuit::new(3);
    let s0 = c.var(0).expect("s0");
    let s1 = c.var(1).expect("s1");
    let en = c.var(2).expect("en");
    let n0 = c.xor(s0, en).expect("n0");
    let carry = c.and(s0, en).expect("carry");
    let n1 = c.xor(s1, carry).expect("n1");
    let both = c.and(s0, s1).expect("both");
    let prop = c.not(both).expect("prop");
    TransitionSystem {
        num_state: 2,
        num_inputs: 1,
        circuit: c,
        init: vec![false, false],
        next_state: vec![n0, n1],
        property: prop,
    }
}

fn build_mutex_ts() -> TransitionSystem {
    let mut c = Circuit::new(3);
    let s0 = c.var(0).expect("s0");
    let s1 = c.var(1).expect("s1");
    let tog = c.var(2).expect("tog");
    let ntog = c.not(tog).expect("ntog");
    let a = c.and(s0, ntog).expect("a");
    let b = c.and(s1, tog).expect("b");
    let n0 = c.or(a, b).expect("n0");
    let d = c.and(s1, ntog).expect("d");
    let e = c.and(s0, tog).expect("e");
    let n1 = c.or(d, e).expect("n1");
    let both = c.and(s0, s1).expect("both");
    let prop = c.not(both).expect("prop");
    TransitionSystem {
        num_state: 2,
        num_inputs: 1,
        circuit: c,
        init: vec![true, false],
        next_state: vec![n0, n1],
        property: prop,
    }
}

fn run_demorgan_lec() -> LecResult {
    let mut g = Circuit::new(2);
    let ga = g.var(0).expect("ga");
    let gb = g.var(1).expect("gb");
    let gand = g.and(ga, gb).expect("gand");
    let gout = g.not(gand).expect("gout");

    let mut r = Circuit::new(2);
    let ra = r.var(0).expect("ra");
    let rb = r.var(1).expect("rb");
    let nra = r.not(ra).expect("nra");
    let nrb = r.not(rb).expect("nrb");
    let rout = r.or(nra, nrb).expect("rout");

    check_combinational_lec(2, &g, gout, &r, rout, SolverConfig::default())
}

fn print_usage() {
    eprintln!("usage:");
    eprintln!("  elysian-hw-formal self-test");
    eprintln!("  elysian-hw-formal demo-bmc");
    eprintln!("  elysian-hw-formal demo-pdr");
    eprintln!("  elysian-hw-formal demo-lec");
    eprintln!("  elysian-hw-formal export-verus <name>");
    eprintln!("  elysian-hw-formal export-lean4 <name>");
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.is_empty() {
        print_usage();
        return ExitCode::from(2);
    }
    match args[0].as_str() {
        "self-test" if args.len() == 1 => {
            let cts = build_counter_ts();
            let bmc_ok = matches!(
                run_bmc(&cts, BmcConfig { max_depth: 5, ..BmcConfig::default() }),
                BmcResult::Counterexample { depth: 3, ref states, ref inputs }
                    if verify_counterexample(&cts, 3, states, inputs)
            );
            let mts = build_mutex_ts();
            let pdr_ok = matches!(
                run_pdr(&mts, PdrConfig::default()),
                PdrResult::ProvedInvariant { ref invariant, .. }
                    if verify_inductive_invariant(&mts, invariant, SolverConfig::default())
            );
            let lec_ok = matches!(
                run_demorgan_lec(),
                LecResult::Equivalent {
                    kind: LecKind::CombinationalMiter,
                    k: 0
                }
            );
            let latch = AtomicVerificationLatch::new();
            latch.record(VerificationOutcome::Proved);
            let latch_ok =
                latch.record(VerificationOutcome::Refuted) == VerificationOutcome::Refuted;
            if bmc_ok && pdr_ok && lec_ok && latch_ok {
                println!("self-test OK: bmc=true pdr=true lec=true latch=true");
                ExitCode::SUCCESS
            } else {
                eprintln!(
                    "self-test FAILED: bmc={bmc_ok} pdr={pdr_ok} lec={lec_ok} latch={latch_ok}"
                );
                ExitCode::FAILURE
            }
        }
        "demo-bmc" if args.len() == 1 => {
            let res = run_bmc(
                &build_counter_ts(),
                BmcConfig {
                    max_depth: 5,
                    ..BmcConfig::default()
                },
            );
            println!("{res:?}");
            ExitCode::SUCCESS
        }
        "demo-pdr" if args.len() == 1 => {
            let res = run_pdr(&build_mutex_ts(), PdrConfig::default());
            println!("{res:?}");
            ExitCode::SUCCESS
        }
        "demo-lec" if args.len() == 1 => {
            let res = run_demorgan_lec();
            println!("{res:?}");
            ExitCode::SUCCESS
        }
        "export-verus" if args.len() == 2 => {
            let PdrResult::ProvedInvariant { invariant, .. } =
                run_pdr(&build_mutex_ts(), PdrConfig::default())
            else {
                eprintln!("error: demo PDR did not converge");
                return ExitCode::FAILURE;
            };
            match export_verus_obligation(&args[1], &invariant, None) {
                Ok(text) => {
                    print!("{text}");
                    ExitCode::SUCCESS
                }
                Err(e) => {
                    eprintln!("error: {e:?}");
                    ExitCode::FAILURE
                }
            }
        }
        "export-lean4" if args.len() == 2 => {
            let PdrResult::ProvedInvariant { invariant, .. } =
                run_pdr(&build_mutex_ts(), PdrConfig::default())
            else {
                eprintln!("error: demo PDR did not converge");
                return ExitCode::FAILURE;
            };
            match export_lean4_obligation(&args[1], &invariant, Some(LecKind::CombinationalMiter)) {
                Ok(text) => {
                    print!("{text}");
                    ExitCode::SUCCESS
                }
                Err(e) => {
                    eprintln!("error: {e:?}");
                    ExitCode::FAILURE
                }
            }
        }
        _ => {
            print_usage();
            ExitCode::from(2)
        }
    }
}
