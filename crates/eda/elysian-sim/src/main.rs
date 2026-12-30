//! CLI entrypoint for `elysian-sim`.

#![forbid(unsafe_code)]

use std::process::ExitCode;

use elysian_sim::{
    EventSim, EventSimConfig, Logic4, SignalId, SimError, TimingCorner, TraceFormat, TraceLimits,
    TraceWriter, build_demo_circuit, decode_fst_summary, parse_sdf_delays,
    verify_dual_engine_equivalence,
};

fn run_self_test() -> elysian_sim::Result<()> {
    let (nl, clk, rst, a, q) = build_demo_circuit()?;
    let cycles = vec![
        vec![(clk, Logic4::Zero), (rst, Logic4::One), (a, Logic4::One)],
        vec![(clk, Logic4::One), (rst, Logic4::One), (a, Logic4::One)],
        vec![(clk, Logic4::Zero), (rst, Logic4::Zero), (a, Logic4::One)],
        vec![(clk, Logic4::One), (rst, Logic4::Zero), (a, Logic4::One)],
        vec![(clk, Logic4::Zero), (rst, Logic4::Zero), (a, Logic4::One)],
        vec![(clk, Logic4::One), (rst, Logic4::Zero), (a, Logic4::One)],
    ];
    verify_dual_engine_equivalence(&nl, &cycles)?;
    let sdf = parse_sdf_delays("(DELAY u_xor (10:20:30))\n(DELAY u_ff (15:25:40))\n")?;
    let mut tw = TraceWriter::new(TraceLimits::default());
    for (i, s) in nl.signals().iter().enumerate() {
        tw.register_signal(SignalId(i as u32), &s.name, s.initial)?;
    }
    let mut sim = EventSim::new(&nl, &sdf, EventSimConfig::default());
    sim.schedule(100, rst, Logic4::Zero, false)?;
    sim.schedule(100, a, Logic4::One, false)?;
    sim.schedule(200, clk, Logic4::One, false)?;
    let processed = sim.run_until_idle(Some(&mut tw), None)?;
    if sim.get(q)? != Logic4::One {
        return Err(SimError::EquivalenceMismatch {
            cycle: 1,
            signal: q.0,
        });
    }
    let fst = tw.encode(TraceFormat::Fst)?;
    let sum = decode_fst_summary(&fst, TraceLimits::default())?;
    println!(
        "OK: elysian-sim self-test passed (events={processed}, fst_signals={}, fst_samples={}, last_ps={})",
        sum.signal_count, sum.sample_count, sum.last_time_ps
    );
    Ok(())
}

fn run_demo(args: &[String]) -> elysian_sim::Result<()> {
    let mut corner = TimingCorner::Typ;
    let mut format = TraceFormat::Vcd;
    let mut max_bytes = 64 * 1024usize;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--corner" => {
                let v = args
                    .get(i + 1)
                    .ok_or(SimError::InvalidArgument("missing --corner value"))?;
                corner = match v.as_str() {
                    "min" => TimingCorner::Min,
                    "typ" => TimingCorner::Typ,
                    "max" => TimingCorner::Max,
                    _ => return Err(SimError::InvalidArgument("unknown --corner value")),
                };
                i += 2;
            }
            "--format" => {
                let v = args
                    .get(i + 1)
                    .ok_or(SimError::InvalidArgument("missing --format value"))?;
                format = match v.as_str() {
                    "vcd" => TraceFormat::Vcd,
                    "fst" => TraceFormat::Fst,
                    _ => return Err(SimError::InvalidArgument("unknown --format value")),
                };
                i += 2;
            }
            "--max-bytes" => {
                let v = args
                    .get(i + 1)
                    .ok_or(SimError::InvalidArgument("missing --max-bytes value"))?;
                max_bytes = v
                    .parse::<usize>()
                    .map_err(|_| SimError::InvalidArgument("invalid --max-bytes integer"))?;
                i += 2;
            }
            _ => return Err(SimError::InvalidArgument("unknown flag")),
        }
    }

    let (nl, clk, rst, a, _q) = build_demo_circuit()?;
    let sdf = parse_sdf_delays(
        "(DELAY u_xor (10:20:35))\n(DELAY u_and (8:15:28))\n(DELAY u_ff (15:30:50))\n",
    )?;
    let limits = TraceLimits {
        max_signals: 64,
        max_samples: 1024,
        max_bytes,
    };
    let mut tw = TraceWriter::new(limits);
    for (idx, s) in nl.signals().iter().enumerate() {
        tw.register_signal(SignalId(idx as u32), &s.name, s.initial)?;
    }
    let mut sim = EventSim::new(
        &nl,
        &sdf,
        EventSimConfig {
            corner,
            ..Default::default()
        },
    );
    sim.schedule(100, rst, Logic4::Zero, false)?;
    sim.schedule(100, a, Logic4::One, false)?;
    sim.schedule(200, clk, Logic4::One, false)?;
    sim.schedule(400, clk, Logic4::Zero, false)?;
    sim.schedule(600, clk, Logic4::One, false)?;
    sim.run_until_idle(Some(&mut tw), None)?;
    let encoded = tw.encode(format)?;
    match format {
        TraceFormat::Vcd => {
            let text = core::str::from_utf8(&encoded)
                .map_err(|_| SimError::CorruptTrace("non-utf8 vcd"))?;
            print!("{text}");
        }
        TraceFormat::Fst => {
            let sum = decode_fst_summary(&encoded, limits)?;
            println!(
                "ELYFST01 bytes={} signals={} samples={} last_ps={}",
                encoded.len(),
                sum.signal_count,
                sum.sample_count,
                sum.last_time_ps
            );
        }
    }
    Ok(())
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let res = match args.first().map(String::as_str) {
        Some("self-test") if args.len() == 1 => run_self_test(),
        Some("demo") => run_demo(&args[1..]),
        _ => Err(SimError::InvalidArgument(
            "usage: elysian-sim {self-test | demo [--corner min|typ|max] [--format vcd|fst] [--max-bytes N]}",
        )),
    };
    match res {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("error: {err}");
            ExitCode::FAILURE
        }
    }
}
