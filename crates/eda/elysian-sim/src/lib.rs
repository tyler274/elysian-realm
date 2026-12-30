//! Clean-room (`MIT OR Apache-2.0`) dual-engine pure-Rust HDL timing and
//! levelized compiled simulator (`elysian-sim`).
//!
//! Combines IEEE 4-state logic (`0`/`1`/`X`/`Z`), a delta-cycle event-driven
//! timing engine with SDF `min`/`typ`/`max` annotations, a Verilator-class
//! topologically levelized compiled engine with race-free two-phase flip-flops,
//! bounded VCD / clean-room binary (`ELYFST01`) trace writers, and a lock-free
//! absorbing cancellation latch.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod cancel;
pub mod compiled_sim;
pub mod error;
pub mod event_sim;
pub mod logic;
pub mod netlist;
pub mod oracle;
pub mod sdf;
pub mod trace;

#[cfg(kani)]
mod kani_proofs;

pub use cancel::{CANCEL_BIT, MAX_PROGRESS_TICKS, SimCancelLatch};
pub use compiled_sim::{CompiledSim, verify_dual_engine_equivalence};
pub use error::{Result, SimError};
pub use event_sim::{EventSim, EventSimConfig};
pub use logic::{
    ALL_LOGIC4, Logic4, and4, buf4, mux2_4, nand4, nor4, not4, or4, resolve4, xnor4, xor4,
};
pub use netlist::{ClockEdge, Dff, Gate, GateKind, Netlist, SignalDesc, SignalId, SignalKind};
pub use oracle::{ExternalOracle, ExternalOracleResult, probe_oracle};
pub use sdf::{SdfAnnotationMap, SdfDelay, TimingCorner, parse_sdf_delays};
pub use trace::{
    FST_MAGIC, FST_VERSION, FstSummary, TraceFormat, TraceLimits, TraceWriter, decode_fst_summary,
    is_safe_trace_id, within_trace_byte_cap,
};

/// Builds a small deterministic 1-bit registered toggle + combinational XOR/AND
/// demo circuit used by the CLI `self-test` and equivalence tests.
pub fn build_demo_circuit() -> Result<(Netlist, SignalId, SignalId, SignalId, SignalId)> {
    let mut nl = Netlist::new();
    let clk = nl.add_signal("clk", SignalKind::Input, Logic4::Zero)?;
    let rst = nl.add_signal("rst", SignalKind::Input, Logic4::One)?;
    let a = nl.add_signal("a", SignalKind::Input, Logic4::Zero)?;
    let q = nl.add_signal("q", SignalKind::Output, Logic4::Zero)?;
    let d_next = nl.add_signal("d_next", SignalKind::Wire, Logic4::Zero)?;
    let y = nl.add_signal("y", SignalKind::Output, Logic4::Zero)?;
    nl.add_gate("u_xor", GateKind::Xor(q, a), d_next)?;
    nl.add_gate("u_and", GateKind::And(q, a), y)?;
    nl.add_dff(Dff {
        name: "u_ff".to_owned(),
        clk,
        edge: ClockEdge::PosEdge,
        d: d_next,
        rst: Some(rst),
        rst_value: Logic4::Zero,
        q,
    })?;
    Ok((nl, clk, rst, a, q))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dual_engine_equivalence_on_demo_circuit() {
        let (nl, clk, rst, a, _q) = build_demo_circuit().expect("demo circuit");
        let cycles = vec![
            vec![(clk, Logic4::Zero), (rst, Logic4::One), (a, Logic4::One)],
            vec![(clk, Logic4::One), (rst, Logic4::One), (a, Logic4::One)],
            vec![(clk, Logic4::Zero), (rst, Logic4::Zero), (a, Logic4::One)],
            vec![(clk, Logic4::One), (rst, Logic4::Zero), (a, Logic4::One)],
            vec![(clk, Logic4::Zero), (rst, Logic4::Zero), (a, Logic4::Zero)],
            vec![(clk, Logic4::One), (rst, Logic4::Zero), (a, Logic4::Zero)],
            vec![(clk, Logic4::Zero), (rst, Logic4::Zero), (a, Logic4::One)],
            vec![(clk, Logic4::One), (rst, Logic4::Zero), (a, Logic4::One)],
        ];
        verify_dual_engine_equivalence(&nl, &cycles).expect("engines agree cycle-for-cycle");
    }

    #[test]
    fn demo_circuit_produces_valid_vcd_and_fst_with_sdf() {
        let (nl, clk, rst, a, q) = build_demo_circuit().expect("demo circuit");
        let sdf = parse_sdf_delays(
            "(DELAY u_xor (10:20:35))\n(DELAY u_and (8:15:28))\n(DELAY u_ff (15:30:50))\n",
        )
        .expect("sdf parse");
        let mut tw = TraceWriter::new(TraceLimits::default());
        for (i, s) in nl.signals().iter().enumerate() {
            tw.register_signal(SignalId(i as u32), &s.name, s.initial)
                .unwrap();
        }
        let mut sim = EventSim::new(
            &nl,
            &sdf,
            EventSimConfig {
                corner: TimingCorner::Max,
                ..Default::default()
            },
        );
        sim.schedule(100, rst, Logic4::Zero, false).unwrap();
        sim.schedule(100, a, Logic4::One, false).unwrap();
        sim.schedule(200, clk, Logic4::One, false).unwrap();
        sim.run_until_idle(Some(&mut tw), None).unwrap();
        assert_eq!(sim.get(q).unwrap(), Logic4::One);
        assert!(tw.sample_count() > 0);
        let vcd = tw.encode(TraceFormat::Vcd).unwrap();
        assert!(
            core::str::from_utf8(&vcd)
                .unwrap()
                .contains("$enddefinitions")
        );
        let fst = tw.encode(TraceFormat::Fst).unwrap();
        let sum = decode_fst_summary(&fst, TraceLimits::default()).unwrap();
        assert_eq!(sum.sample_count, tw.sample_count());
    }
}
