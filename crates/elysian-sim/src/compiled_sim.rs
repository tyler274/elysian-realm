//! Verilator-class levelized compiled evaluation engine and equivalence checker.

use crate::error::{Result, SimError};
use crate::event_sim::{EventSim, EventSimConfig};
use crate::logic::Logic4;
use crate::netlist::{ClockEdge, Netlist, SignalId, SignalKind};
use crate::sdf::SdfAnnotationMap;

/// Levelized cycle-accurate simulator with race-free two-phase flip-flop commits.
pub struct CompiledSim<'a> {
    netlist: &'a Netlist,
    topo_order: Vec<usize>,
    values: Vec<Logic4>,
    prev_values: Vec<Logic4>,
}

impl<'a> CompiledSim<'a> {
    /// Levelizes `netlist` (rejecting combinational loops) and initializes state.
    pub fn new(netlist: &'a Netlist) -> Result<Self> {
        let topo_order = netlist.levelize()?;
        let values: Vec<Logic4> = netlist.signals().iter().map(|s| s.initial).collect();
        let prev_values = values.clone();
        Ok(Self {
            netlist,
            topo_order,
            values,
            prev_values,
        })
    }

    /// Drives a primary input signal value before calling [`Self::eval_comb`] or [`Self::step_cycle`].
    pub fn set(&mut self, sig: SignalId, value: Logic4) -> Result<()> {
        self.netlist.check_signal(sig)?;
        self.values[sig.0 as usize] = value;
        Ok(())
    }

    /// Reads the current 4-state value of `sig`.
    pub fn get(&self, sig: SignalId) -> Result<Logic4> {
        self.netlist.check_signal(sig)?;
        Ok(self.values[sig.0 as usize])
    }

    /// Evaluates all combinational gates in strict topological order.
    pub fn eval_comb(&mut self) {
        for &g_idx in &self.topo_order {
            let g = &self.netlist.gates()[g_idx];
            self.values[g.output.0 as usize] = g.kind.eval(&self.values);
        }
    }

    /// Executes one race-free cycle:
    /// 1. Settle combinational logic.
    /// 2. Sample all flip-flops triggered by edges vs `prev_values`.
    /// 3. Commit all sampled Q outputs simultaneously.
    /// 4. Re-settle combinational fanout of Q outputs.
    pub fn step_cycle(&mut self) {
        self.eval_comb();

        let updates: Vec<(SignalId, Logic4)> = self
            .netlist
            .dffs()
            .iter()
            .filter_map(|dff| {
                let prev_clk = self.prev_values[dff.clk.0 as usize];
                let cur_clk = self.values[dff.clk.0 as usize];
                let triggered = matches!(
                    (dff.edge, prev_clk, cur_clk),
                    (ClockEdge::PosEdge, Logic4::Zero, Logic4::One)
                        | (ClockEdge::NegEdge, Logic4::One, Logic4::Zero)
                );
                if !triggered {
                    return None;
                }
                let next_q = match dff.rst {
                    Some(r) if self.values[r.0 as usize] == Logic4::One => dff.rst_value,
                    _ => self.values[dff.d.0 as usize],
                };
                Some((dff.q, next_q))
            })
            .collect();

        for (q_sig, next_q) in updates {
            self.values[q_sig.0 as usize] = next_q;
        }
        self.eval_comb();
        self.prev_values.copy_from_slice(&self.values);
    }
}

/// Runs identical input stimulus vectors through both `EventSim` (zero-delay, delta-settled)
/// and `CompiledSim`, asserting cycle-for-cycle equality on all [`SignalKind::Output`] signals.
pub fn verify_dual_engine_equivalence(
    netlist: &Netlist,
    cycles: &[Vec<(SignalId, Logic4)>],
) -> Result<()> {
    let sdf = SdfAnnotationMap::new();
    let mut compiled = CompiledSim::new(netlist)?;
    let mut ev = EventSim::new(netlist, &sdf, EventSimConfig::default());
    let outputs: Vec<SignalId> = netlist
        .signals()
        .iter()
        .enumerate()
        .filter_map(|(i, s)| (s.kind == SignalKind::Output).then_some(SignalId(i as u32)))
        .collect();

    for (cycle_idx, stimuli) in cycles.iter().enumerate() {
        let base_t = (cycle_idx as u64).saturating_mul(1_000);
        for &(sig, val) in stimuli {
            compiled.set(sig, val)?;
            ev.schedule(base_t, sig, val, false)?;
        }
        compiled.step_cycle();
        ev.run_until_idle(None, None)?;

        for &out in &outputs {
            let cv = compiled.get(out)?;
            let evv = ev.get(out)?;
            if cv != evv {
                return Err(SimError::EquivalenceMismatch {
                    cycle: cycle_idx,
                    signal: out.0,
                });
            }
        }
    }
    Ok(())
}
