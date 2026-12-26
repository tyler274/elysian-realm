//! Unified simulation netlist, bounded builder, and topological DAG levelizer.

use std::collections::VecDeque;

use crate::error::{Result, SimError};
use crate::logic::{Logic4, and4, buf4, mux2_4, nand4, nor4, not4, or4, resolve4, xnor4, xor4};
use crate::sdf::is_safe_sdf_name;

/// Hard maximum number of signals in a single netlist.
pub const MAX_SIGNALS: usize = 65_536;
/// Hard maximum number of combinational gates in a single netlist.
pub const MAX_GATES: usize = 65_536;
/// Hard maximum number of sequential flip-flops in a single netlist.
pub const MAX_DFFS: usize = 16_384;

/// Compact signal handle indexing [`Netlist::signals`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SignalId(pub u32);

/// Direction metadata for a declared signal.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SignalKind {
    /// Primary input driven by testbench or stimulus.
    Input,
    /// Primary output observed during equivalence checking.
    Output,
    /// Internal wire driven by a gate or flip-flop.
    Wire,
}

/// Signal descriptor stored in [`Netlist`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignalDesc {
    /// Sanitized signal identifier.
    pub name: String,
    /// Signal role.
    pub kind: SignalKind,
    /// Initial 4-state value before simulation begins.
    pub initial: Logic4,
}

/// Combinational primitive gate operation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GateKind {
    /// Inverter (`!a`).
    Not(SignalId),
    /// Buffer (`buf(a)`).
    Buf(SignalId),
    /// 2-input AND (`a & b`).
    And(SignalId, SignalId),
    /// 2-input OR (`a | b`).
    Or(SignalId, SignalId),
    /// 2-input XOR (`a ^ b`).
    Xor(SignalId, SignalId),
    /// 2-input NAND (`!(a & b)`).
    Nand(SignalId, SignalId),
    /// 2-input NOR (`!(a | b)`).
    Nor(SignalId, SignalId),
    /// 2-input XNOR (`!(a ^ b)`).
    Xnor(SignalId, SignalId),
    /// 2-to-1 multiplexer (`sel ? b : a`).
    Mux2 {
        /// Select line.
        sel: SignalId,
        /// Input selected when `sel == 0`.
        a: SignalId,
        /// Input selected when `sel == 1`.
        b: SignalId,
    },
    /// Tri-state driver resolution across two source signals.
    Resolve(SignalId, SignalId),
}

impl GateKind {
    /// Evaluates this gate against `values`.
    pub fn eval(self, values: &[Logic4]) -> Logic4 {
        match self {
            Self::Not(a) => not4(values[a.0 as usize]),
            Self::Buf(a) => buf4(values[a.0 as usize]),
            Self::And(a, b) => and4(values[a.0 as usize], values[b.0 as usize]),
            Self::Or(a, b) => or4(values[a.0 as usize], values[b.0 as usize]),
            Self::Xor(a, b) => xor4(values[a.0 as usize], values[b.0 as usize]),
            Self::Nand(a, b) => nand4(values[a.0 as usize], values[b.0 as usize]),
            Self::Nor(a, b) => nor4(values[a.0 as usize], values[b.0 as usize]),
            Self::Xnor(a, b) => xnor4(values[a.0 as usize], values[b.0 as usize]),
            Self::Mux2 { sel, a, b } => mux2_4(
                values[sel.0 as usize],
                values[a.0 as usize],
                values[b.0 as usize],
            ),
            Self::Resolve(a, b) => resolve4(values[a.0 as usize], values[b.0 as usize]),
        }
    }

    /// Calls `f` for each input [`SignalId`] read by this gate.
    pub fn for_each_input(self, mut f: impl FnMut(SignalId)) {
        match self {
            Self::Not(a) | Self::Buf(a) => f(a),
            Self::And(a, b)
            | Self::Or(a, b)
            | Self::Xor(a, b)
            | Self::Nand(a, b)
            | Self::Nor(a, b)
            | Self::Xnor(a, b)
            | Self::Resolve(a, b) => {
                f(a);
                f(b);
            }
            Self::Mux2 { sel, a, b } => {
                f(sel);
                f(a);
                f(b);
            }
        }
    }
}

/// Combinational gate instance in [`Netlist`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Gate {
    /// Instance name used for SDF delay annotation lookup.
    pub name: String,
    /// Primitive operation.
    pub kind: GateKind,
    /// Driven output signal.
    pub output: SignalId,
}

/// Active clock edge for a sequential flip-flop.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ClockEdge {
    /// Rising edge (`0 -> 1`).
    PosEdge,
    /// Falling edge (`1 -> 0`).
    NegEdge,
}

/// Sequential D flip-flop with optional synchronous active-high reset.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Dff {
    /// Instance name used for SDF clock-to-Q annotation lookup.
    pub name: String,
    /// Clock signal.
    pub clk: SignalId,
    /// Active clock edge.
    pub edge: ClockEdge,
    /// Data input signal.
    pub d: SignalId,
    /// Optional synchronous active-high reset signal.
    pub rst: Option<SignalId>,
    /// Value loaded on reset assertion.
    pub rst_value: Logic4,
    /// Output Q signal.
    pub q: SignalId,
}

/// Validated netlist consumed by both `EventSim` and `CompiledSim`.
#[derive(Clone, Debug, Default)]
pub struct Netlist {
    signals: Vec<SignalDesc>,
    gates: Vec<Gate>,
    dffs: Vec<Dff>,
    fanout_gates: Vec<Vec<usize>>,
}

impl Netlist {
    /// Creates an empty netlist.
    pub fn new() -> Self {
        Self::default()
    }

    /// Declares a new signal, validating name hygiene and [`MAX_SIGNALS`].
    pub fn add_signal(
        &mut self,
        name: impl Into<String>,
        kind: SignalKind,
        initial: Logic4,
    ) -> Result<SignalId> {
        if self.signals.len() >= MAX_SIGNALS {
            return Err(SimError::NetlistLimitExceeded {
                resource: "signals",
                limit: MAX_SIGNALS,
            });
        }
        let name = name.into();
        if !is_safe_sdf_name(&name) {
            return Err(SimError::InvalidIdentifier);
        }
        let id = SignalId(self.signals.len() as u32);
        self.signals.push(SignalDesc {
            name,
            kind,
            initial,
        });
        self.fanout_gates.push(Vec::new());
        Ok(id)
    }

    /// Adds a combinational gate, validating signal bounds and [`MAX_GATES`].
    pub fn add_gate(
        &mut self,
        name: impl Into<String>,
        kind: GateKind,
        output: SignalId,
    ) -> Result<usize> {
        if self.gates.len() >= MAX_GATES {
            return Err(SimError::NetlistLimitExceeded {
                resource: "gates",
                limit: MAX_GATES,
            });
        }
        let name = name.into();
        if !is_safe_sdf_name(&name) {
            return Err(SimError::InvalidIdentifier);
        }
        self.check_signal(output)?;
        let mut invalid = None;
        kind.for_each_input(|inp| {
            if self.check_signal(inp).is_err() && invalid.is_none() {
                invalid = Some(inp);
            }
        });
        if let Some(bad) = invalid {
            return Err(SimError::UnknownSignal(bad.0));
        }
        let gate_idx = self.gates.len();
        kind.for_each_input(|inp| {
            self.fanout_gates[inp.0 as usize].push(gate_idx);
        });
        self.gates.push(Gate { name, kind, output });
        Ok(gate_idx)
    }

    /// Adds a sequential D flip-flop, validating signal bounds and [`MAX_DFFS`].
    pub fn add_dff(&mut self, dff: Dff) -> Result<usize> {
        if self.dffs.len() >= MAX_DFFS {
            return Err(SimError::NetlistLimitExceeded {
                resource: "dffs",
                limit: MAX_DFFS,
            });
        }
        if !is_safe_sdf_name(&dff.name) {
            return Err(SimError::InvalidIdentifier);
        }
        self.check_signal(dff.clk)?;
        self.check_signal(dff.d)?;
        self.check_signal(dff.q)?;
        if let Some(rst) = dff.rst {
            self.check_signal(rst)?;
        }
        let idx = self.dffs.len();
        self.dffs.push(dff);
        Ok(idx)
    }

    /// Validates that `id` is within bounds.
    #[inline]
    pub fn check_signal(&self, id: SignalId) -> Result<()> {
        if (id.0 as usize) < self.signals.len() {
            Ok(())
        } else {
            Err(SimError::UnknownSignal(id.0))
        }
    }

    /// Returns declared signals.
    pub fn signals(&self) -> &[SignalDesc] {
        &self.signals
    }

    /// Returns declared gates.
    pub fn gates(&self) -> &[Gate] {
        &self.gates
    }

    /// Returns declared flip-flops.
    pub fn dffs(&self) -> &[Dff] {
        &self.dffs
    }

    /// Returns gate indices driven by `sig`.
    pub fn fanout_of(&self, sig: SignalId) -> &[usize] {
        self.fanout_gates
            .get(sig.0 as usize)
            .map_or(&[], Vec::as_slice)
    }

    /// Computes a deterministic topological evaluation order for combinational
    /// gates, returning [`SimError::CombLoop`] if any combinational cycle exists.
    pub fn levelize(&self) -> Result<Vec<usize>> {
        let mut sig_driver: Vec<Option<usize>> = vec![None; self.signals.len()];
        for (idx, g) in self.gates.iter().enumerate() {
            sig_driver[g.output.0 as usize] = Some(idx);
        }

        let mut indegree = vec![0usize; self.gates.len()];
        let mut adj: Vec<Vec<usize>> = vec![Vec::new(); self.gates.len()];
        for (idx, g) in self.gates.iter().enumerate() {
            g.kind.for_each_input(|inp| {
                if let Some(src_gate) = sig_driver[inp.0 as usize] {
                    adj[src_gate].push(idx);
                    indegree[idx] += 1;
                }
            });
        }

        let mut ready = VecDeque::new();
        for (idx, &deg) in indegree.iter().enumerate() {
            if deg == 0 {
                ready.push_back(idx);
            }
        }

        let mut order = Vec::with_capacity(self.gates.len());
        while let Some(g) = ready.pop_front() {
            order.push(g);
            for &next in &adj[g] {
                indegree[next] -= 1;
                if indegree[next] == 0 {
                    ready.push_back(next);
                }
            }
        }

        if order.len() != self.gates.len() {
            let cyc = indegree.iter().position(|&d| d > 0).unwrap_or(0);
            return Err(SimError::CombLoop { gate_index: cyc });
        }
        Ok(order)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn levelize_detects_comb_loop() {
        let mut nl = Netlist::new();
        let a = nl.add_signal("a", SignalKind::Wire, Logic4::X).unwrap();
        let b = nl.add_signal("b", SignalKind::Wire, Logic4::X).unwrap();
        nl.add_gate("g0", GateKind::Not(a), b).unwrap();
        nl.add_gate("g1", GateKind::Not(b), a).unwrap();
        assert!(matches!(nl.levelize(), Err(SimError::CombLoop { .. })));
    }
}
