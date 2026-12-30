//! Bounded non-recursive Boolean circuit DAG and transition system IR.

use crate::sat::{CnfFormula, Lit};

/// Maximum number of nodes permitted in a single [`Circuit`].
pub const MAX_EXPR_NODES: usize = 1024;

/// A node in a non-recursive Boolean circuit table.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BoolOp {
    /// Constant Boolean value.
    Const(bool),
    /// Reference to primary/state input variable index.
    Var(u32),
    /// Logical negation of node index.
    Not(u32),
    /// Logical conjunction of two earlier node indices.
    And(u32, u32),
    /// Logical disjunction of two earlier node indices.
    Or(u32, u32),
    /// Logical exclusive-OR of two earlier node indices.
    Xor(u32, u32),
}

/// Errors produced while building or encoding a [`Circuit`] or [`TransitionSystem`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CircuitError {
    /// Circuit node count exceeded [`MAX_EXPR_NODES`].
    TooManyNodes,
    /// Node reference was out of bounds or forward-referencing (violating DAG order).
    InvalidNodeRef,
    /// Variable reference exceeded declared input count.
    InvalidVarRef,
    /// CNF formula hit variable or clause limits during Tseitin encoding.
    EncodingLimit,
    /// Transition system dimensions did not match state/input counts.
    DimensionMismatch,
}

/// Non-recursive Boolean DAG guaranteeing cycle-freedom by construction
/// (every gate may only reference strictly earlier node indices).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Circuit {
    num_vars: usize,
    nodes: Vec<BoolOp>,
}

impl Circuit {
    /// Creates an empty circuit over `num_vars` Boolean variables.
    pub fn new(num_vars: usize) -> Self {
        Self {
            num_vars,
            nodes: Vec::new(),
        }
    }

    /// Returns the number of variables declared by this circuit.
    pub const fn num_vars(&self) -> usize {
        self.num_vars
    }

    /// Returns the slice of DAG nodes.
    pub fn nodes(&self) -> &[BoolOp] {
        &self.nodes
    }

    /// Appends a DAG node after validating variable and acyclic reference bounds.
    pub fn push(&mut self, op: BoolOp) -> Result<u32, CircuitError> {
        if self.nodes.len() >= MAX_EXPR_NODES {
            return Err(CircuitError::TooManyNodes);
        }
        let cur = self.nodes.len() as u32;
        match op {
            BoolOp::Const(_) => {}
            BoolOp::Var(v) => {
                if v as usize >= self.num_vars {
                    return Err(CircuitError::InvalidVarRef);
                }
            }
            BoolOp::Not(a) => {
                if a >= cur {
                    return Err(CircuitError::InvalidNodeRef);
                }
            }
            BoolOp::And(a, b) | BoolOp::Or(a, b) | BoolOp::Xor(a, b) => {
                if a >= cur || b >= cur {
                    return Err(CircuitError::InvalidNodeRef);
                }
            }
        }
        self.nodes.push(op);
        Ok(cur)
    }

    /// Convenience helper for `Const`.
    pub fn constant(&mut self, val: bool) -> Result<u32, CircuitError> {
        self.push(BoolOp::Const(val))
    }

    /// Convenience helper for `Var`.
    pub fn var(&mut self, v: u32) -> Result<u32, CircuitError> {
        self.push(BoolOp::Var(v))
    }

    /// Convenience helper for `Not`.
    pub fn not(&mut self, a: u32) -> Result<u32, CircuitError> {
        self.push(BoolOp::Not(a))
    }

    /// Convenience helper for `And`.
    pub fn and(&mut self, a: u32, b: u32) -> Result<u32, CircuitError> {
        self.push(BoolOp::And(a, b))
    }

    /// Convenience helper for `Or`.
    pub fn or(&mut self, a: u32, b: u32) -> Result<u32, CircuitError> {
        self.push(BoolOp::Or(a, b))
    }

    /// Convenience helper for `Xor`.
    pub fn xor(&mut self, a: u32, b: u32) -> Result<u32, CircuitError> {
        self.push(BoolOp::Xor(a, b))
    }

    /// Convenience helper for XNOR (`!(a ^ b)`).
    pub fn iff(&mut self, a: u32, b: u32) -> Result<u32, CircuitError> {
        let x = self.xor(a, b)?;
        self.not(x)
    }

    /// Evaluates every DAG node iteratively under `inputs` and returns the value of `output`.
    pub fn eval(&self, inputs: &[bool], output: u32) -> Result<bool, CircuitError> {
        if inputs.len() < self.num_vars {
            return Err(CircuitError::InvalidVarRef);
        }
        if output as usize >= self.nodes.len() {
            return Err(CircuitError::InvalidNodeRef);
        }
        let mut vals = vec![false; self.nodes.len()];
        for (i, &op) in self.nodes.iter().enumerate() {
            vals[i] = match op {
                BoolOp::Const(b) => b,
                BoolOp::Var(v) => inputs[v as usize],
                BoolOp::Not(a) => !vals[a as usize],
                BoolOp::And(a, b) => vals[a as usize] && vals[b as usize],
                BoolOp::Or(a, b) => vals[a as usize] || vals[b as usize],
                BoolOp::Xor(a, b) => vals[a as usize] ^ vals[b as usize],
            };
        }
        Ok(vals[output as usize])
    }

    /// Tseitin-encodes `self` into `cnf`, mapping circuit variable `i` to `var_map[i]`.
    /// Returns the literal representing node `output`.
    pub fn encode_tseitin(
        &self,
        cnf: &mut CnfFormula,
        var_map: &[Lit],
        output: u32,
    ) -> Result<Lit, CircuitError> {
        if var_map.len() < self.num_vars {
            return Err(CircuitError::InvalidVarRef);
        }
        if output as usize >= self.nodes.len() {
            return Err(CircuitError::InvalidNodeRef);
        }
        let mut node_lits: Vec<Lit> = Vec::with_capacity(self.nodes.len());
        for &op in &self.nodes {
            let lit = match op {
                BoolOp::Const(b) => {
                    let v = cnf.alloc_var().ok_or(CircuitError::EncodingLimit)?;
                    let l = Lit::pos(v);
                    if !cnf.add_unit(if b { l } else { l.not() }) {
                        return Err(CircuitError::EncodingLimit);
                    }
                    l
                }
                BoolOp::Var(idx) => var_map[idx as usize],
                BoolOp::Not(a) => node_lits[a as usize].not(),
                BoolOp::And(a, b) => {
                    let la = node_lits[a as usize];
                    let lb = node_lits[b as usize];
                    let z = Lit::pos(cnf.alloc_var().ok_or(CircuitError::EncodingLimit)?);
                    // z <-> (a && b)
                    if !cnf.add_clause(vec![z.not(), la])
                        || !cnf.add_clause(vec![z.not(), lb])
                        || !cnf.add_clause(vec![z, la.not(), lb.not()])
                    {
                        return Err(CircuitError::EncodingLimit);
                    }
                    z
                }
                BoolOp::Or(a, b) => {
                    let la = node_lits[a as usize];
                    let lb = node_lits[b as usize];
                    let z = Lit::pos(cnf.alloc_var().ok_or(CircuitError::EncodingLimit)?);
                    // z <-> (a || b)
                    if !cnf.add_clause(vec![z, la.not()])
                        || !cnf.add_clause(vec![z, lb.not()])
                        || !cnf.add_clause(vec![z.not(), la, lb])
                    {
                        return Err(CircuitError::EncodingLimit);
                    }
                    z
                }
                BoolOp::Xor(a, b) => {
                    let la = node_lits[a as usize];
                    let lb = node_lits[b as usize];
                    let z = Lit::pos(cnf.alloc_var().ok_or(CircuitError::EncodingLimit)?);
                    // z <-> (a ^ b)
                    if !cnf.add_clause(vec![z.not(), la.not(), lb.not()])
                        || !cnf.add_clause(vec![z.not(), la, lb])
                        || !cnf.add_clause(vec![z, la.not(), lb])
                        || !cnf.add_clause(vec![z, la, lb.not()])
                    {
                        return Err(CircuitError::EncodingLimit);
                    }
                    z
                }
            };
            node_lits.push(lit);
        }
        Ok(node_lits[output as usize])
    }
}

/// Synchronous hardware transition system over `num_state` latches and `num_inputs` primary inputs.
///
/// Variable ordering inside `circuit`:
/// `[0 .. num_state)` = current state `s`
/// `[num_state .. num_state + num_inputs)` = primary inputs `i`
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TransitionSystem {
    /// Number of state bits (latches).
    pub num_state: usize,
    /// Number of primary inputs per cycle.
    pub num_inputs: usize,
    /// Shared non-recursive circuit DAG for init, next-state, and property.
    pub circuit: Circuit,
    /// Concrete initial state vector (length `num_state`).
    pub init: Vec<bool>,
    /// Next-state DAG output node for each state bit (length `num_state`).
    pub next_state: Vec<u32>,
    /// Safety property DAG output node (`true` means property holds).
    pub property: u32,
}

impl TransitionSystem {
    /// Validates structural bounds of this transition system.
    pub fn validate(&self) -> Result<(), CircuitError> {
        if self.init.len() != self.num_state || self.next_state.len() != self.num_state {
            return Err(CircuitError::DimensionMismatch);
        }
        if self.circuit.num_vars() < self.num_state + self.num_inputs {
            return Err(CircuitError::InvalidVarRef);
        }
        let n = self.circuit.nodes().len() as u32;
        if self.property >= n || self.next_state.iter().any(|&node| node >= n) {
            return Err(CircuitError::InvalidNodeRef);
        }
        Ok(())
    }

    /// Simulates one clock cycle from `state` with `inputs`, returning `(next_state, prop_holds)`.
    pub fn step(&self, state: &[bool], inputs: &[bool]) -> Result<(Vec<bool>, bool), CircuitError> {
        if state.len() != self.num_state || inputs.len() != self.num_inputs {
            return Err(CircuitError::DimensionMismatch);
        }
        let mut combined = Vec::with_capacity(self.num_state + self.num_inputs);
        combined.extend_from_slice(state);
        combined.extend_from_slice(inputs);
        let mut next = Vec::with_capacity(self.num_state);
        for &node in &self.next_state {
            next.push(self.circuit.eval(&combined, node)?);
        }
        let prop = self.circuit.eval(&combined, self.property)?;
        Ok((next, prop))
    }

    /// Evaluates whether the safety property holds at `(state, inputs)`.
    pub fn eval_property(&self, state: &[bool], inputs: &[bool]) -> Result<bool, CircuitError> {
        if state.len() != self.num_state || inputs.len() != self.num_inputs {
            return Err(CircuitError::DimensionMismatch);
        }
        let mut combined = Vec::with_capacity(self.num_state + self.num_inputs);
        combined.extend_from_slice(state);
        combined.extend_from_slice(inputs);
        self.circuit.eval(&combined, self.property)
    }

    /// Adds equality clauses `a <-> b` to `cnf`.
    pub fn add_equiv(cnf: &mut CnfFormula, a: Lit, b: Lit) -> bool {
        cnf.add_clause(vec![a.not(), b]) && cnf.add_clause(vec![a, b.not()])
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sat::{CdclSolver, SatResult};

    #[test]
    fn tseitin_matches_concrete_eval_for_all_gates() {
        let mut c = Circuit::new(2);
        let a = c.var(0).unwrap();
        let b = c.var(1).unwrap();
        let x = c.xor(a, b).unwrap();
        let n = c.and(a, b).unwrap();
        let o = c.or(x, n).unwrap();
        let out = c.not(o).unwrap();

        for va in [false, true] {
            for vb in [false, true] {
                let expected = c.eval(&[va, vb], out).unwrap();
                let mut f = CnfFormula::new(2).unwrap();
                let l_out = c
                    .encode_tseitin(&mut f, &[Lit::pos(0), Lit::pos(1)], out)
                    .unwrap();
                assert!(f.add_unit(if va { Lit::pos(0) } else { Lit::neg(0) }));
                assert!(f.add_unit(if vb { Lit::pos(1) } else { Lit::neg(1) }));
                assert!(f.add_unit(if expected { l_out } else { l_out.not() }));
                assert!(matches!(CdclSolver::default().solve(&f), SatResult::Sat(_)));
            }
        }
    }

    #[test]
    fn rejects_forward_or_oob_node_refs() {
        let mut c = Circuit::new(1);
        assert_eq!(c.push(BoolOp::Not(0)), Err(CircuitError::InvalidNodeRef));
        assert_eq!(c.push(BoolOp::Var(1)), Err(CircuitError::InvalidVarRef));
    }
}
