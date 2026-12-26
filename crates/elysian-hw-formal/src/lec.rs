//! Combinational and sequential Logical Equivalence Checking (LEC) via XOR miter
//! and k-induction.

use crate::sat::{CdclSolver, CnfFormula, Lit, SatResult, SolverConfig};
use crate::ts::{Circuit, TransitionSystem};

/// Type of equivalence proof completed by the LEC engine.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LecKind {
    /// Combinational XOR miter proved `UNSAT`.
    CombinationalMiter,
    /// Sequential equivalence proved by `k`-induction base + inductive step.
    SequentialKInduction,
}

/// Configuration for combinational or sequential LEC.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LecConfig {
    /// Maximum induction depth `k` for sequential LEC.
    pub max_k: u32,
    /// Underlying SAT solver limits.
    pub solver: SolverConfig,
}

impl Default for LecConfig {
    fn default() -> Self {
        Self {
            max_k: 8,
            solver: SolverConfig::default(),
        }
    }
}

/// Outcome of a Logical Equivalence Check.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum LecResult {
    /// Golden and revised designs are formally equivalent.
    Equivalent {
        /// Proof method used.
        kind: LecKind,
        /// Induction depth (`0` for combinational).
        k: u32,
    },
    /// Found an independently simulated distinguishing input sequence.
    NonEquivalent {
        /// Cycle index at which outputs differed (`0` for combinational).
        depth: u32,
        /// Input vectors per cycle.
        inputs: Vec<Vec<bool>>,
        /// Golden output at distinguishing cycle.
        golden_out: bool,
        /// Revised output at distinguishing cycle.
        revised_out: bool,
    },
    /// Miter construction, depth, or solver limit reached.
    UnknownLimit,
}

/// Checks combinational equivalence of `(golden, g_out)` and `(revised, r_out)`
/// over `num_inputs` shared primary inputs using an XOR miter.
pub fn check_combinational_lec(
    num_inputs: usize,
    golden: &Circuit,
    g_out: u32,
    revised: &Circuit,
    r_out: u32,
    solver_cfg: SolverConfig,
) -> LecResult {
    if golden.num_vars() != num_inputs || revised.num_vars() != num_inputs {
        return LecResult::UnknownLimit;
    }
    let Some(mut cnf) = CnfFormula::new(num_inputs) else {
        return LecResult::UnknownLimit;
    };
    let shared: Vec<Lit> = (0..num_inputs as u32).map(Lit::pos).collect();
    let Ok(lg) = golden.encode_tseitin(&mut cnf, &shared, g_out) else {
        return LecResult::UnknownLimit;
    };
    let Ok(lr) = revised.encode_tseitin(&mut cnf, &shared, r_out) else {
        return LecResult::UnknownLimit;
    };
    // Miter: assert lg != lr (i.e. (lg || lr) && (!lg || !lr)).
    if !cnf.add_clause(vec![lg, lr]) || !cnf.add_clause(vec![lg.not(), lr.not()]) {
        return LecResult::UnknownLimit;
    }
    match CdclSolver::new(solver_cfg).solve(&cnf) {
        SatResult::Unsat => LecResult::Equivalent {
            kind: LecKind::CombinationalMiter,
            k: 0,
        },
        SatResult::ResourceLimit => LecResult::UnknownLimit,
        SatResult::Sat(model) => {
            let inp: Vec<bool> = shared.iter().map(|l| l.eval(&model)).collect();
            let Ok(gv) = golden.eval(&inp, g_out) else {
                return LecResult::UnknownLimit;
            };
            let Ok(rv) = revised.eval(&inp, r_out) else {
                return LecResult::UnknownLimit;
            };
            if gv != rv {
                LecResult::NonEquivalent {
                    depth: 0,
                    inputs: vec![inp],
                    golden_out: gv,
                    revised_out: rv,
                }
            } else {
                LecResult::UnknownLimit
            }
        }
    }
}

fn simulate_seq_diff(
    golden: &TransitionSystem,
    revised: &TransitionSystem,
    inputs: &[Vec<bool>],
    depth: u32,
) -> Option<(bool, bool)> {
    let mut gs = golden.init.clone();
    let mut rs = revised.init.clone();
    for (t, inp) in inputs.iter().enumerate() {
        let (ng, go) = golden.step(&gs, inp).ok()?;
        let (nr, ro) = revised.step(&rs, inp).ok()?;
        if t == depth as usize {
            return Some((go, ro));
        }
        gs = ng;
        rs = nr;
    }
    None
}

/// Checks sequential equivalence of two transition systems' `property` outputs
/// using `k`-induction (base case from `init` + unconstrained inductive step).
pub fn check_sequential_lec_kind(
    golden: &TransitionSystem,
    revised: &TransitionSystem,
    config: LecConfig,
) -> LecResult {
    if golden.validate().is_err()
        || revised.validate().is_err()
        || golden.num_inputs != revised.num_inputs
        || config.max_k > crate::bmc::MAX_BMC_DEPTH
    {
        return LecResult::UnknownLimit;
    }
    let solver = CdclSolver::new(config.solver);

    for k in 0..=config.max_k {
        // 1. Base case: Init && T_g && T_r && (/\_{t<k} eq_t) && !eq_k.
        if let Some(res) = solve_miter_step(golden, revised, k, true, &solver) {
            match res {
                StepOutcome::Sat(inputs) => {
                    let Some((gv, rv)) = simulate_seq_diff(golden, revised, &inputs, k) else {
                        return LecResult::UnknownLimit;
                    };
                    if gv != rv {
                        return LecResult::NonEquivalent {
                            depth: k,
                            inputs,
                            golden_out: gv,
                            revised_out: rv,
                        };
                    }
                    return LecResult::UnknownLimit;
                }
                StepOutcome::Unsat => {}
                StepOutcome::Limit => return LecResult::UnknownLimit,
            }
        } else {
            return LecResult::UnknownLimit;
        }

        // 2. Inductive step: unconstrained start, (/\_{t<k} eq_t) && !eq_k.
        if let Some(StepOutcome::Unsat) = solve_miter_step(golden, revised, k, false, &solver) {
            return LecResult::Equivalent {
                kind: LecKind::SequentialKInduction,
                k,
            };
        }
    }

    LecResult::UnknownLimit
}

enum StepOutcome {
    Sat(Vec<Vec<bool>>),
    Unsat,
    Limit,
}

fn solve_miter_step(
    golden: &TransitionSystem,
    revised: &TransitionSystem,
    k: u32,
    constrain_init: bool,
    solver: &CdclSolver,
) -> Option<StepOutcome> {
    let mut cnf = CnfFormula::new(0)?;
    let steps = (k as usize) + 1;
    let mut gs = Vec::with_capacity(steps);
    let mut rs = Vec::with_capacity(steps);
    let mut inp = Vec::with_capacity(steps);

    for _ in 0..steps {
        let mut g_vec = Vec::with_capacity(golden.num_state);
        for _ in 0..golden.num_state {
            g_vec.push(Lit::pos(cnf.alloc_var()?));
        }
        let mut r_vec = Vec::with_capacity(revised.num_state);
        for _ in 0..revised.num_state {
            r_vec.push(Lit::pos(cnf.alloc_var()?));
        }
        let mut i_vec = Vec::with_capacity(golden.num_inputs);
        for _ in 0..golden.num_inputs {
            i_vec.push(Lit::pos(cnf.alloc_var()?));
        }
        gs.push(g_vec);
        rs.push(r_vec);
        inp.push(i_vec);
    }

    if constrain_init {
        for (bit, &v) in golden.init.iter().enumerate() {
            if !cnf.add_unit(if v { gs[0][bit] } else { gs[0][bit].not() }) {
                return None;
            }
        }
        for (bit, &v) in revised.init.iter().enumerate() {
            if !cnf.add_unit(if v { rs[0][bit] } else { rs[0][bit].not() }) {
                return None;
            }
        }
    }

    for t in 0..steps {
        let mut g_map = Vec::with_capacity(golden.num_state + golden.num_inputs);
        g_map.extend_from_slice(&gs[t]);
        g_map.extend_from_slice(&inp[t]);
        let mut r_map = Vec::with_capacity(revised.num_state + revised.num_inputs);
        r_map.extend_from_slice(&rs[t]);
        r_map.extend_from_slice(&inp[t]);

        let go = golden
            .circuit
            .encode_tseitin(&mut cnf, &g_map, golden.property)
            .ok()?;
        let ro = revised
            .circuit
            .encode_tseitin(&mut cnf, &r_map, revised.property)
            .ok()?;
        if t < k as usize {
            if !TransitionSystem::add_equiv(&mut cnf, go, ro) {
                return None;
            }
            for (bit, &node) in golden.next_state.iter().enumerate() {
                let nl = golden.circuit.encode_tseitin(&mut cnf, &g_map, node).ok()?;
                if !TransitionSystem::add_equiv(&mut cnf, gs[t + 1][bit], nl) {
                    return None;
                }
            }
            for (bit, &node) in revised.next_state.iter().enumerate() {
                let nl = revised
                    .circuit
                    .encode_tseitin(&mut cnf, &r_map, node)
                    .ok()?;
                if !TransitionSystem::add_equiv(&mut cnf, rs[t + 1][bit], nl) {
                    return None;
                }
            }
        } else if !cnf.add_clause(vec![go, ro]) || !cnf.add_clause(vec![go.not(), ro.not()]) {
            return None;
        }
    }

    Some(match solver.solve(&cnf) {
        SatResult::Unsat => StepOutcome::Unsat,
        SatResult::ResourceLimit => StepOutcome::Limit,
        SatResult::Sat(model) => {
            let traces = inp
                .iter()
                .map(|iv| iv.iter().map(|l| l.eval(&model)).collect())
                .collect();
            StepOutcome::Sat(traces)
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn combinational_lec_proves_demorgan_equivalence() {
        let mut g = Circuit::new(2);
        let a = g.var(0).unwrap();
        let b = g.var(1).unwrap();
        let o = g.and(a, b).unwrap();
        let g_out = g.not(o).unwrap();

        let mut r = Circuit::new(2);
        let ra = r.var(0).unwrap();
        let rb = r.var(1).unwrap();
        let na = r.not(ra).unwrap();
        let nb = r.not(rb).unwrap();
        let r_out = r.or(na, nb).unwrap();

        assert_eq!(
            check_combinational_lec(2, &g, g_out, &r, r_out, SolverConfig::default()),
            LecResult::Equivalent {
                kind: LecKind::CombinationalMiter,
                k: 0,
            }
        );
    }

    #[test]
    fn combinational_lec_catches_buggy_revision() {
        let mut g = Circuit::new(2);
        let a = g.var(0).unwrap();
        let b = g.var(1).unwrap();
        let g_out = g.xor(a, b).unwrap();

        let mut r = Circuit::new(2);
        let ra = r.var(0).unwrap();
        let rb = r.var(1).unwrap();
        let r_out = r.or(ra, rb).unwrap();

        match check_combinational_lec(2, &g, g_out, &r, r_out, SolverConfig::default()) {
            LecResult::NonEquivalent {
                depth,
                inputs,
                golden_out,
                revised_out,
            } => {
                assert_eq!(depth, 0);
                assert_eq!(inputs[0], vec![true, true]);
                assert_ne!(golden_out, revised_out);
            }
            other => panic!("expected NonEquivalent, got {other:?}"),
        }
    }

    #[test]
    fn sequential_lec_proves_and_refutes() {
        let mk = |invert: bool| {
            let mut c = Circuit::new(2); // s, i
            let s = c.var(0).unwrap();
            let i = c.var(1).unwrap();
            let next = c.xor(s, i).unwrap();
            let prop = if invert { c.not(s).unwrap() } else { s };
            TransitionSystem {
                num_state: 1,
                num_inputs: 1,
                circuit: c,
                init: vec![false],
                next_state: vec![next],
                property: prop,
            }
        };
        let g = mk(false);
        let g2 = mk(false);
        let bad = mk(true);
        assert!(matches!(
            check_sequential_lec_kind(&g, &g2, LecConfig::default()),
            LecResult::Equivalent {
                kind: LecKind::SequentialKInduction,
                ..
            }
        ));
        assert!(matches!(
            check_sequential_lec_kind(&g, &bad, LecConfig::default()),
            LecResult::NonEquivalent { .. }
        ));
    }
}
