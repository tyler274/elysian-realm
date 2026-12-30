//! Clean-room bounded PDR / IC3 frame solver with independent 3-check invariant verifier.

use crate::bmc::{BmcConfig, BmcResult, run_bmc, verify_counterexample};
use crate::sat::{CdclSolver, CnfFormula, Lit, SatResult, SolverConfig};
use crate::ts::TransitionSystem;

/// Maximum number of PDR frames `F_0 .. F_k`.
pub const MAX_PDR_FRAMES: usize = 32;

/// Maximum number of blocked proof obligations processed per frame iteration.
pub const MAX_OBLIGATIONS: usize = 256;

/// A normalized state clause over state variables `0..num_state`.
/// Represented as sorted, deduplicated literals of state-variable polarity.
pub type StateClause = Vec<Lit>;

/// Configuration for PDR / IC3 verification.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PdrConfig {
    /// Maximum frame depth (`<= MAX_PDR_FRAMES`).
    pub max_frames: usize,
    /// Maximum obligation steps (`<= MAX_OBLIGATIONS`).
    pub max_obligations: usize,
    /// Underlying SAT solver limits.
    pub solver: SolverConfig,
}

impl Default for PdrConfig {
    fn default() -> Self {
        Self {
            max_frames: 16,
            max_obligations: MAX_OBLIGATIONS,
            solver: SolverConfig::default(),
        }
    }
}

/// Outcome of PDR / IC3 verification.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PdrResult {
    /// Found an inductive invariant independently verified against `Init`, `T`, and `P`.
    ProvedInvariant {
        /// Number of frames when convergence occurred (`F_i == F_{i+1}`).
        frames: usize,
        /// Conjunctive clauses over state variables `0..num_state`.
        invariant: Vec<StateClause>,
    },
    /// Concrete counterexample trace violating `P`, independently simulated.
    Counterexample {
        /// Violation depth.
        depth: u32,
        /// State vectors `[s_0, ..., s_depth]`.
        states: Vec<Vec<bool>>,
        /// Input vectors `[i_0, ..., i_depth]`.
        inputs: Vec<Vec<bool>>,
    },
    /// Frame, obligation, or SAT resource cap reached.
    UnknownLimit,
}

fn normalize_clause(mut c: StateClause) -> StateClause {
    c.sort_unstable();
    c.dedup();
    c
}

fn clause_blocks_init(clause: &[Lit], init: &[bool]) -> bool {
    clause.iter().any(|l| l.eval(init))
}

fn negate_state_cube(state: &[bool]) -> StateClause {
    let mut c = Vec::with_capacity(state.len());
    for (v, &val) in state.iter().enumerate() {
        c.push(if val {
            Lit::neg(v as u32)
        } else {
            Lit::pos(v as u32)
        });
    }
    normalize_clause(c)
}

struct EncodedTransition {
    cnf: CnfFormula,
    s_curr: Vec<Lit>,
}

fn encode_frame_and_transition(
    ts: &TransitionSystem,
    frame_clauses: &[StateClause],
    include_prop_curr: bool,
    assert_not_prop_next: bool,
    extra_clause_curr: Option<&[Lit]>,
    extra_cube_next: Option<&[Lit]>,
) -> Option<EncodedTransition> {
    let mut cnf = CnfFormula::new(0)?;
    let mut s_curr = Vec::with_capacity(ts.num_state);
    let mut s_next = Vec::with_capacity(ts.num_state);
    let mut inp = Vec::with_capacity(ts.num_inputs);
    for _ in 0..ts.num_state {
        s_curr.push(Lit::pos(cnf.alloc_var()?));
    }
    for _ in 0..ts.num_inputs {
        inp.push(Lit::pos(cnf.alloc_var()?));
    }
    for _ in 0..ts.num_state {
        s_next.push(Lit::pos(cnf.alloc_var()?));
    }

    // Add frame clauses over s_curr.
    for cl in frame_clauses {
        let mapped: Vec<Lit> = cl
            .iter()
            .map(|l| Lit::new(s_curr[l.var() as usize].var(), l.is_neg()))
            .collect();
        if !cnf.add_clause(mapped) {
            return None;
        }
    }
    if let Some(cl) = extra_clause_curr {
        let mapped: Vec<Lit> = cl
            .iter()
            .map(|l| Lit::new(s_curr[l.var() as usize].var(), l.is_neg()))
            .collect();
        if !cnf.add_clause(mapped) {
            return None;
        }
    }

    // Encode transition relation T(s_curr, inp, s_next).
    let mut curr_map = Vec::with_capacity(ts.num_state + ts.num_inputs);
    curr_map.extend_from_slice(&s_curr);
    curr_map.extend_from_slice(&inp);
    for (bit, &next_node) in ts.next_state.iter().enumerate() {
        let nl = ts
            .circuit
            .encode_tseitin(&mut cnf, &curr_map, next_node)
            .ok()?;
        if !TransitionSystem::add_equiv(&mut cnf, s_next[bit], nl) {
            return None;
        }
    }

    if include_prop_curr {
        let pl = ts
            .circuit
            .encode_tseitin(&mut cnf, &curr_map, ts.property)
            .ok()?;
        if !cnf.add_unit(pl) {
            return None;
        }
    }

    if assert_not_prop_next {
        let mut inp_next = Vec::with_capacity(ts.num_inputs);
        for _ in 0..ts.num_inputs {
            inp_next.push(Lit::pos(cnf.alloc_var()?));
        }
        let mut next_map = Vec::with_capacity(ts.num_state + ts.num_inputs);
        next_map.extend_from_slice(&s_next);
        next_map.extend_from_slice(&inp_next);
        let pn = ts
            .circuit
            .encode_tseitin(&mut cnf, &next_map, ts.property)
            .ok()?;
        if !cnf.add_unit(pn.not()) {
            return None;
        }
    }

    if let Some(cube) = extra_cube_next {
        // Assert every literal in cube on s_next (for F && c && T => c').
        for l in cube {
            let nl = Lit::new(s_next[l.var() as usize].var(), l.is_neg());
            if !cnf.add_unit(nl) {
                return None;
            }
        }
    }

    Some(EncodedTransition { cnf, s_curr })
}

/// Checks whether clause `c` is inductive relative to `frame`:
/// 1. `Init => c` (holds on `ts.init`)
/// 2. `frame && c && T => c'` (i.e. `frame && c && T && !c'` is UNSAT)
fn is_inductive_relative(
    ts: &TransitionSystem,
    frame: &[StateClause],
    clause: &[Lit],
    solver: &CdclSolver,
) -> Option<bool> {
    if !clause_blocks_init(clause, &ts.init) {
        return Some(false);
    }
    let neg_cube: Vec<Lit> = clause.iter().map(|l| l.not()).collect();
    let EncodedTransition { cnf, .. } =
        encode_frame_and_transition(ts, frame, false, false, Some(clause), Some(&neg_cube))?;
    match solver.solve(&cnf) {
        SatResult::Unsat => Some(true),
        SatResult::Sat(_) => Some(false),
        SatResult::ResourceLimit => None,
    }
}

/// Independently verifies all three IC3 inductiveness conditions:
/// 1. `Init => Inv`
/// 2. `Inv && T => Inv'`
/// 3. `Inv => P`
pub fn verify_inductive_invariant(
    ts: &TransitionSystem,
    invariant: &[StateClause],
    solver_cfg: SolverConfig,
) -> bool {
    if ts.validate().is_err() {
        return false;
    }
    let solver = CdclSolver::new(solver_cfg);

    // 1. Initiation: every clause in invariant holds on ts.init.
    if !invariant.iter().all(|c| clause_blocks_init(c, &ts.init)) {
        return false;
    }

    // 2. Consecution: for every clause c in invariant, Inv && T && !c' is UNSAT.
    for cl in invariant {
        let neg_cube: Vec<Lit> = cl.iter().map(|l| l.not()).collect();
        let Some(EncodedTransition { cnf, .. }) =
            encode_frame_and_transition(ts, invariant, false, false, None, Some(&neg_cube))
        else {
            return false;
        };
        if solver.solve(&cnf) != SatResult::Unsat {
            return false;
        }
    }

    // 3. Safety: Inv && !P is UNSAT.
    let Some(mut cnf) = CnfFormula::new(0) else {
        return false;
    };
    let mut s = Vec::with_capacity(ts.num_state);
    let mut inp = Vec::with_capacity(ts.num_inputs);
    for _ in 0..ts.num_state {
        let Some(v) = cnf.alloc_var() else {
            return false;
        };
        s.push(Lit::pos(v));
    }
    for _ in 0..ts.num_inputs {
        let Some(v) = cnf.alloc_var() else {
            return false;
        };
        inp.push(Lit::pos(v));
    }
    for cl in invariant {
        let mapped: Vec<Lit> = cl
            .iter()
            .map(|l| Lit::new(s[l.var() as usize].var(), l.is_neg()))
            .collect();
        if !cnf.add_clause(mapped) {
            return false;
        }
    }
    let mut map = Vec::with_capacity(ts.num_state + ts.num_inputs);
    map.extend_from_slice(&s);
    map.extend_from_slice(&inp);
    let Ok(pl) = ts.circuit.encode_tseitin(&mut cnf, &map, ts.property) else {
        return false;
    };
    if !cnf.add_unit(pl.not()) {
        return false;
    }
    solver.solve(&cnf) == SatResult::Unsat
}

fn generalize_clause(
    ts: &TransitionSystem,
    frame: &[StateClause],
    mut clause: StateClause,
    solver: &CdclSolver,
) -> Option<StateClause> {
    let mut idx = 0usize;
    while idx < clause.len() {
        if clause.len() == 1 {
            break;
        }
        let mut trial = clause.clone();
        trial.remove(idx);
        match is_inductive_relative(ts, frame, &trial, solver)? {
            true => clause = trial,
            false => idx += 1,
        }
    }
    Some(normalize_clause(clause))
}

fn push_unique(frame: &mut Vec<StateClause>, clause: StateClause) {
    let norm = normalize_clause(clause);
    if !frame.contains(&norm) {
        frame.push(norm);
    }
}

/// Runs bounded PDR / IC3 on `ts`.
pub fn run_pdr(ts: &TransitionSystem, config: PdrConfig) -> PdrResult {
    if ts.validate().is_err()
        || config.max_frames == 0
        || config.max_frames > MAX_PDR_FRAMES
        || config.max_obligations > MAX_OBLIGATIONS
    {
        return PdrResult::UnknownLimit;
    }
    let solver = CdclSolver::new(config.solver);

    // Quick depth-0 check: Init violates P?
    match run_bmc(
        ts,
        BmcConfig {
            max_depth: 0,
            solver: config.solver,
        },
    ) {
        BmcResult::Counterexample {
            depth,
            states,
            inputs,
        } => {
            return PdrResult::Counterexample {
                depth,
                states,
                inputs,
            };
        }
        BmcResult::UnknownLimit => return PdrResult::UnknownLimit,
        BmcResult::SafeUpTo(_) => {}
    }

    // F_0 = exact initial state unit clauses.
    let mut f0: Vec<StateClause> = Vec::with_capacity(ts.num_state);
    for (v, &val) in ts.init.iter().enumerate() {
        f0.push(vec![if val {
            Lit::pos(v as u32)
        } else {
            Lit::neg(v as u32)
        }]);
    }
    let mut frames: Vec<Vec<StateClause>> = vec![f0, Vec::new()];
    let mut obligations_used = 0usize;

    // Check whether a frame directly admits a !P state (so F_k => P).
    while frames.len() <= config.max_frames {
        let k = frames.len() - 1;

        // First block any state in F_k that violates P directly (ensuring F_k => P).
        loop {
            let Some(mut cnf) = CnfFormula::new(0) else {
                return PdrResult::UnknownLimit;
            };
            let mut s_curr = Vec::with_capacity(ts.num_state);
            let mut inp = Vec::with_capacity(ts.num_inputs);
            for _ in 0..ts.num_state {
                let Some(v) = cnf.alloc_var() else {
                    return PdrResult::UnknownLimit;
                };
                s_curr.push(Lit::pos(v));
            }
            for _ in 0..ts.num_inputs {
                let Some(v) = cnf.alloc_var() else {
                    return PdrResult::UnknownLimit;
                };
                inp.push(Lit::pos(v));
            }
            for cl in &frames[k] {
                let mapped: Vec<Lit> = cl
                    .iter()
                    .map(|l| Lit::new(s_curr[l.var() as usize].var(), l.is_neg()))
                    .collect();
                if !cnf.add_clause(mapped) {
                    return PdrResult::UnknownLimit;
                }
            }
            let mut map = Vec::with_capacity(ts.num_state + ts.num_inputs);
            map.extend_from_slice(&s_curr);
            map.extend_from_slice(&inp);
            let Ok(pl) = ts.circuit.encode_tseitin(&mut cnf, &map, ts.property) else {
                return PdrResult::UnknownLimit;
            };
            if !cnf.add_unit(pl.not()) {
                return PdrResult::UnknownLimit;
            }
            match solver.solve(&cnf) {
                SatResult::Unsat => break,
                SatResult::ResourceLimit => return PdrResult::UnknownLimit,
                SatResult::Sat(model) => {
                    obligations_used += 1;
                    if obligations_used > config.max_obligations {
                        return PdrResult::UnknownLimit;
                    }
                    let bad_state: Vec<bool> = s_curr.iter().map(|l| l.eval(&model)).collect();
                    let raw_clause = negate_state_cube(&bad_state);
                    if !clause_blocks_init(&raw_clause, &ts.init) {
                        return match run_bmc(
                            ts,
                            BmcConfig {
                                max_depth: 0,
                                solver: config.solver,
                            },
                        ) {
                            BmcResult::Counterexample {
                                depth,
                                states,
                                inputs,
                            } if verify_counterexample(ts, depth, &states, &inputs) => {
                                PdrResult::Counterexample {
                                    depth,
                                    states,
                                    inputs,
                                }
                            }
                            _ => PdrResult::UnknownLimit,
                        };
                    }
                    let Some(ind) = is_inductive_relative(ts, &frames[k], &raw_clause, &solver)
                    else {
                        return PdrResult::UnknownLimit;
                    };
                    if ind {
                        let Some(gen_cl) = generalize_clause(ts, &frames[k], raw_clause, &solver)
                        else {
                            return PdrResult::UnknownLimit;
                        };
                        for frame in frames.iter_mut().take(k + 1).skip(1) {
                            push_unique(frame, gen_cl.clone());
                        }
                    } else {
                        push_unique(&mut frames[k], raw_clause);
                    }
                }
            }
        }

        // Check if F_k can reach !P in one transition step.
        loop {
            let Some(EncodedTransition { cnf, s_curr }) =
                encode_frame_and_transition(ts, &frames[k], true, true, None, None)
            else {
                return PdrResult::UnknownLimit;
            };
            match solver.solve(&cnf) {
                SatResult::Unsat => break,
                SatResult::ResourceLimit => return PdrResult::UnknownLimit,
                SatResult::Sat(model) => {
                    obligations_used += 1;
                    if obligations_used > config.max_obligations {
                        return PdrResult::UnknownLimit;
                    }
                    let bad_pred: Vec<bool> = s_curr.iter().map(|l| l.eval(&model)).collect();
                    let raw_clause = negate_state_cube(&bad_pred);

                    // If blocking clause fails on init, run exact BMC to emit a verified trace.
                    if !clause_blocks_init(&raw_clause, &ts.init) {
                        return match run_bmc(
                            ts,
                            BmcConfig {
                                max_depth: (k + 1).min(crate::bmc::MAX_BMC_DEPTH as usize) as u32,
                                solver: config.solver,
                            },
                        ) {
                            BmcResult::Counterexample {
                                depth,
                                states,
                                inputs,
                            } if verify_counterexample(ts, depth, &states, &inputs) => {
                                PdrResult::Counterexample {
                                    depth,
                                    states,
                                    inputs,
                                }
                            }
                            _ => PdrResult::UnknownLimit,
                        };
                    }

                    // Try to block bad_pred inductively relative to F_k (or fallback to BMC).
                    let Some(ind) = is_inductive_relative(ts, &frames[k], &raw_clause, &solver)
                    else {
                        return PdrResult::UnknownLimit;
                    };
                    if !ind {
                        return match run_bmc(
                            ts,
                            BmcConfig {
                                max_depth: (k + 1).min(crate::bmc::MAX_BMC_DEPTH as usize) as u32,
                                solver: config.solver,
                            },
                        ) {
                            BmcResult::Counterexample {
                                depth,
                                states,
                                inputs,
                            } if verify_counterexample(ts, depth, &states, &inputs) => {
                                PdrResult::Counterexample {
                                    depth,
                                    states,
                                    inputs,
                                }
                            }
                            _ => PdrResult::UnknownLimit,
                        };
                    }

                    let Some(gen_cl) = generalize_clause(ts, &frames[k], raw_clause, &solver)
                    else {
                        return PdrResult::UnknownLimit;
                    };
                    for frame in frames.iter_mut().take(k + 1).skip(1) {
                        push_unique(frame, gen_cl.clone());
                    }
                }
            }
        }

        // Add empty next frontier frame and propagate clauses forward.
        frames.push(Vec::new());
        let next_idx = frames.len() - 1;
        for i in 1..next_idx {
            let snapshot = frames[i].clone();
            for cl in snapshot {
                if let Some(true) = is_inductive_relative(ts, &frames[i], &cl, &solver) {
                    push_unique(&mut frames[i + 1], cl);
                }
            }
            let mut a = frames[i].clone();
            let mut b = frames[i + 1].clone();
            a.sort();
            b.sort();
            if a == b && verify_inductive_invariant(ts, &a, config.solver) {
                return PdrResult::ProvedInvariant {
                    frames: frames.len(),
                    invariant: a,
                };
            }
        }
    }

    PdrResult::UnknownLimit
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ts::Circuit;

    /// One-hot / mutex 2-bit state machine: starts 01, swaps 01 <-> 10, never 11.
    fn mutex_ts() -> TransitionSystem {
        let mut c = Circuit::new(3); // s0, s1, toggle
        let s0 = c.var(0).unwrap();
        let s1 = c.var(1).unwrap();
        let tog = c.var(2).unwrap();
        let not_tog = c.not(tog).unwrap();
        let a = c.and(s0, not_tog).unwrap();
        let b = c.and(s1, tog).unwrap();
        let n_s0 = c.or(a, b).unwrap();
        let d = c.and(s1, not_tog).unwrap();
        let e = c.and(s0, tog).unwrap();
        let n_s1 = c.or(d, e).unwrap();
        let both = c.and(s0, s1).unwrap();
        let prop = c.not(both).unwrap();
        TransitionSystem {
            num_state: 2,
            num_inputs: 1,
            circuit: c,
            init: vec![true, false],
            next_state: vec![n_s0, n_s1],
            property: prop,
        }
    }

    #[test]
    fn pdr_proves_inductive_invariant_on_mutex() {
        let ts = mutex_ts();
        match run_pdr(&ts, PdrConfig::default()) {
            PdrResult::ProvedInvariant { invariant, .. } => {
                assert!(verify_inductive_invariant(
                    &ts,
                    &invariant,
                    SolverConfig::default()
                ));
            }
            other => panic!("expected ProvedInvariant, got {other:?}"),
        }
    }

    #[test]
    fn pdr_refutes_reachable_bad_state() {
        let mut c = Circuit::new(2); // s0, en
        let s0 = c.var(0).unwrap();
        let en = c.var(1).unwrap();
        let n_s0 = c.xor(s0, en).unwrap();
        let prop = c.not(s0).unwrap(); // violated as soon as s0 flips to true
        let ts = TransitionSystem {
            num_state: 1,
            num_inputs: 1,
            circuit: c,
            init: vec![false],
            next_state: vec![n_s0],
            property: prop,
        };
        match run_pdr(&ts, PdrConfig::default()) {
            PdrResult::Counterexample {
                depth,
                states,
                inputs,
            } => {
                assert!(depth >= 1);
                assert!(verify_counterexample(&ts, depth, &states, &inputs));
            }
            other => panic!("expected Counterexample, got {other:?}"),
        }
    }
}
