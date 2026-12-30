//! Bounded Model Checking (BMC) engine with independent trace simulation.

use crate::sat::{CdclSolver, CnfFormula, Lit, SatResult, SolverConfig};
use crate::ts::TransitionSystem;

/// Maximum unrolling depth permitted by [`run_bmc`].
pub const MAX_BMC_DEPTH: u32 = 64;

/// Configuration for a bounded model checking run.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BmcConfig {
    /// Inclusive maximum cycle depth (`0..=max_depth`).
    pub max_depth: u32,
    /// Underlying SAT solver limits.
    pub solver: SolverConfig,
}

impl Default for BmcConfig {
    fn default() -> Self {
        Self {
            max_depth: 16,
            solver: SolverConfig::default(),
        }
    }
}

/// Outcome of a bounded model checking run.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BmcResult {
    /// No property violation exists at any cycle `0..=depth`.
    SafeUpTo(u32),
    /// Property violated at cycle `depth`, with an independently verified trace.
    Counterexample {
        /// Cycle index at which the safety property became `false`.
        depth: u32,
        /// State vectors `[s_0, ..., s_depth]`.
        states: Vec<Vec<bool>>,
        /// Primary input vectors `[i_0, ..., i_depth]`.
        inputs: Vec<Vec<bool>>,
    },
    /// Depth, CNF, or solver resource limit reached before concluding.
    UnknownLimit,
}

/// Independently simulates a counterexample trace and confirms that:
/// 1. `states[0] == ts.init`,
/// 2. every transition `states[t] --inputs[t]--> states[t + 1]` matches `ts.step`,
/// 3. `ts.eval_property(states[depth], inputs[depth]) == false`.
pub fn verify_counterexample(
    ts: &TransitionSystem,
    depth: u32,
    states: &[Vec<bool>],
    inputs: &[Vec<bool>],
) -> bool {
    if ts.validate().is_err() {
        return false;
    }
    let expected_len = (depth as usize).saturating_add(1);
    if states.len() != expected_len || inputs.len() != expected_len {
        return false;
    }
    if states[0] != ts.init {
        return false;
    }
    let mut t = 0usize;
    while t < depth as usize {
        let Ok((next, _prop)) = ts.step(&states[t], &inputs[t]) else {
            return false;
        };
        if next != states[t + 1] {
            return false;
        }
        t += 1;
    }
    matches!(
        ts.eval_property(&states[depth as usize], &inputs[depth as usize]),
        Ok(false)
    )
}

/// Runs BMC from depth `0` up to `config.max_depth` (clamped to [`MAX_BMC_DEPTH`]).
pub fn run_bmc(ts: &TransitionSystem, config: BmcConfig) -> BmcResult {
    if ts.validate().is_err() || config.max_depth > MAX_BMC_DEPTH {
        return BmcResult::UnknownLimit;
    }
    let solver = CdclSolver::new(config.solver);

    for k in 0..=config.max_depth {
        let Some(mut cnf) = CnfFormula::new(0) else {
            return BmcResult::UnknownLimit;
        };
        let steps = (k as usize) + 1;
        let mut state_lits: Vec<Vec<Lit>> = Vec::with_capacity(steps);
        let mut input_lits: Vec<Vec<Lit>> = Vec::with_capacity(steps);

        for _ in 0..steps {
            let mut s_vec = Vec::with_capacity(ts.num_state);
            for _ in 0..ts.num_state {
                let Some(v) = cnf.alloc_var() else {
                    return BmcResult::UnknownLimit;
                };
                s_vec.push(Lit::pos(v));
            }
            let mut i_vec = Vec::with_capacity(ts.num_inputs);
            for _ in 0..ts.num_inputs {
                let Some(v) = cnf.alloc_var() else {
                    return BmcResult::UnknownLimit;
                };
                i_vec.push(Lit::pos(v));
            }
            state_lits.push(s_vec);
            input_lits.push(i_vec);
        }

        // Constrain s_0 == ts.init.
        for (bit, &init_val) in ts.init.iter().enumerate() {
            let l = state_lits[0][bit];
            if !cnf.add_unit(if init_val { l } else { l.not() }) {
                return BmcResult::UnknownLimit;
            }
        }

        // Unroll transitions for t = 0..k.
        for t in 0..(k as usize) {
            let mut var_map = Vec::with_capacity(ts.num_state + ts.num_inputs);
            var_map.extend_from_slice(&state_lits[t]);
            var_map.extend_from_slice(&input_lits[t]);
            for (bit, &next_node) in ts.next_state.iter().enumerate() {
                let Ok(next_lit) = ts.circuit.encode_tseitin(&mut cnf, &var_map, next_node) else {
                    return BmcResult::UnknownLimit;
                };
                if !TransitionSystem::add_equiv(&mut cnf, state_lits[t + 1][bit], next_lit) {
                    return BmcResult::UnknownLimit;
                }
            }
        }

        // Assert !property(s_k, i_k).
        let mut last_map = Vec::with_capacity(ts.num_state + ts.num_inputs);
        last_map.extend_from_slice(&state_lits[k as usize]);
        last_map.extend_from_slice(&input_lits[k as usize]);
        let Ok(prop_lit) = ts.circuit.encode_tseitin(&mut cnf, &last_map, ts.property) else {
            return BmcResult::UnknownLimit;
        };
        if !cnf.add_unit(prop_lit.not()) {
            return BmcResult::UnknownLimit;
        }

        match solver.solve(&cnf) {
            SatResult::Unsat => {}
            SatResult::ResourceLimit => return BmcResult::UnknownLimit,
            SatResult::Sat(model) => {
                let states: Vec<Vec<bool>> = state_lits
                    .iter()
                    .map(|sv| sv.iter().map(|l| l.eval(&model)).collect())
                    .collect();
                let inputs: Vec<Vec<bool>> = input_lits
                    .iter()
                    .map(|iv| iv.iter().map(|l| l.eval(&model)).collect())
                    .collect();
                if verify_counterexample(ts, k, &states, &inputs) {
                    return BmcResult::Counterexample {
                        depth: k,
                        states,
                        inputs,
                    };
                }
                return BmcResult::UnknownLimit;
            }
        }
    }

    BmcResult::SafeUpTo(config.max_depth)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ts::Circuit;

    /// 2-bit counter starting at 00; property asserts state != 11.
    fn counter_ts(bad_state_11: bool) -> TransitionSystem {
        let mut c = Circuit::new(3); // s0, s1, en
        let s0 = c.var(0).unwrap();
        let s1 = c.var(1).unwrap();
        let en = c.var(2).unwrap();
        let n_s0 = c.xor(s0, en).unwrap();
        let carry = c.and(s0, en).unwrap();
        let n_s1 = c.xor(s1, carry).unwrap();
        let prop = if bad_state_11 {
            let both = c.and(s0, s1).unwrap();
            c.not(both).unwrap()
        } else {
            c.constant(true).unwrap()
        };
        TransitionSystem {
            num_state: 2,
            num_inputs: 1,
            circuit: c,
            init: vec![false, false],
            next_state: vec![n_s0, n_s1],
            property: prop,
        }
    }

    #[test]
    fn bmc_finds_verified_counterexample_at_depth_3() {
        let ts = counter_ts(true);
        match run_bmc(
            &ts,
            BmcConfig {
                max_depth: 5,
                ..BmcConfig::default()
            },
        ) {
            BmcResult::Counterexample {
                depth,
                states,
                inputs,
            } => {
                assert_eq!(depth, 3);
                assert!(verify_counterexample(&ts, depth, &states, &inputs));
            }
            other => panic!("expected Counterexample at 3, got {other:?}"),
        }
    }

    #[test]
    fn bmc_reports_safe_up_to_depth() {
        let ts = counter_ts(true);
        assert_eq!(
            run_bmc(
                &ts,
                BmcConfig {
                    max_depth: 2,
                    ..BmcConfig::default()
                }
            ),
            BmcResult::SafeUpTo(2)
        );
        let safe_ts = counter_ts(false);
        assert_eq!(
            run_bmc(
                &safe_ts,
                BmcConfig {
                    max_depth: 6,
                    ..BmcConfig::default()
                }
            ),
            BmcResult::SafeUpTo(6)
        );
    }

    #[test]
    fn bmc_rejects_exceeding_max_depth() {
        let ts = counter_ts(false);
        assert_eq!(
            run_bmc(
                &ts,
                BmcConfig {
                    max_depth: MAX_BMC_DEPTH + 1,
                    ..BmcConfig::default()
                }
            ),
            BmcResult::UnknownLimit
        );
    }
}
