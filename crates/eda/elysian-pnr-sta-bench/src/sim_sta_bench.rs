//! IEEE 4-state simulation (`85A`, `DAB-1439`), exhaustive combinational LEC
//! miter (`85B`, `DAB-1440`), and dual-corner MCMM STA slack propagation
//! (`85E`, `DAB-1443`) micro-benchmarks.

use core::hint::black_box;
use std::path::Path;
use std::time::Instant;

use crate::stats::{LatencySummary, summarize_samples_ns};

/// Number of logic stages simulated in the 4-state benchmark chain.
pub const MAX_SIM_STAGES: usize = 64;

/// Number of nodes in the bounded MCMM timing DAG.
pub const MAX_STA_NODES: usize = 64;

/// IEEE 1364 4-state scalar value (`0`, `1`, `X`, `Z`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Bit4 {
    /// Logic low.
    Zero = 0,
    /// Logic high.
    One = 1,
    /// Unknown / contention.
    X = 2,
    /// High-impedance.
    Z = 3,
}

/// Tri-state wire resolution over [`Bit4`]; idempotent and commutative.
#[must_use]
pub const fn resolve4(a: Bit4, b: Bit4) -> Bit4 {
    match (a, b) {
        (Bit4::Z, v) | (v, Bit4::Z) => v,
        (Bit4::Zero, Bit4::Zero) => Bit4::Zero,
        (Bit4::One, Bit4::One) => Bit4::One,
        _ => Bit4::X,
    }
}

/// 4-state logic AND gate (`0` dominates `X`/`Z`).
#[must_use]
pub const fn and4(a: Bit4, b: Bit4) -> Bit4 {
    match (a, b) {
        (Bit4::Zero, _) | (_, Bit4::Zero) => Bit4::Zero,
        (Bit4::One, Bit4::One) => Bit4::One,
        _ => Bit4::X,
    }
}

/// Benchmarks evaluating a 64-stage 4-state logic pipeline over 16 cycles.
#[must_use]
pub fn run_sim_4state_bench(iters: usize, warmup: usize) -> LatencySummary {
    let eval_run = |seed: u8| {
        let mut state = [Bit4::Zero; MAX_SIM_STAGES];
        for cycle in 0..16u8 {
            let inp = match (seed.wrapping_add(cycle)) & 3 {
                0 => Bit4::Zero,
                1 => Bit4::One,
                2 => Bit4::X,
                _ => Bit4::Z,
            };
            let mut prev = resolve4(inp, Bit4::One);
            for slot in &mut state {
                let next = and4(prev, resolve4(*slot, Bit4::One));
                *slot = next;
                prev = next;
            }
        }
        black_box(state[MAX_SIM_STAGES - 1])
    };
    for i in 0..warmup {
        let _ = eval_run(i as u8);
    }
    let mut samples = Vec::with_capacity(iters);
    for i in 0..iters {
        let t0 = Instant::now();
        let _ = eval_run(i as u8);
        samples.push(t0.elapsed().as_nanos() as u64);
    }
    summarize_samples_ns(&samples).expect("iters > 0")
}

/// Evaluates an exhaustive 6-input combinational XOR miter checking
/// De Morgan equivalence `!(a & b) & (c | d) & (e ^ f)` vs expanded form.
#[must_use]
pub fn check_6input_lec_miter() -> bool {
    for m in 0..64u8 {
        let a = (m & 1) != 0;
        let b = (m & 2) != 0;
        let c = (m & 4) != 0;
        let d = (m & 8) != 0;
        let e = (m & 16) != 0;
        let f = (m & 32) != 0;
        let spec = !(a && b) && (c || d) && (e ^ f);
        let imp = ((!a) || (!b)) && !(!c && !d) && ((e && !f) || (!e && f));
        if spec ^ imp {
            return false;
        }
    }
    true
}

/// Benchmarks exhaustive 64-minterm 6-input combinational XOR miter LEC.
#[must_use]
pub fn run_lec_miter_bench(iters: usize, warmup: usize) -> LatencySummary {
    for _ in 0..warmup {
        debug_assert!(check_6input_lec_miter());
    }
    let mut samples = Vec::with_capacity(iters);
    for _ in 0..iters {
        let t0 = Instant::now();
        let eq = black_box(check_6input_lec_miter());
        samples.push(t0.elapsed().as_nanos() as u64);
        debug_assert!(eq);
    }
    summarize_samples_ns(&samples).expect("iters > 0")
}

/// Timing summary produced by [`compute_chain_slack_ps`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StaSummary {
    /// Worst negative setup slack in picoseconds.
    pub wns_ps: i64,
    /// Total negative setup slack in picoseconds.
    pub tns_ps: i64,
    /// Worst hold slack in picoseconds.
    pub whs_ps: i64,
}

/// Computes setup/hold slack for a bounded topological chain of `len <= 64`
/// cells with saturating integer picosecond arithmetic.
#[must_use]
pub fn compute_chain_slack_ps(delays_ps: &[i64], period_ps: i64, hold_req_ps: i64) -> StaSummary {
    let mut arrival: i64 = 0;
    let mut wns = i64::MAX;
    let mut tns: i64 = 0;
    let mut whs = i64::MAX;
    for &d in delays_ps.iter().take(MAX_STA_NODES) {
        arrival = arrival.saturating_add(d.max(0));
        let setup_slack = period_ps.saturating_sub(arrival);
        if setup_slack < wns {
            wns = setup_slack;
        }
        if setup_slack < 0 {
            tns = tns.saturating_add(setup_slack);
        }
        let hold_slack = arrival.saturating_sub(hold_req_ps);
        if hold_slack < whs {
            whs = hold_slack;
        }
    }
    if delays_ps.is_empty() {
        StaSummary {
            wns_ps: 0,
            tns_ps: 0,
            whs_ps: 0,
        }
    } else {
        StaSummary {
            wns_ps: wns,
            tns_ps: tns,
            whs_ps: whs,
        }
    }
}

/// Benchmarks dual-corner (`slow` + `fast`) MCMM STA propagation across 64 stages.
#[must_use]
pub fn run_sta_mcmm_bench(iters: usize, warmup: usize) -> LatencySummary {
    let slow: Vec<i64> = (0..MAX_STA_NODES).map(|i| 45 + ((i as i64) % 7)).collect();
    let fast: Vec<i64> = (0..MAX_STA_NODES).map(|i| 28 + ((i as i64) % 5)).collect();
    let run_once = || {
        let s = compute_chain_slack_ps(black_box(&slow), 3_500, 15);
        let f = compute_chain_slack_ps(black_box(&fast), 3_500, 15);
        black_box((s.wns_ps, s.tns_ps, f.whs_ps))
    };
    for _ in 0..warmup {
        let _ = run_once();
    }
    let mut samples = Vec::with_capacity(iters);
    for _ in 0..iters {
        let t0 = Instant::now();
        let _ = run_once();
        samples.push(t0.elapsed().as_nanos() as u64);
    }
    summarize_samples_ns(&samples).expect("iters > 0")
}

/// Safely checks whether an external CLI tool exists on `PATH` without a shell.
#[must_use]
pub fn detect_external_tool(name: &str) -> bool {
    if name.is_empty() || name.contains('/') || name.contains('\0') {
        return false;
    }
    let Some(path_var) = std::env::var_os("PATH") else {
        return false;
    };
    for dir in std::env::split_paths(&path_var) {
        if Path::new(&dir).join(name).is_file() {
            return true;
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bit4_lec_and_sta_work() {
        assert_eq!(resolve4(Bit4::Z, Bit4::One), Bit4::One);
        assert_eq!(resolve4(Bit4::Zero, Bit4::One), Bit4::X);
        assert_eq!(and4(Bit4::Zero, Bit4::X), Bit4::Zero);
        assert!(check_6input_lec_miter());
        let s = compute_chain_slack_ps(&[100, 150, 200], 400, 50);
        assert_eq!(s.wns_ps, -50);
        assert_eq!(s.tns_ps, -50);
        assert_eq!(s.whs_ps, 50);
        assert!(!detect_external_tool(""));
        assert!(!detect_external_tool("a/b"));
    }
}
