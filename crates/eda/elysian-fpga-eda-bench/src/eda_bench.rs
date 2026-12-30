//! Clean-room bounded And-Inverter Graph (AIG) strashing and 6-input
//! truth-table equivalence micro-benchmark (`DAB-1437`, `DAB-1438`).

use core::hint::black_box;
use std::path::Path;
use std::time::Instant;

use crate::stats::{LatencySummary, summarize_samples_ns};

/// Maximum number of nodes permitted in [`AigGraph`] to bound allocation.
pub const MAX_AIG_NODES: usize = 4096;

/// Literal encoding constant `0`.
pub const LIT_FALSE: u32 = 0;

/// Literal encoding constant `1`.
pub const LIT_TRUE: u32 = 1;

/// Structural AND node with two complemented literals (`lhs <= rhs`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AigAnd {
    /// Smaller canonical operand literal.
    pub lhs: u32,
    /// Larger canonical operand literal.
    pub rhs: u32,
}

/// Bounded clean-room AIG with constant propagation and structural hashing.
#[derive(Clone, Debug)]
pub struct AigGraph {
    num_inputs: usize,
    nodes: Vec<AigAnd>,
}

impl AigGraph {
    /// Creates an empty AIG with `num_inputs` primary inputs (`<= 64`).
    #[must_use]
    pub fn new(num_inputs: usize) -> Option<Self> {
        if num_inputs > 64 {
            return None;
        }
        Some(Self {
            num_inputs,
            nodes: Vec::new(),
        })
    }

    /// Returns the literal representing primary input `idx`.
    #[must_use]
    pub const fn input_lit(&self, idx: usize) -> Option<u32> {
        if idx >= self.num_inputs {
            return None;
        }
        Some(((idx as u32) + 1) << 1)
    }

    /// Negates a literal by flipping its complement bit (`bit 0`).
    #[must_use]
    pub const fn neg(lit: u32) -> u32 {
        lit ^ 1
    }

    /// Returns the total number of internal AND nodes currently stored.
    #[must_use]
    pub fn and_count(&self) -> usize {
        self.nodes.len()
    }

    /// Adds an AND gate with constant folding, identity/complement collapse,
    /// and structural sharing within [`MAX_AIG_NODES`].
    pub fn add_and(&mut self, a: u32, b: u32) -> Option<u32> {
        if a == LIT_FALSE || b == LIT_FALSE {
            return Some(LIT_FALSE);
        }
        if a == LIT_TRUE {
            return Some(b);
        }
        if b == LIT_TRUE {
            return Some(a);
        }
        if a == b {
            return Some(a);
        }
        if a == (b ^ 1) {
            return Some(LIT_FALSE);
        }
        let (lhs, rhs) = if a <= b { (a, b) } else { (b, a) };
        let gate = AigAnd { lhs, rhs };
        for (idx, existing) in self.nodes.iter().enumerate() {
            if *existing == gate {
                let var = (self.num_inputs + 1 + idx) as u32;
                return Some(var << 1);
            }
        }
        if self.nodes.len() >= MAX_AIG_NODES {
            return None;
        }
        let var = (self.num_inputs + 1 + self.nodes.len()) as u32;
        self.nodes.push(gate);
        Some(var << 1)
    }

    /// Evaluates the 6-input truth table bitmask (`64` minterms) for `lit`.
    /// Returns `None` if `num_inputs > 6` or a referenced node is out of range.
    #[must_use]
    pub fn eval_truth_table_6(&self, lit: u32) -> Option<u64> {
        if self.num_inputs > 6 {
            return None;
        }
        let mut cache = vec![0u64; 1 + self.num_inputs + self.nodes.len()];
        cache[0] = 0u64;
        for inp in 0..self.num_inputs {
            let mut mask = 0u64;
            for minterm in 0..64u32 {
                if ((minterm >> inp) & 1) != 0 {
                    mask |= 1u64 << minterm;
                }
            }
            cache[1 + inp] = mask;
        }
        let read_lit = |cache: &[u64], l: u32| -> Option<u64> {
            let var = (l >> 1) as usize;
            let val = *cache.get(var)?;
            Some(if (l & 1) != 0 { !val } else { val })
        };
        for (idx, g) in self.nodes.iter().enumerate() {
            let lv = read_lit(&cache, g.lhs)?;
            let rv = read_lit(&cache, g.rhs)?;
            cache[1 + self.num_inputs + idx] = lv & rv;
        }
        read_lit(&cache, lit)
    }
}

/// Benchmarks building and strashing a redundant 6-input mux/majority cone,
/// checking exact truth-table equivalence.
/// Returns `(latency_summary, raw_gate_ops, strashed_and_nodes)`.
#[must_use]
pub fn run_aig_strash_bench(iters: usize, warmup: usize) -> (LatencySummary, usize, usize) {
    let build_once = || {
        let mut g = AigGraph::new(6).expect("valid inputs");
        let a = g.input_lit(0).expect("a");
        let b = g.input_lit(1).expect("b");
        let c = g.input_lit(2).expect("c");
        let d = g.input_lit(3).expect("d");
        let e = g.input_lit(4).expect("e");
        let f = g.input_lit(5).expect("f");
        let mut raw_ops = 0usize;

        // Redundant constant folds and duplicate subtrees
        let ab1 = g.add_and(a, b).expect("ab1");
        raw_ops += 1;
        let ab2 = g.add_and(b, a).expect("ab2");
        raw_ops += 1;
        let _const_dead = g.add_and(c, AigGraph::neg(c)).expect("dead");
        raw_ops += 1;
        let ab_true = g.add_and(ab1, LIT_TRUE).expect("id");
        raw_ops += 1;
        let cd = g.add_and(c, d).expect("cd");
        raw_ops += 1;
        let cd_dup = g.add_and(d, c).expect("cd_dup");
        raw_ops += 1;
        let ef = g.add_and(e, f).expect("ef");
        raw_ops += 1;
        let left = g.add_and(ab2, ab_true).expect("left");
        raw_ops += 1;
        let right = g.add_and(cd, cd_dup).expect("right");
        raw_ops += 1;
        let top1 = g.add_and(left, right).expect("top1");
        raw_ops += 1;
        let root = g.add_and(top1, ef).expect("root");
        raw_ops += 1;

        let tt = g.eval_truth_table_6(root).expect("tt");
        debug_assert_eq!(tt, 1u64 << 63);
        (black_box(tt), raw_ops, g.and_count())
    };

    let mut raw_out = 0usize;
    let mut strashed_out = 0usize;
    for _ in 0..warmup {
        let (_, r, s) = build_once();
        raw_out = r;
        strashed_out = s;
    }
    let mut samples = Vec::with_capacity(iters);
    for _ in 0..iters {
        let t0 = Instant::now();
        let (_, r, s) = build_once();
        samples.push(t0.elapsed().as_nanos() as u64);
        raw_out = r;
        strashed_out = s;
    }
    (
        summarize_samples_ns(&samples).expect("iters > 0"),
        raw_out,
        strashed_out,
    )
}

/// Checks whether an external CLI tool exists on `PATH` without spawning a shell.
#[must_use]
pub fn detect_external_tool(name: &str) -> bool {
    if name.is_empty() || name.contains('/') || name.contains('\0') {
        return false;
    }
    let Some(path_var) = std::env::var_os("PATH") else {
        return false;
    };
    for dir in std::env::split_paths(&path_var) {
        let candidate = Path::new(&dir).join(name);
        if candidate.is_file() {
            return true;
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strash_and_truth_table_match_expected() {
        let (_, raw_ops, strashed) = run_aig_strash_bench(4, 1);
        assert_eq!(raw_ops, 11);
        assert_eq!(strashed, 5);
        assert!(!detect_external_tool(""));
        assert!(!detect_external_tool("bad/name"));
    }
}
