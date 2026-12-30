//! And-Inverter Graph (AIG) and Majority-Inverter Graph (MIG) optimizer with
//! structural hashing (strashing), constant propagation, De Morgan inversion
//! folding, iterative dead-code elimination (DCE), bounded balanced-tree depth
//! rewriting, exhaustive truth-table equivalence verification, and lock-free
//! [`AtomicSynthStats`].

use alloc::collections::BTreeMap;
use alloc::vec;
use alloc::vec::Vec;

#[cfg(not(all(test, loom)))]
use core::sync::atomic::{AtomicU64, Ordering};
#[cfg(all(test, loom))]
use loom::sync::atomic::{AtomicU64, Ordering};

use crate::ir_bridge::{MAX_EQUIV_INPUTS, MAX_IR_NODES, NetSignal, SynthDesign, SynthError};

/// Maximum fanin collected during a single balanced AND-tree rewrite.
pub const MAX_REWRITE_FANIN: usize = 16;
/// Maximum node count accepted inside an optimized AIG.
pub const MAX_AIG_NODES: usize = 8192;
/// Maximum jobs counter packed in [`AtomicSynthStats`] (32-bit field).
pub const MAX_SYNTH_JOBS: u32 = 0xFFFF_FFFF;
/// Phase bit indicating an absorbing equivalence failure in [`AtomicSynthStats`].
pub const STATS_EQUIV_FAILED_BIT: u64 = 0x8000_0000_0000_0000;

/// Complemented edge literal: `(node_id << 1) | inverted`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AigLit(pub u32);

impl AigLit {
    /// Constant logic `0` literal (`node 0`, uncomplemented).
    pub const CONST0: Self = Self(0);
    /// Constant logic `1` literal (`node 0`, complemented).
    pub const CONST1: Self = Self(1);

    /// Packs `(node_id, inverted)` into an [`AigLit`].
    #[inline]
    #[must_use]
    pub const fn make(node_id: u32, inverted: bool) -> Self {
        Self((node_id << 1) | (inverted as u32))
    }

    /// Returns the underlying node index.
    #[inline]
    #[must_use]
    pub const fn var(self) -> u32 {
        self.0 >> 1
    }

    /// Returns `true` when this literal carries a complement inverter bit.
    #[inline]
    #[must_use]
    pub const fn is_compl(self) -> bool {
        (self.0 & 1) != 0
    }

    /// Flips the complement bit of this literal.
    #[inline]
    #[must_use]
    pub const fn not(self) -> Self {
        Self(self.0 ^ 1)
    }
}

/// Internal AIG node kind.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AigNode {
    /// Constant `0` anchor (always at index `0`).
    Const0,
    /// Primary input node with zero-based input index.
    Input(u32),
    /// Two-input AND gate over canonicalized literals `(a <= b)`.
    And(AigLit, AigLit),
}

/// Pure scalar truth-table check matching strashed AND simplification rules.
#[inline]
#[must_use]
pub const fn simplify_and_const(a: AigLit, b: AigLit) -> Option<AigLit> {
    if a.0 == AigLit::CONST0.0 || b.0 == AigLit::CONST0.0 {
        return Some(AigLit::CONST0);
    }
    if a.0 == AigLit::CONST1.0 {
        return Some(b);
    }
    if b.0 == AigLit::CONST1.0 {
        return Some(a);
    }
    if a.0 == b.0 {
        return Some(a);
    }
    if a.0 == b.not().0 {
        return Some(AigLit::CONST0);
    }
    None
}

/// Strashed, bounded And-Inverter Graph (AIG).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Aig {
    /// Number of primary inputs.
    pub input_count: usize,
    /// Topologically ordered nodes (`nodes[0] == Const0`).
    pub nodes: Vec<AigNode>,
    /// Primary output literals.
    pub outputs: Vec<AigLit>,
    /// Structural hash table for two-input AND canonicalization.
    strash: BTreeMap<(AigLit, AigLit), u32>,
    /// Input node IDs indexed by primary input index.
    inputs: Vec<AigLit>,
}

impl Aig {
    /// Creates an empty AIG with `input_count` primary input nodes.
    pub fn new(input_count: usize) -> Result<Self, SynthError> {
        if input_count > MAX_IR_NODES {
            return Err(SynthError::TooManyInputs);
        }
        let mut nodes = Vec::with_capacity(input_count + 1);
        nodes.push(AigNode::Const0);
        let mut inputs = Vec::with_capacity(input_count);
        for i in 0..input_count {
            let id = u32::try_from(nodes.len()).map_err(|_| SynthError::Overflow)?;
            let idx = u32::try_from(i).map_err(|_| SynthError::Overflow)?;
            nodes.push(AigNode::Input(idx));
            inputs.push(AigLit::make(id, false));
        }
        Ok(Self {
            input_count,
            nodes,
            outputs: Vec::new(),
            strash: BTreeMap::new(),
            inputs,
        })
    }

    /// Returns the literal corresponding to primary input `idx`.
    pub fn input_lit(&self, idx: usize) -> Result<AigLit, SynthError> {
        self.inputs
            .get(idx)
            .copied()
            .ok_or(SynthError::InvalidInputIndex)
    }

    /// Returns the number of live two-input AND gates in the graph.
    #[must_use]
    pub fn and_count(&self) -> usize {
        self.nodes
            .iter()
            .filter(|n| matches!(n, AigNode::And(_, _)))
            .count()
    }

    /// Computes the maximum AND-gate depth across all primary outputs.
    #[must_use]
    pub fn max_depth(&self) -> usize {
        let mut depths = vec![0usize; self.nodes.len()];
        for (i, node) in self.nodes.iter().enumerate() {
            if let AigNode::And(a, b) = *node {
                let da = depths[a.var() as usize];
                let db = depths[b.var() as usize];
                depths[i] = da.max(db) + 1;
            }
        }
        self.outputs
            .iter()
            .map(|o| depths[o.var() as usize])
            .max()
            .unwrap_or(0)
    }

    /// Adds a canonical, structurally hashed two-input AND gate.
    pub fn and(&mut self, a: AigLit, b: AigLit) -> Result<AigLit, SynthError> {
        if let Some(simplified) = simplify_and_const(a, b) {
            return Ok(simplified);
        }
        let (x, y) = if a.0 <= b.0 { (a, b) } else { (b, a) };
        if let Some(&existing) = self.strash.get(&(x, y)) {
            return Ok(AigLit::make(existing, false));
        }
        if self.nodes.len() >= MAX_AIG_NODES {
            return Err(SynthError::TooManyNodes);
        }
        let id = u32::try_from(self.nodes.len()).map_err(|_| SynthError::Overflow)?;
        self.nodes.push(AigNode::And(x, y));
        self.strash.insert((x, y), id);
        Ok(AigLit::make(id, false))
    }

    /// Adds a two-input OR gate via De Morgan: `or(a, b) = !and(!a, !b)`.
    pub fn or(&mut self, a: AigLit, b: AigLit) -> Result<AigLit, SynthError> {
        Ok(self.and(a.not(), b.not())?.not())
    }

    /// Adds a two-input XOR gate.
    pub fn xor(&mut self, a: AigLit, b: AigLit) -> Result<AigLit, SynthError> {
        if a.0 == b.0 {
            return Ok(AigLit::CONST0);
        }
        if a.0 == b.not().0 {
            return Ok(AigLit::CONST1);
        }
        let t1 = self.and(a, b.not())?;
        let t2 = self.and(a.not(), b)?;
        self.or(t1, t2)
    }

    /// Adds a 2:1 multiplexer `if sel { t } else { e }`.
    pub fn mux(&mut self, sel: AigLit, t: AigLit, e: AigLit) -> Result<AigLit, SynthError> {
        if sel.0 == AigLit::CONST1.0 {
            return Ok(t);
        }
        if sel.0 == AigLit::CONST0.0 {
            return Ok(e);
        }
        if t.0 == e.0 {
            return Ok(t);
        }
        let a = self.and(sel, t)?;
        let b = self.and(sel.not(), e)?;
        self.or(a, b)
    }

    /// Adds an MIG 3-input majority gate with algebraic simplification.
    pub fn maj3(&mut self, a: AigLit, b: AigLit, c: AigLit) -> Result<AigLit, SynthError> {
        if a.0 == b.0 {
            return Ok(a);
        }
        if a.0 == c.0 {
            return Ok(a);
        }
        if b.0 == c.0 {
            return Ok(b);
        }
        if a.0 == b.not().0 {
            return Ok(c);
        }
        if a.0 == c.not().0 {
            return Ok(b);
        }
        if b.0 == c.not().0 {
            return Ok(a);
        }
        let ab = self.and(a, b)?;
        let ac = self.and(a, c)?;
        let bc = self.and(b, c)?;
        let ab_ac = self.or(ab, ac)?;
        self.or(ab_ac, bc)
    }

    /// Lowers a validated [`SynthDesign`] into a strashed [`Aig`].
    pub fn from_design(design: &SynthDesign) -> Result<Self, SynthError> {
        design.validate()?;
        let mut aig = Self::new(design.input_count)?;
        let mut map: Vec<AigLit> = Vec::with_capacity(design.nodes.len());
        for sig in &design.nodes {
            let lit = match *sig {
                NetSignal::Const0 => AigLit::CONST0,
                NetSignal::Const1 => AigLit::CONST1,
                NetSignal::Input(i) => aig.input_lit(i as usize)?,
                NetSignal::Not(a) => map[a as usize].not(),
                NetSignal::And(a, b) => aig.and(map[a as usize], map[b as usize])?,
                NetSignal::Or(a, b) => aig.or(map[a as usize], map[b as usize])?,
                NetSignal::Xor(a, b) => aig.xor(map[a as usize], map[b as usize])?,
                NetSignal::Mux {
                    sel,
                    if_true,
                    if_false,
                } => aig.mux(
                    map[sel as usize],
                    map[if_true as usize],
                    map[if_false as usize],
                )?,
                NetSignal::Maj3(a, b, c) => {
                    aig.maj3(map[a as usize], map[b as usize], map[c as usize])?
                }
            };
            map.push(lit);
        }
        for &o in &design.outputs {
            aig.outputs.push(map[o as usize]);
        }
        Ok(aig)
    }

    /// Runs iterative dead-code elimination (DCE), retaining only `Const0`,
    /// primary inputs, and AND nodes reachable from `outputs`.
    pub fn dce(&self) -> Result<Self, SynthError> {
        let mut live = vec![false; self.nodes.len()];
        live[0] = true;
        for lit in &self.inputs {
            live[lit.var() as usize] = true;
        }
        let mut stack: Vec<usize> = self.outputs.iter().map(|o| o.var() as usize).collect();
        while let Some(nid) = stack.pop() {
            if live[nid] {
                continue;
            }
            live[nid] = true;
            if let AigNode::And(a, b) = self.nodes[nid] {
                stack.push(a.var() as usize);
                stack.push(b.var() as usize);
            }
        }

        let mut next = Self::new(self.input_count)?;
        let mut remap = vec![AigLit::CONST0; self.nodes.len()];
        for (i, lit) in self.inputs.iter().enumerate() {
            remap[lit.var() as usize] = next.inputs[i];
        }
        for (nid, node) in self.nodes.iter().enumerate() {
            if !live[nid] {
                continue;
            }
            if let AigNode::And(a, b) = *node {
                let ra = remap[a.var() as usize];
                let rb = remap[b.var() as usize];
                let na = if a.is_compl() { ra.not() } else { ra };
                let nb = if b.is_compl() { rb.not() } else { rb };
                remap[nid] = next.and(na, nb)?;
            }
        }
        for out in &self.outputs {
            let ro = remap[out.var() as usize];
            next.outputs
                .push(if out.is_compl() { ro.not() } else { ro });
        }
        Ok(next)
    }

    /// Rewrites associative AND chains into minimum-depth balanced binary trees
    /// (bounded fanin [`MAX_REWRITE_FANIN`]) and finishes with [`Self::dce`].
    pub fn balance(&self) -> Result<Self, SynthError> {
        let mut fanout = vec![0u32; self.nodes.len()];
        for node in &self.nodes {
            if let AigNode::And(a, b) = *node {
                fanout[a.var() as usize] = fanout[a.var() as usize].saturating_add(1);
                fanout[b.var() as usize] = fanout[b.var() as usize].saturating_add(1);
            }
        }
        for out in &self.outputs {
            fanout[out.var() as usize] = fanout[out.var() as usize].saturating_add(1);
        }

        let mut next = Self::new(self.input_count)?;
        let mut remap = vec![AigLit::CONST0; self.nodes.len()];
        let mut depths = vec![0usize; self.nodes.len()];
        for (i, lit) in self.inputs.iter().enumerate() {
            remap[lit.var() as usize] = next.inputs[i];
        }

        for (nid, node) in self.nodes.iter().enumerate() {
            let AigNode::And(_, _) = *node else {
                continue;
            };
            let mut leaves: Vec<AigLit> = Vec::new();
            let mut work: Vec<AigLit> = vec![AigLit::make(nid as u32, false)];
            while let Some(cur) = work.pop() {
                if !cur.is_compl()
                    && let AigNode::And(a, b) = self.nodes[cur.var() as usize]
                    && (cur.var() as usize == nid || fanout[cur.var() as usize] == 1)
                    && leaves.len() + work.len() + 2 <= MAX_REWRITE_FANIN
                {
                    work.push(a);
                    work.push(b);
                    continue;
                }
                let r = remap[cur.var() as usize];
                let mapped = if cur.is_compl() { r.not() } else { r };
                leaves.push(mapped);
            }
            // Sort by current depth (ascending) for Huffman-style balanced pairing.
            leaves.sort_by_key(|l| {
                let v = l.var() as usize;
                depths.get(v).copied().unwrap_or(0)
            });
            while leaves.len() > 1 {
                let mut paired = Vec::with_capacity(leaves.len().div_ceil(2));
                let mut i = 0;
                while i + 1 < leaves.len() {
                    let g = next.and(leaves[i], leaves[i + 1])?;
                    let v = g.var() as usize;
                    if v >= depths.len() {
                        depths.resize(v + 1, 0);
                    }
                    let da = depths.get(leaves[i].var() as usize).copied().unwrap_or(0);
                    let db = depths
                        .get(leaves[i + 1].var() as usize)
                        .copied()
                        .unwrap_or(0);
                    depths[v] = da.max(db) + 1;
                    paired.push(g);
                    i += 2;
                }
                if i < leaves.len() {
                    paired.push(leaves[i]);
                }
                leaves = paired;
            }
            remap[nid] = leaves[0];
        }
        for out in &self.outputs {
            let ro = remap[out.var() as usize];
            next.outputs
                .push(if out.is_compl() { ro.not() } else { ro });
        }
        next.dce()
    }

    /// Evaluates every primary output bit of the AIG for input vector `in_bits`.
    #[must_use]
    pub fn eval_bits(&self, in_bits: u64) -> u64 {
        let mut vals = vec![false; self.nodes.len()];
        for (nid, node) in self.nodes.iter().enumerate() {
            vals[nid] = match *node {
                AigNode::Const0 => false,
                AigNode::Input(idx) => ((in_bits >> idx) & 1) != 0,
                AigNode::And(a, b) => {
                    let va = vals[a.var() as usize] ^ a.is_compl();
                    let vb = vals[b.var() as usize] ^ b.is_compl();
                    va && vb
                }
            };
        }
        let mut out_bits = 0u64;
        for (idx, out) in self.outputs.iter().enumerate() {
            if vals[out.var() as usize] ^ out.is_compl() {
                out_bits |= 1u64 << idx;
            }
        }
        out_bits
    }
}

/// Exhaustively verifies bit-for-bit Boolean equivalence between `design` and
/// `aig` across all `2^input_count` input vectors (`input_count <= MAX_EQUIV_INPUTS`).
pub fn verify_equiv_truth_table(design: &SynthDesign, aig: &Aig) -> Result<(), SynthError> {
    design.validate()?;
    if design.input_count != aig.input_count || design.outputs.len() != aig.outputs.len() {
        return Err(SynthError::EquivalenceMismatch);
    }
    if design.input_count > MAX_EQUIV_INPUTS {
        return Err(SynthError::TooManyEquivInputs);
    }
    let total = 1u64 << design.input_count;
    for vec in 0..total {
        if design.eval_bits(vec)? != aig.eval_bits(vec) {
            return Err(SynthError::EquivalenceMismatch);
        }
    }
    Ok(())
}

/// Packs `(equiv_failed, jobs_completed)` into a single `u64` atomic word.
#[inline]
#[must_use]
pub const fn pack_stats(equiv_failed: bool, jobs_completed: u32) -> u64 {
    let flag = if equiv_failed {
        STATS_EQUIV_FAILED_BIT
    } else {
        0
    };
    flag | (jobs_completed as u64)
}

/// Unpacks `(equiv_failed, jobs_completed)` from a single `u64` atomic word.
#[inline]
#[must_use]
pub const fn unpack_stats(word: u64) -> (bool, u32) {
    (
        (word & STATS_EQUIV_FAILED_BIT) != 0,
        (word & (MAX_SYNTH_JOBS as u64)) as u32,
    )
}

/// Single-word lock-free synthesis job & equivalence-failure telemetry latch.
///
/// The `equiv_failed` flag is absorbing: once set, subsequent completions never
/// clear it.
pub struct AtomicSynthStats {
    state: AtomicU64,
}

impl AtomicSynthStats {
    /// Creates a clean statistics word with zero completed jobs.
    #[must_use]
    pub fn new() -> Self {
        Self {
            state: AtomicU64::new(0),
        }
    }

    /// Reads `(equiv_failed, jobs_completed)` with `Acquire` ordering.
    #[inline]
    #[must_use]
    pub fn snapshot(&self) -> (bool, u32) {
        unpack_stats(self.state.load(Ordering::Acquire))
    }

    /// Atomically records one completed synthesis job (saturating at `u32::MAX`).
    pub fn record_job_ok(&self) {
        let mut cur = self.state.load(Ordering::Acquire);
        loop {
            let (failed, jobs) = unpack_stats(cur);
            let next = pack_stats(failed, jobs.saturating_add(1));
            match self
                .state
                .compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Acquire)
            {
                Ok(_) => return,
                Err(obs) => cur = obs,
            }
        }
    }

    /// Atomically latches an absorbing equivalence mismatch failure.
    pub fn latch_equiv_failure(&self) {
        self.state
            .fetch_or(STATS_EQUIV_FAILED_BIT, Ordering::AcqRel);
    }
}

impl Default for AtomicSynthStats {
    fn default() -> Self {
        Self::new()
    }
}
