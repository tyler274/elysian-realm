//! FPGA technology mapping (`K`-LUT cut enumeration & cover mapping,
//! `DSP48E2` MAC inference, `LUTRAM`/`BRAM` inference), deterministic netlist
//! emission, and mapped-netlist truth-table equivalence verification.

use alloc::collections::BTreeMap;
use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use crate::aig::{Aig, AigNode};
use crate::ir_bridge::{BramPattern, MAX_EQUIV_INPUTS, MacPattern, SynthError};

/// Minimum supported `K`-LUT arity.
pub const MIN_LUT_K: usize = 2;
/// Maximum supported `K`-LUT arity (`64`-bit `INIT` mask).
pub const MAX_LUT_K: usize = 6;
/// Maximum candidate cuts retained per AIG node during enumeration.
pub const MAX_CUTS_PER_NODE: usize = 8;
/// Maximum `DSP48E2` multiplicand A width (bits).
pub const DSP48_MAX_A_BITS: u16 = 27;
/// Maximum `DSP48E2` multiplicand B width (bits).
pub const DSP48_MAX_B_BITS: u16 = 18;
/// Maximum `DSP48E2` accumulator width (bits).
pub const DSP48_MAX_ACC_BITS: u16 = 48;
/// Maximum bits fitting in distributed `LUTRAM` before promoting to `BRAM`.
pub const LUTRAM_MAX_BITS: u64 = 2048;
/// Capacity of one `BRAM18K` primitive in bits.
pub const BRAM18K_MAX_BITS: u64 = 18_432;
/// Capacity of one `BRAM36K` primitive in bits.
pub const BRAM36K_MAX_BITS: u64 = 36_864;

/// Pure scalar helper validating `K`-LUT arity (`2..=6`).
#[inline]
#[must_use]
pub const fn is_valid_lut_k(k: usize) -> bool {
    k >= MIN_LUT_K && k <= MAX_LUT_K
}

/// Pure scalar helper computing the number of `DSP48E2` slices required for an
/// `(a_width x b_width)` multiply with overflow-free ceiling tiling.
#[inline]
pub const fn dsp48_tile_count(
    a_width: u16,
    b_width: u16,
    acc_width: u16,
) -> Result<u32, SynthError> {
    if a_width == 0 || b_width == 0 || acc_width == 0 {
        return Err(SynthError::InvalidPattern);
    }
    let a_tiles = (a_width as u32).div_ceil(DSP48_MAX_A_BITS as u32);
    let b_tiles = (b_width as u32).div_ceil(DSP48_MAX_B_BITS as u32);
    let p = match a_tiles.checked_mul(b_tiles) {
        Some(v) => v,
        None => return Err(SynthError::Overflow),
    };
    let acc_tiles = (acc_width as u32).div_ceil(DSP48_MAX_ACC_BITS as u32);
    if acc_tiles > p { Ok(acc_tiles) } else { Ok(p) }
}

/// Mapped memory primitive class.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BramKind {
    /// Distributed LUT-based RAM (`<= 2048` bits).
    LutRam,
    /// Single 18 Kb Block RAM tile (`<= 18_432` bits).
    Bram18k,
    /// One or more 36 Kb Block RAM tiles (`> 18_432` bits).
    Bram36k,
}

/// Pure scalar memory classifier and tile-count calculator.
#[inline]
pub const fn classify_bram(
    addr_width: u16,
    data_width: u16,
) -> Result<(BramKind, u32), SynthError> {
    if addr_width == 0 || addr_width > 16 || data_width == 0 || data_width > 72 {
        return Err(SynthError::InvalidPattern);
    }
    let depth = 1u64 << addr_width;
    let total_bits = match depth.checked_mul(data_width as u64) {
        Some(v) => v,
        None => return Err(SynthError::Overflow),
    };
    if total_bits <= LUTRAM_MAX_BITS {
        Ok((BramKind::LutRam, 1))
    } else if total_bits <= BRAM18K_MAX_BITS {
        Ok((BramKind::Bram18k, 1))
    } else {
        let tiles = total_bits.div_ceil(BRAM36K_MAX_BITS);
        if tiles > u32::MAX as u64 {
            return Err(SynthError::Overflow);
        }
        Ok((BramKind::Bram36k, tiles as u32))
    }
}

/// Mapped `K`-LUT hardware cell with exact 64-bit `INIT` truth-table vector.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LutCell {
    /// AIG node ID implemented by this LUT (unique cell key).
    pub node_id: u32,
    /// Sorted leaf node IDs feeding this LUT (`len <= k`).
    pub inputs: Vec<u32>,
    /// Mapped LUT arity (`inputs.len()`, `0..=6`).
    pub k: usize,
    /// Truth-table `INIT` mask (bit `i` is output for input assignment `i`).
    pub init_mask: u64,
}

/// Mapped `DSP48E2` multiply-accumulate cell.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Dsp48Cell {
    /// Source pattern identifier.
    pub pattern_id: u32,
    /// Number of cascaded `DSP48E2` slices required.
    pub slice_count: u32,
    /// `true` if post-multiply addition/accumulation is enabled.
    pub has_add: bool,
    /// `true` if output pipeline register is enabled.
    pub has_pipeline_reg: bool,
}

/// Mapped memory macro cell (`LUTRAM`, `BRAM18K`, or `BRAM36K`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BramCell {
    /// Source pattern identifier.
    pub pattern_id: u32,
    /// Selected memory primitive class.
    pub kind: BramKind,
    /// Number of primitive tiles required.
    pub tile_count: u32,
    /// `true` for dual-port access.
    pub dual_port: bool,
    /// `true` for synchronous registered read output.
    pub sync_read: bool,
}

/// Complete technology-mapped netlist produced by [`map_aig_to_netlist`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MappedNetlist {
    /// Target `K`-LUT arity (`2..=6`).
    pub lut_k: usize,
    /// Number of primary inputs.
    pub input_count: usize,
    /// Primary input node IDs (index `i` -> node ID).
    pub input_nodes: Vec<u32>,
    /// Primary outputs as `(node_id, inverted)` pairs.
    pub outputs: Vec<(u32, bool)>,
    /// Mapped `K`-LUT cells in ascending topological `node_id` order.
    pub luts: Vec<LutCell>,
    /// Inferred `DSP48E2` macro cells.
    pub dsps: Vec<Dsp48Cell>,
    /// Inferred `LUTRAM`/`BRAM` macro cells.
    pub brams: Vec<BramCell>,
}

/// Merges two sorted leaf lists, returning `None` if union exceeds `k`.
fn merge_cut(a: &[u32], b: &[u32], k: usize) -> Option<Vec<u32>> {
    let mut out = Vec::with_capacity(k);
    let (mut i, mut j) = (0usize, 0usize);
    while i < a.len() || j < b.len() {
        let pick = match (a.get(i), b.get(j)) {
            (Some(&va), Some(&vb)) if va < vb => {
                i += 1;
                va
            }
            (Some(&va), Some(&vb)) if vb < va => {
                j += 1;
                vb
            }
            (Some(&va), Some(_)) => {
                i += 1;
                j += 1;
                va
            }
            (Some(&va), None) => {
                i += 1;
                va
            }
            (None, Some(&vb)) => {
                j += 1;
                vb
            }
            (None, None) => break,
        };
        if out.len() >= k {
            return None;
        }
        out.push(pick);
    }
    Some(out)
}

/// Computes the exact 64-bit `INIT` truth-table mask for AIG node `root` in
/// terms of cut leaves `leaves` (`leaves.len() <= MAX_LUT_K`).
fn compute_lut_init(aig: &Aig, root: u32, leaves: &[u32]) -> u64 {
    let combos = 1usize << leaves.len();
    let mut init = 0u64;
    let mut vals: BTreeMap<u32, bool> = BTreeMap::new();
    for combo in 0..combos {
        vals.clear();
        vals.insert(0, false);
        for (bit, &leaf) in leaves.iter().enumerate() {
            vals.insert(leaf, ((combo >> bit) & 1) != 0);
        }
        // Iterative post-order evaluation bounded to `root`'s cone.
        let mut stack = vec![root];
        while let Some(&nid) = stack.last() {
            if vals.contains_key(&nid) {
                stack.pop();
                continue;
            }
            if let AigNode::And(a, b) = aig.nodes[nid as usize] {
                let va = vals.get(&a.var()).copied();
                let vb = vals.get(&b.var()).copied();
                match (va, vb) {
                    (Some(ba), Some(bb)) => {
                        let out = (ba ^ a.is_compl()) && (bb ^ b.is_compl());
                        vals.insert(nid, out);
                        stack.pop();
                    }
                    _ => {
                        if va.is_none() {
                            stack.push(a.var());
                        }
                        if vb.is_none() {
                            stack.push(b.var());
                        }
                    }
                }
            } else {
                vals.insert(nid, false);
                stack.pop();
            }
        }
        if vals.get(&root).copied().unwrap_or(false) {
            init |= 1u64 << combo;
        }
    }
    init
}

/// Maps `aig` into `K`-LUTs (`2..=6`) plus inferred `DSP48E2` and `BRAM` cells.
pub fn map_aig_to_netlist(
    aig: &Aig,
    lut_k: usize,
    mac_patterns: &[MacPattern],
    bram_patterns: &[BramPattern],
) -> Result<MappedNetlist, SynthError> {
    if !is_valid_lut_k(lut_k) {
        return Err(SynthError::InvalidLutK);
    }

    let n = aig.nodes.len();
    let mut cuts: Vec<Vec<Vec<u32>>> = vec![Vec::new(); n];
    let mut best_cut: Vec<Vec<u32>> = vec![Vec::new(); n];
    let mut best_depth: Vec<usize> = vec![0usize; n];
    let mut input_nodes = Vec::with_capacity(aig.input_count);

    for (nid, node) in aig.nodes.iter().enumerate() {
        let nid_u32 = nid as u32;
        match *node {
            AigNode::Const0 => {
                cuts[nid].push(Vec::new());
            }
            AigNode::Input(_) => {
                cuts[nid].push(vec![nid_u32]);
                best_cut[nid] = vec![nid_u32];
                input_nodes.push(nid_u32);
            }
            AigNode::And(a, b) => {
                let mut node_cuts: Vec<Vec<u32>> = Vec::with_capacity(MAX_CUTS_PER_NODE);
                for ca in &cuts[a.var() as usize] {
                    for cb in &cuts[b.var() as usize] {
                        if node_cuts.len() >= MAX_CUTS_PER_NODE {
                            break;
                        }
                        if let Some(merged) = merge_cut(ca, cb, lut_k)
                            && !node_cuts.contains(&merged)
                        {
                            node_cuts.push(merged);
                        }
                    }
                }
                // Guaranteed valid non-trivial fallback: direct fanins (arity <= 2 <= lut_k).
                let direct_cut = if a.var() == b.var() {
                    vec![a.var()]
                } else if a.var() < b.var() {
                    vec![a.var(), b.var()]
                } else {
                    vec![b.var(), a.var()]
                };
                if node_cuts.is_empty() {
                    node_cuts.push(direct_cut.clone());
                }
                let unit = vec![nid_u32];
                // Choose cut minimizing output depth, breaking ties by larger
                // cut coverage (fewer LUTs). Never select `unit` as `best_cut`.
                let mut chosen = node_cuts[0].clone();
                let mut chosen_depth = chosen
                    .iter()
                    .map(|&l| best_depth[l as usize])
                    .max()
                    .unwrap_or(0)
                    + 1;
                for c in &node_cuts[1..] {
                    let d = c.iter().map(|&l| best_depth[l as usize]).max().unwrap_or(0) + 1;
                    if d < chosen_depth || (d == chosen_depth && c.len() > chosen.len()) {
                        chosen = c.clone();
                        chosen_depth = d;
                    }
                }
                best_cut[nid] = chosen;
                best_depth[nid] = chosen_depth;
                if node_cuts.len() < MAX_CUTS_PER_NODE && !node_cuts.contains(&unit) {
                    node_cuts.push(unit);
                } else if !node_cuts.contains(&unit) {
                    // Always expose the unit cut to parent nodes so deep cones can cut here.
                    node_cuts[MAX_CUTS_PER_NODE - 1] = unit;
                }
                cuts[nid] = node_cuts;
            }
        }
    }

    // Backward cover selection from primary outputs.
    let mut required: Vec<bool> = vec![false; n];
    let mut stack: Vec<u32> = Vec::new();
    for out in &aig.outputs {
        let v = out.var();
        if matches!(aig.nodes[v as usize], AigNode::And(_, _)) && !required[v as usize] {
            required[v as usize] = true;
            stack.push(v);
        }
    }
    while let Some(nid) = stack.pop() {
        for &leaf in &best_cut[nid as usize] {
            if matches!(aig.nodes[leaf as usize], AigNode::And(_, _)) && !required[leaf as usize] {
                required[leaf as usize] = true;
                stack.push(leaf);
            }
        }
    }

    let mut luts = Vec::new();
    for (nid, &is_req) in required.iter().enumerate() {
        if !is_req {
            continue;
        }
        let inputs = best_cut[nid].clone();
        let init_mask = compute_lut_init(aig, nid as u32, &inputs);
        luts.push(LutCell {
            node_id: nid as u32,
            k: inputs.len(),
            inputs,
            init_mask,
        });
    }

    let mut dsps = Vec::with_capacity(mac_patterns.len());
    for p in mac_patterns {
        let slice_count = dsp48_tile_count(p.a_width, p.b_width, p.acc_width)?;
        dsps.push(Dsp48Cell {
            pattern_id: p.id,
            slice_count,
            has_add: p.has_add,
            has_pipeline_reg: p.has_pipeline_reg,
        });
    }

    let mut brams = Vec::with_capacity(bram_patterns.len());
    for p in bram_patterns {
        let (kind, tile_count) = classify_bram(p.addr_width, p.data_width)?;
        brams.push(BramCell {
            pattern_id: p.id,
            kind,
            tile_count,
            dual_port: p.dual_port,
            sync_read: p.sync_read,
        });
    }

    let outputs = aig
        .outputs
        .iter()
        .map(|o| (o.var(), o.is_compl()))
        .collect();

    Ok(MappedNetlist {
        lut_k,
        input_count: aig.input_count,
        input_nodes,
        outputs,
        luts,
        dsps,
        brams,
    })
}

/// Evaluates all primary outputs of a mapped netlist for packed input vector
/// `in_bits`.
pub fn eval_netlist_bits(netlist: &MappedNetlist, in_bits: u64) -> Result<u64, SynthError> {
    let mut vals: BTreeMap<u32, bool> = BTreeMap::new();
    vals.insert(0, false);
    for (idx, &nid) in netlist.input_nodes.iter().enumerate() {
        vals.insert(nid, ((in_bits >> idx) & 1) != 0);
    }
    for cell in &netlist.luts {
        let mut combo = 0usize;
        for (bit, &inp) in cell.inputs.iter().enumerate() {
            let v = vals.get(&inp).copied().ok_or(SynthError::InvalidNodeRef)?;
            if v {
                combo |= 1usize << bit;
            }
        }
        let out = ((cell.init_mask >> combo) & 1) != 0;
        vals.insert(cell.node_id, out);
    }
    let mut out_bits = 0u64;
    for (idx, &(nid, inv)) in netlist.outputs.iter().enumerate() {
        let v = vals.get(&nid).copied().ok_or(SynthError::InvalidNodeRef)?;
        if v ^ inv {
            out_bits |= 1u64 << idx;
        }
    }
    Ok(out_bits)
}

/// Exhaustively verifies bit-for-bit Boolean equivalence between an [`Aig`] and
/// its mapped [`MappedNetlist`] across all `2^input_count` vectors.
pub fn verify_netlist_equiv_truth_table(
    aig: &Aig,
    netlist: &MappedNetlist,
) -> Result<(), SynthError> {
    if aig.input_count != netlist.input_count || aig.outputs.len() != netlist.outputs.len() {
        return Err(SynthError::EquivalenceMismatch);
    }
    if aig.input_count > MAX_EQUIV_INPUTS {
        return Err(SynthError::TooManyEquivInputs);
    }
    let total = 1u64 << aig.input_count;
    for vec in 0..total {
        if aig.eval_bits(vec) != eval_netlist_bits(netlist, vec)? {
            return Err(SynthError::EquivalenceMismatch);
        }
    }
    Ok(())
}

/// Emits a canonical, deterministic text netlist (`ELYSIAN_NETLIST v1`).
#[must_use]
pub fn emit_netlist(netlist: &MappedNetlist) -> String {
    let mut out = format!("ELYSIAN_NETLIST v1\nLUT_K {}\nINPUTS", netlist.lut_k);
    for &inp in &netlist.input_nodes {
        out.push_str(&format!(" n{inp}"));
    }
    out.push('\n');
    for cell in &netlist.luts {
        out.push_str(&format!(
            "LUT{} n{} INIT=0x{:016x}",
            cell.k, cell.node_id, cell.init_mask
        ));
        for &inp in &cell.inputs {
            out.push_str(&format!(" n{inp}"));
        }
        out.push('\n');
    }
    for dsp in &netlist.dsps {
        out.push_str(&format!(
            "DSP48E2 id={} slices={} add={} reg={}\n",
            dsp.pattern_id,
            dsp.slice_count,
            u8::from(dsp.has_add),
            u8::from(dsp.has_pipeline_reg),
        ));
    }
    for bram in &netlist.brams {
        let kind = match bram.kind {
            BramKind::LutRam => "LUTRAM",
            BramKind::Bram18k => "BRAM18K",
            BramKind::Bram36k => "BRAM36K",
        };
        out.push_str(&format!(
            "{kind} id={} tiles={} dp={} sync={}\n",
            bram.pattern_id,
            bram.tile_count,
            u8::from(bram.dual_port),
            u8::from(bram.sync_read),
        ));
    }
    out.push_str("OUTPUTS");
    for &(nid, inv) in &netlist.outputs {
        let mark = if inv { "!" } else { "" };
        out.push_str(&format!(" {mark}n{nid}"));
    }
    out.push('\n');
    out
}
