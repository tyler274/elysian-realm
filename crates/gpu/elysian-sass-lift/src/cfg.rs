//! Bounded structured CFG builder with `BSSY`/`BSYNC` reconvergence and
//! reducibility checking for clean-room SASS instruction streams.

use alloc::collections::BTreeSet;
use alloc::vec;
use alloc::vec::Vec;
use elysian_sass_decode::SASS_INST_BYTES;
use elysian_sass_ir::{PredGuard, SassInstruction, SassOpcode, SassOperand};

use crate::{LiftError, MAX_CFG_BLOCKS, MAX_STRUCTURED_CFG_DEPTH};

/// Zero-based basic-block identifier inside a [`ControlFlowGraph`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct BlockId(pub u32);

/// Terminator describing how control leaves a basic block.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Terminator {
    /// Unconditional transfer to `target`.
    Branch {
        /// Destination block.
        target: BlockId,
    },
    /// Predicated transfer to `then_target` when `guard` holds, else `else_target`.
    CondBranch {
        /// Guard predicate evaluated at the end of the block.
        guard: PredGuard,
        /// Target taken when `guard` evaluates to `true`.
        then_target: BlockId,
        /// Target taken when `guard` evaluates to `false`.
        else_target: BlockId,
    },
    /// Thread termination (`EXIT` or end-of-stream fallthrough).
    Return,
}

/// One basic block in the recovered CFG.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BasicBlock {
    /// Block identifier (index in [`ControlFlowGraph::blocks`]).
    pub id: BlockId,
    /// Inclusive start instruction index in the source stream.
    pub start_inst: usize,
    /// Exclusive end instruction index in the source stream.
    pub end_inst: usize,
    /// Incoming reachable predecessors (deduplicated, sorted).
    pub preds: Vec<BlockId>,
    /// Outgoing block terminator.
    pub term: Terminator,
    /// Whether this block is reachable from entry block `0`.
    pub reachable: bool,
    /// Structured nesting depth at block entry (`0..=MAX_STRUCTURED_CFG_DEPTH`).
    pub structured_depth: u32,
}

/// Matched `BSSY`/`BSYNC` reconvergence pairing recovered from the stream.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ReconvergencePoint {
    /// Barrier token register index (`R0..=R255` or `UR0..=UR63`).
    pub token_reg: u8,
    /// Block containing the `BSSY` instruction.
    pub bssy_block: BlockId,
    /// Block designated as the reconvergence target (`BSYNC` merge block).
    pub merge_block: BlockId,
    /// Nesting depth of this reconvergence frame (`1..=MAX_STRUCTURED_CFG_DEPTH`).
    pub depth: u32,
}

/// Structured region annotation consumed by the SPIR-V 1.6 emitter.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StructuredRegion {
    /// Structured selection (`OpSelectionMerge %merge`).
    Selection {
        /// Header block carrying the conditional branch.
        header: BlockId,
        /// Reconvergence merge block.
        merge: BlockId,
    },
    /// Structured natural loop (`OpLoopMerge %merge %continue_block`).
    Loop {
        /// Loop header dominated by entry and targeted by the back-edge.
        header: BlockId,
        /// Single back-edge source block inside the loop.
        continue_block: BlockId,
        /// Exit block immediately following the loop (or synthetic merge).
        merge: BlockId,
    },
}

/// Recovered, validated control-flow graph for a single SASS kernel.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ControlFlowGraph {
    /// Basic blocks in ascending source order (`blocks[0]` is entry).
    pub blocks: Vec<BasicBlock>,
    /// Immediate dominator per block (`None` for entry or unreachable blocks).
    pub idom: Vec<Option<BlockId>>,
    /// Matched `BSSY`/`BSYNC` reconvergence pairs.
    pub reconvergence: Vec<ReconvergencePoint>,
    /// Structured selection and loop annotations keyed by header block.
    pub regions: Vec<StructuredRegion>,
    /// Maximum structured control-flow nesting depth observed.
    pub max_structured_depth: u32,
}

impl ControlFlowGraph {
    /// Returns `true` iff `ancestor` dominates `node` in this CFG.
    #[must_use]
    pub fn dominates(&self, ancestor: BlockId, node: BlockId) -> bool {
        if ancestor == node {
            return true;
        }
        let mut cur = node;
        let mut steps = 0usize;
        while let Some(parent) = self.idom.get(cur.0 as usize).copied().flatten() {
            if parent == ancestor {
                return true;
            }
            if parent == cur {
                break;
            }
            cur = parent;
            steps += 1;
            if steps > self.blocks.len() {
                break;
            }
        }
        false
    }

    /// Looks up the structured region whose header is `block`.
    #[must_use]
    pub fn region_for_header(&self, block: BlockId) -> Option<StructuredRegion> {
        self.regions.iter().copied().find(|r| match *r {
            StructuredRegion::Selection { header, .. } | StructuredRegion::Loop { header, .. } => {
                header == block
            }
        })
    }

    /// Returns the number of reachable blocks in the CFG.
    #[must_use]
    pub fn reachable_block_count(&self) -> usize {
        self.blocks.iter().filter(|b| b.reachable).count()
    }
}

/// Checks whether pushing one more structured nesting level is permitted.
#[must_use]
pub const fn check_structured_depth_push(current_depth: u32) -> Option<u32> {
    if current_depth >= MAX_STRUCTURED_CFG_DEPTH {
        None
    } else {
        Some(current_depth + 1)
    }
}

/// Resolves a relative byte offset from instruction `pc` to a target instruction index.
pub fn resolve_rel_target(
    pc: usize,
    rel_bytes: i32,
    inst_count: usize,
) -> Result<usize, LiftError> {
    let base_bytes = pc
        .checked_mul(SASS_INST_BYTES)
        .and_then(|v| i64::try_from(v).ok())
        .ok_or(LiftError::InvalidBranchTarget {
            pc,
            rel_offset: rel_bytes,
        })?;
    let target_bytes =
        base_bytes
            .checked_add(i64::from(rel_bytes))
            .ok_or(LiftError::InvalidBranchTarget {
                pc,
                rel_offset: rel_bytes,
            })?;
    let inst_stride = SASS_INST_BYTES as i64;
    if target_bytes < 0 || target_bytes % inst_stride != 0 {
        return Err(LiftError::InvalidBranchTarget {
            pc,
            rel_offset: rel_bytes,
        });
    }
    let target_pc = usize::try_from(target_bytes / inst_stride).map_err(|_| {
        LiftError::InvalidBranchTarget {
            pc,
            rel_offset: rel_bytes,
        }
    })?;
    if target_pc >= inst_count {
        return Err(LiftError::InvalidBranchTarget {
            pc,
            rel_offset: rel_bytes,
        });
    }
    Ok(target_pc)
}

fn extract_rel_offset(inst: &SassInstruction) -> Option<i32> {
    for op in inst.src.iter().copied().flatten() {
        if let SassOperand::RelOffset(off) = op {
            return Some(off);
        }
    }
    None
}

fn extract_token_reg(op: Option<SassOperand>) -> Option<u8> {
    match op {
        Some(SassOperand::Gpr(r)) => Some(r),
        Some(SassOperand::Ugpr(u)) => Some(u),
        _ => None,
    }
}

/// Builds and validates a bounded structured CFG from decoded SASS instructions.
pub fn build_cfg(insts: &[SassInstruction]) -> Result<ControlFlowGraph, LiftError> {
    if insts.is_empty() {
        return Err(LiftError::EmptyStream);
    }

    // 1. Identify basic-block leader instruction indices.
    let mut leaders = BTreeSet::new();
    leaders.insert(0usize);

    for (pc, inst) in insts.iter().enumerate() {
        match inst.opcode {
            SassOpcode::Bra => {
                let rel = extract_rel_offset(inst)
                    .ok_or(LiftError::InvalidBranchTarget { pc, rel_offset: 0 })?;
                let target = resolve_rel_target(pc, rel, insts.len())?;
                leaders.insert(target);
                if pc + 1 < insts.len() {
                    leaders.insert(pc + 1);
                }
            }
            SassOpcode::Bssy => {
                let rel = extract_rel_offset(inst)
                    .ok_or(LiftError::InvalidBranchTarget { pc, rel_offset: 0 })?;
                let target = resolve_rel_target(pc, rel, insts.len())?;
                leaders.insert(target);
            }
            SassOpcode::Bsync | SassOpcode::Exit if pc + 1 < insts.len() => {
                leaders.insert(pc + 1);
            }
            _ => {}
        }
    }

    if leaders.len() > MAX_CFG_BLOCKS {
        return Err(LiftError::TooManyBlocks {
            count: leaders.len(),
            limit: MAX_CFG_BLOCKS,
        });
    }

    let leader_list: Vec<usize> = leaders.into_iter().collect();
    let block_for_pc = |pc: usize| -> Option<BlockId> {
        leader_list
            .binary_search(&pc)
            .ok()
            .map(|idx| BlockId(idx as u32))
    };

    // 2. Construct basic blocks and terminators.
    let mut blocks = Vec::with_capacity(leader_list.len());
    for (idx, &start_inst) in leader_list.iter().enumerate() {
        let end_inst = leader_list.get(idx + 1).copied().unwrap_or(insts.len());
        let last_pc = end_inst - 1;
        let last = &insts[last_pc];
        let fallthrough = leader_list.get(idx + 1).map(|_| BlockId((idx + 1) as u32));

        let term = match last.opcode {
            SassOpcode::Bra => {
                let rel = extract_rel_offset(last).ok_or(LiftError::InvalidBranchTarget {
                    pc: last_pc,
                    rel_offset: 0,
                })?;
                let target_pc = resolve_rel_target(last_pc, rel, insts.len())?;
                let target = block_for_pc(target_pc).ok_or(LiftError::InvalidBranchTarget {
                    pc: last_pc,
                    rel_offset: rel,
                })?;
                if is_always_true(last.guard) {
                    Terminator::Branch { target }
                } else {
                    let else_target = fallthrough.unwrap_or(target);
                    if else_target == target {
                        Terminator::Branch { target }
                    } else {
                        Terminator::CondBranch {
                            guard: last.guard,
                            then_target: target,
                            else_target,
                        }
                    }
                }
            }
            SassOpcode::Exit => {
                if is_always_true(last.guard) {
                    Terminator::Return
                } else if let Some(ft) = fallthrough {
                    // Guarded exit splits into early return path on taken guard.
                    // Represented directly as fallthrough when no separate exit block exists;
                    // the SSA/SPIR-V lowering handles guarded EXIT inline.
                    Terminator::Branch { target: ft }
                } else {
                    Terminator::Return
                }
            }
            _ => match fallthrough {
                Some(ft) => Terminator::Branch { target: ft },
                None => Terminator::Return,
            },
        };

        blocks.push(BasicBlock {
            id: BlockId(idx as u32),
            start_inst,
            end_inst,
            preds: Vec::new(),
            term,
            reachable: false,
            structured_depth: 0,
        });
    }

    // 3. Validate BSSY/BSYNC reconvergence stack and nesting depth.
    let mut reconv_stack: Vec<(u8, BlockId, BlockId, u32)> = Vec::new();
    let mut reconvergence = Vec::new();
    let mut max_structured_depth = 0u32;

    for block in &blocks {
        for pc in block.start_inst..block.end_inst {
            let inst = &insts[pc];
            match inst.opcode {
                SassOpcode::Bssy => {
                    let token = extract_token_reg(inst.dst).ok_or(LiftError::UnmatchedBssy {
                        block: block.id.0,
                        token_reg: 0xff,
                    })?;
                    let rel = extract_rel_offset(inst)
                        .ok_or(LiftError::InvalidBranchTarget { pc, rel_offset: 0 })?;
                    let target_pc = resolve_rel_target(pc, rel, insts.len())?;
                    let merge_block =
                        block_for_pc(target_pc).ok_or(LiftError::InvalidBranchTarget {
                            pc,
                            rel_offset: rel,
                        })?;
                    let cur_depth = reconv_stack.len() as u32;
                    let next_depth = check_structured_depth_push(cur_depth).ok_or(
                        LiftError::StructuredCfgDepthExceeded {
                            depth: cur_depth + 1,
                            limit: MAX_STRUCTURED_CFG_DEPTH,
                        },
                    )?;
                    if next_depth > max_structured_depth {
                        max_structured_depth = next_depth;
                    }
                    reconv_stack.push((token, block.id, merge_block, next_depth));
                }
                SassOpcode::Bsync => {
                    let token =
                        extract_token_reg(inst.src[0]).ok_or(LiftError::UnmatchedBsync {
                            block: block.id.0,
                            token_reg: 0xff,
                        })?;
                    let Some((top_tok, bssy_block, merge_block, depth)) = reconv_stack.pop() else {
                        return Err(LiftError::UnmatchedBsync {
                            block: block.id.0,
                            token_reg: token,
                        });
                    };
                    if top_tok != token {
                        return Err(LiftError::UnmatchedBsync {
                            block: block.id.0,
                            token_reg: token,
                        });
                    }
                    reconvergence.push(ReconvergencePoint {
                        token_reg: token,
                        bssy_block,
                        merge_block,
                        depth,
                    });
                }
                _ => {}
            }
        }
    }

    if let Some((token, bssy_block, _, _)) = reconv_stack.pop() {
        return Err(LiftError::UnmatchedBssy {
            block: bssy_block.0,
            token_reg: token,
        });
    }

    // 4. Compute reachability from entry block 0.
    let mut stack = vec![BlockId(0)];
    while let Some(bid) = stack.pop() {
        let idx = bid.0 as usize;
        if blocks[idx].reachable {
            continue;
        }
        blocks[idx].reachable = true;
        match blocks[idx].term {
            Terminator::Branch { target } => {
                if !blocks[target.0 as usize].reachable {
                    stack.push(target);
                }
            }
            Terminator::CondBranch {
                then_target,
                else_target,
                ..
            } => {
                if !blocks[then_target.0 as usize].reachable {
                    stack.push(then_target);
                }
                if !blocks[else_target.0 as usize].reachable {
                    stack.push(else_target);
                }
            }
            Terminator::Return => {}
        }
    }

    // 5. Populate deduplicated reachable predecessor lists.
    for idx in 0..blocks.len() {
        if !blocks[idx].reachable {
            continue;
        }
        let from = BlockId(idx as u32);
        match blocks[idx].term {
            Terminator::Branch { target } => {
                if !blocks[target.0 as usize].preds.contains(&from) {
                    blocks[target.0 as usize].preds.push(from);
                }
            }
            Terminator::CondBranch {
                then_target,
                else_target,
                ..
            } => {
                if !blocks[then_target.0 as usize].preds.contains(&from) {
                    blocks[then_target.0 as usize].preds.push(from);
                }
                if else_target != then_target
                    && !blocks[else_target.0 as usize].preds.contains(&from)
                {
                    blocks[else_target.0 as usize].preds.push(from);
                }
            }
            Terminator::Return => {}
        }
    }
    for block in &mut blocks {
        block.preds.sort();
    }

    // 6. Compute immediate dominators via iterative fixed point (Cooper-Harvey-Kennedy).
    let n = blocks.len();
    let mut dom_sets: Vec<Vec<bool>> = vec![vec![false; n]; n];
    for i in 0..n {
        if !blocks[i].reachable {
            continue;
        }
        if i == 0 {
            dom_sets[0][0] = true;
        } else {
            dom_sets[i].fill(true);
        }
    }

    let mut changed = true;
    let mut iter_budget = n.saturating_mul(n).saturating_add(16);
    while changed && iter_budget > 0 {
        changed = false;
        iter_budget -= 1;
        for i in 1..n {
            if !blocks[i].reachable {
                continue;
            }
            let preds = &blocks[i].preds;
            if preds.is_empty() {
                continue;
            }
            let mut next = vec![true; n];
            for pred in preds {
                let p = pred.0 as usize;
                for j in 0..n {
                    next[j] = next[j] && dom_sets[p][j];
                }
            }
            next[i] = true;
            if next != dom_sets[i] {
                dom_sets[i] = next;
                changed = true;
            }
        }
    }

    let mut idom: Vec<Option<BlockId>> = vec![None; n];
    for i in 1..n {
        if !blocks[i].reachable {
            continue;
        }
        // Strict dominator with the largest dominator set is the immediate dominator.
        let mut best: Option<(usize, usize)> = None;
        for (j, &is_dom) in dom_sets[i].iter().enumerate() {
            if j == i || !is_dom || !blocks[j].reachable {
                continue;
            }
            let size = dom_sets[j].iter().filter(|&&b| b).count();
            match best {
                None => best = Some((j, size)),
                Some((_, best_size)) if size > best_size => best = Some((j, size)),
                _ => {}
            }
        }
        idom[i] = best.map(|(j, _)| BlockId(j as u32));
    }

    // 7. Detect back-edges and enforce reducibility via DFS colors.
    //    If a DFS back-edge u -> h has h NOT dominating u, the CFG is irreducible.
    let mut color = vec![0u8; n]; // 0 = white, 1 = gray, 2 = black
    let mut dfs_stack: Vec<(usize, bool)> = vec![(0, false)];
    let mut back_edges: Vec<(BlockId, BlockId)> = Vec::new();
    let cfg_dom = |anc: usize, node: usize| -> bool { dom_sets[node][anc] };

    while let Some((u, exiting)) = dfs_stack.pop() {
        if exiting {
            color[u] = 2;
            continue;
        }
        if color[u] != 0 {
            continue;
        }
        color[u] = 1;
        dfs_stack.push((u, true));
        let succs: Vec<usize> = match blocks[u].term {
            Terminator::Branch { target } => vec![target.0 as usize],
            Terminator::CondBranch {
                then_target,
                else_target,
                ..
            } => vec![then_target.0 as usize, else_target.0 as usize],
            Terminator::Return => Vec::new(),
        };
        for v in succs {
            if !blocks[v].reachable {
                continue;
            }
            if color[v] == 1 {
                if !cfg_dom(v, u) {
                    return Err(LiftError::IrreducibleCfg {
                        from_block: u as u32,
                        to_block: v as u32,
                    });
                }
                back_edges.push((BlockId(u as u32), BlockId(v as u32)));
            } else if color[v] == 0 {
                dfs_stack.push((v, false));
            }
        }
    }

    // 8. Build structured regions and enforce nesting depth <= MAX_STRUCTURED_CFG_DEPTH.
    let mut regions = Vec::new();
    let mut loop_headers = BTreeSet::new();
    for (latch, header) in &back_edges {
        if !loop_headers.insert(*header) {
            continue;
        }
        let merge = match blocks[header.0 as usize].term {
            Terminator::CondBranch {
                then_target,
                else_target,
                ..
            } => {
                if then_target.0 > latch.0 {
                    then_target
                } else {
                    else_target
                }
            }
            _ => *header,
        };
        regions.push(StructuredRegion::Loop {
            header: *header,
            continue_block: *latch,
            merge,
        });
    }

    for block in &blocks {
        if !block.reachable || loop_headers.contains(&block.id) {
            continue;
        }
        if let Terminator::CondBranch {
            then_target,
            else_target,
            ..
        } = block.term
        {
            // Prefer explicit BSSY/BSYNC reconvergence target when available.
            let explicit_merge = reconvergence
                .iter()
                .find(|r| r.bssy_block == block.id)
                .map(|r| r.merge_block);
            let merge = explicit_merge.unwrap_or({
                // Choose post-branch block with greater index as selection merge candidate.
                if then_target.0 > else_target.0 {
                    then_target
                } else {
                    else_target
                }
            });
            regions.push(StructuredRegion::Selection {
                header: block.id,
                merge,
            });
        }
    }

    // Compute per-block nesting depth from active structured region intervals.
    for block in &mut blocks {
        if !block.reachable {
            continue;
        }
        let mut depth = 0u32;
        for region in &regions {
            let (start, end) = match *region {
                StructuredRegion::Selection { header, merge } => (header.0, merge.0),
                StructuredRegion::Loop {
                    header,
                    continue_block,
                    merge,
                } => {
                    let hi = continue_block.0.max(merge.0);
                    (header.0, hi)
                }
            };
            if block.id.0 >= start && block.id.0 < end {
                depth = check_structured_depth_push(depth).ok_or(
                    LiftError::StructuredCfgDepthExceeded {
                        depth: depth + 1,
                        limit: MAX_STRUCTURED_CFG_DEPTH,
                    },
                )?;
            }
        }
        block.structured_depth = depth;
        if depth > max_structured_depth {
            max_structured_depth = depth;
        }
    }

    Ok(ControlFlowGraph {
        blocks,
        idom,
        reconvergence,
        regions,
        max_structured_depth,
    })
}

/// Returns `true` when `guard` represents unconditional `@PT`.
#[must_use]
pub const fn is_always_true(guard: PredGuard) -> bool {
    guard.index == elysian_sass_ir::MAX_PRED_INDEX && !guard.negated
}
