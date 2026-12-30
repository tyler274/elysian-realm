//! SSA value and predicate-phi construction with checked BDA and `Workgroup`
//! lowering metadata.

use alloc::collections::BTreeMap;
use alloc::vec::Vec;
use elysian_sass_ir::{
    MAX_PRED_INDEX, PredGuard, SassArch, SassInstruction, SassOpcode, SassOperand, SpecialReg,
};

use crate::cfg::{BlockId, ControlFlowGraph, Terminator, is_always_true};
use crate::{LiftError, LiftOptions, MAX_WORKGROUP_BYTES};

/// Dense SSA value identifier within a [`SsaModule`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SsaId(pub u32);

/// Value type attached to an SSA definition.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum SsaType {
    /// Boolean predicate (`OpTypeBool`).
    Bool,
    /// 32-bit unsigned/bitless integer (`OpTypeInt 32 0`).
    U32,
    /// 32-bit IEEE float (`OpTypeFloat 32`).
    F32,
}

/// SSA phi node merging incoming definitions across CFG predecessors.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SsaPhi {
    /// Result SSA value ID defined at block entry.
    pub dst: SsaId,
    /// Value type of the phi node.
    pub ty: SsaType,
    /// Incoming `(predecessor_block, value)` pairs.
    pub incoming: Vec<(BlockId, SsaId)>,
    /// True when this phi merges a predicate register (`P0..=P6`).
    pub is_predicate: bool,
    /// Source register index (`0..=254` for GPR, `0..=6` for predicate).
    pub source_reg: u8,
}

/// Lowered SSA instruction inside a basic block.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SsaOp {
    /// Constant 32-bit integer.
    ConstU32 {
        /// Destination SSA value.
        dst: SsaId,
        /// Constant value.
        value: u32,
    },
    /// Constant boolean predicate.
    ConstBool {
        /// Destination SSA value.
        dst: SsaId,
        /// Constant value.
        value: bool,
    },
    /// Load a special system register (`SR_TID.*`, `SR_CTAID.*`, etc.).
    LoadSpecial {
        /// Destination SSA value (`U32`).
        dst: SsaId,
        /// Hardware special register source.
        reg: SpecialReg,
    },
    /// Bitless register copy (`MOV`).
    Copy {
        /// Destination SSA value.
        dst: SsaId,
        /// Source SSA value.
        src: SsaId,
    },
    /// 3-input integer addition (`a + b + c`).
    IAdd3 {
        /// Destination SSA value (`U32`).
        dst: SsaId,
        /// First operand.
        a: SsaId,
        /// Second operand.
        b: SsaId,
        /// Third operand.
        c: SsaId,
    },
    /// Integer multiply-add (`a * b + c`).
    IMad {
        /// Destination SSA value (`U32`).
        dst: SsaId,
        /// First multiplicand.
        a: SsaId,
        /// Second multiplicand.
        b: SsaId,
        /// Addend.
        c: SsaId,
    },
    /// 3-input bitwise logic (`(a & b) | c` clean-room default).
    Lop3 {
        /// Destination SSA value (`U32`).
        dst: SsaId,
        /// First operand.
        a: SsaId,
        /// Second operand.
        b: SsaId,
        /// Third operand.
        c: SsaId,
    },
    /// Integer comparison producing a boolean predicate (`a < b` unsigned).
    ISetpLtU {
        /// Destination SSA predicate (`Bool`).
        dst: SsaId,
        /// Left operand.
        a: SsaId,
        /// Right operand.
        b: SsaId,
    },
    /// Integer absolute value (`IABS`).
    IAbs {
        /// Destination SSA value (`U32`).
        dst: SsaId,
        /// Input operand.
        src: SsaId,
    },
    /// Funnel left shift (`a << (b & 31)`).
    Shf {
        /// Destination SSA value (`U32`).
        dst: SsaId,
        /// Value shifted.
        a: SsaId,
        /// Shift count operand.
        b: SsaId,
    },
    /// Conditional select (`cond ? a : b`).
    Select {
        /// Destination SSA value.
        dst: SsaId,
        /// Result type.
        ty: SsaType,
        /// Boolean condition.
        cond: SsaId,
        /// Value selected when `cond` is `true`.
        when_true: SsaId,
        /// Value selected when `cond` is `false`.
        when_false: SsaId,
    },
    /// FP32 add (`FADD`, operands bitcast from `U32`).
    FAdd {
        /// Destination SSA value (`U32` bit representation).
        dst: SsaId,
        /// First operand.
        a: SsaId,
        /// Second operand.
        b: SsaId,
    },
    /// FP32 multiply (`FMUL`, operands bitcast from `U32`).
    FMul {
        /// Destination SSA value (`U32` bit representation).
        dst: SsaId,
        /// First operand.
        a: SsaId,
        /// Second operand.
        b: SsaId,
    },
    /// FP32 fused multiply-add (`FFMA`, operands bitcast from `U32`).
    FFma {
        /// Destination SSA value (`U32` bit representation).
        dst: SsaId,
        /// First multiplicand.
        a: SsaId,
        /// Second multiplicand.
        b: SsaId,
        /// Addend.
        c: SsaId,
    },
    /// Checked global memory load (`LDG`) lowered to BDA or `StorageBuffer`.
    GlobalLoadU32 {
        /// Destination SSA value (`U32`).
        dst: SsaId,
        /// Byte offset relative to buffer base.
        byte_offset: SsaId,
        /// True when lowered through `PhysicalStorageBuffer64` (BDA).
        is_bda: bool,
    },
    /// Checked global memory store (`STG`) lowered to BDA or `StorageBuffer`.
    GlobalStoreU32 {
        /// Byte offset relative to buffer base.
        byte_offset: SsaId,
        /// Value to store (`U32`).
        value: SsaId,
        /// True when lowered through `PhysicalStorageBuffer64` (BDA).
        is_bda: bool,
    },
    /// Checked global atomic integer add (`ATOM`).
    GlobalAtomicAddU32 {
        /// Destination SSA value receiving the old value (`U32`).
        dst: SsaId,
        /// Byte offset relative to buffer base.
        byte_offset: SsaId,
        /// Value to add (`U32`).
        value: SsaId,
        /// True when lowered through `PhysicalStorageBuffer64` (BDA).
        is_bda: bool,
    },
    /// Checked `Workgroup` shared-memory load (`LDS`).
    WorkgroupLoadU32 {
        /// Destination SSA value (`U32`).
        dst: SsaId,
        /// Byte offset inside the `Workgroup` array.
        byte_offset: SsaId,
    },
    /// Checked `Workgroup` shared-memory store (`STS`).
    WorkgroupStoreU32 {
        /// Byte offset inside the `Workgroup` array.
        byte_offset: SsaId,
        /// Value to store (`U32`).
        value: SsaId,
    },
    /// Subgroup shuffle (`SHFL`).
    WarpShuffle {
        /// Destination SSA value (`U32`).
        dst: SsaId,
        /// Source value (`U32`).
        value: SsaId,
        /// Source lane index (`U32`).
        lane: SsaId,
    },
    /// Subgroup vote/ballot returning low 32-bit ballot mask (`VOTE`).
    WarpBallot {
        /// Destination SSA value (`U32`).
        dst: SsaId,
        /// Boolean predicate voted across the subgroup.
        pred: SsaId,
    },
    /// Workgroup execution and memory barrier (`BAR`).
    WorkgroupBarrier,
}

/// SSA terminator at the end of a lowered basic block.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SsaTerminator {
    /// Unconditional branch to `target`.
    Branch(BlockId),
    /// Conditional branch on `cond`.
    CondBranch {
        /// Boolean SSA condition.
        cond: SsaId,
        /// Target taken when `cond` is `true`.
        then_target: BlockId,
        /// Target taken when `cond` is `false`.
        else_target: BlockId,
    },
    /// Function return.
    Return,
}

/// Lowered SSA basic block.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SsaBlock {
    /// Corresponding CFG block ID.
    pub id: BlockId,
    /// Reachable predecessor block IDs.
    pub preds: Vec<BlockId>,
    /// Value and predicate phi nodes placed at block entry.
    pub phis: Vec<SsaPhi>,
    /// Ordered lowered SSA operations.
    pub ops: Vec<SsaOp>,
    /// Exiting terminator.
    pub term: SsaTerminator,
    /// Reachable from entry block `0`.
    pub reachable: bool,
}

/// Complete lowered SSA module ready for SPIR-V 1.6 emission.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SsaModule {
    /// Lowered basic blocks in CFG order.
    pub blocks: Vec<SsaBlock>,
    /// Total number of allocated SSA IDs.
    pub value_count: u32,
    /// Total number of phi nodes (value + predicate).
    pub phi_count: u32,
    /// Total number of predicate phi nodes.
    pub pred_phi_count: u32,
    /// Number of checked BDA memory accesses emitted.
    pub bda_access_count: u32,
    /// Number of checked `Workgroup` shared-memory accesses emitted.
    pub workgroup_access_count: u32,
    /// Whether subgroup shuffle instructions are present.
    pub uses_subgroup_shuffle: bool,
    /// Whether subgroup ballot/vote instructions are present.
    pub uses_subgroup_vote: bool,
    /// Whether `Workgroup` shared memory is declared.
    pub uses_workgroup_mem: bool,
    /// Validated `Workgroup` shared memory byte size (0 if unused).
    pub shared_bytes: u32,
    /// Whether `PhysicalStorageBuffer64` (BDA) mode is enabled.
    pub use_bda: bool,
}

/// Validates a static `Workgroup` shared-memory byte offset and size.
pub const fn check_workgroup_offset(byte_offset: u32, shared_bytes: u32) -> bool {
    if shared_bytes == 0 || shared_bytes > MAX_WORKGROUP_BYTES {
        return false;
    }
    if !shared_bytes.is_multiple_of(4) || !byte_offset.is_multiple_of(4) {
        return false;
    }
    match byte_offset.checked_add(4) {
        Some(end) => end <= shared_bytes,
        None => false,
    }
}

/// Validates a static BDA byte offset for 32-bit alignment and overflow safety.
pub const fn check_bda_offset(byte_offset: u64, bound_bytes: u64) -> bool {
    if !byte_offset.is_multiple_of(4) {
        return false;
    }
    match byte_offset.checked_add(4) {
        Some(end) => end <= bound_bytes,
        None => false,
    }
}

/// Validates an instruction against tensor-op and architecture gates.
fn check_supported_opcode(arch: SassArch, op: SassOpcode) -> Result<(), LiftError> {
    if matches!(op, SassOpcode::Wmma) {
        return Err(LiftError::UnsupportedTensorOp { arch, opcode: op });
    }
    Ok(())
}

/// Builds a lowered [`SsaModule`] from decoded SASS instructions and a validated CFG.
pub fn build_ssa(
    arch: SassArch,
    insts: &[SassInstruction],
    cfg: &ControlFlowGraph,
    opts: LiftOptions,
) -> Result<SsaModule, LiftError> {
    if opts.shared_bytes > MAX_WORKGROUP_BYTES || !opts.shared_bytes.is_multiple_of(4) {
        return Err(LiftError::InvalidWorkgroupSize {
            shared_bytes: opts.shared_bytes,
            limit: MAX_WORKGROUP_BYTES,
        });
    }

    let mut next_id = 0u32;
    let mut alloc_id = || -> SsaId {
        let id = SsaId(next_id);
        next_id += 1;
        id
    };

    // Per-block entry and exit register maps: GPR (0..254) and Pred (0..6).
    let mut block_exit_gpr: Vec<BTreeMap<u8, SsaId>> = Vec::with_capacity(cfg.blocks.len());
    let mut block_exit_pred: Vec<BTreeMap<u8, SsaId>> = Vec::with_capacity(cfg.blocks.len());
    for _ in 0..cfg.blocks.len() {
        block_exit_gpr.push(BTreeMap::new());
        block_exit_pred.push(BTreeMap::new());
    }

    let mut ssa_blocks: Vec<SsaBlock> = Vec::with_capacity(cfg.blocks.len());
    let mut phi_count = 0u32;
    let mut pred_phi_count = 0u32;
    let mut bda_access_count = 0u32;
    let mut workgroup_access_count = 0u32;
    let mut uses_subgroup_shuffle = false;
    let mut uses_subgroup_vote = false;
    let mut uses_workgroup_mem = opts.shared_bytes > 0;

    // Collect which GPRs/preds are written anywhere (for block-entry phi insertion).
    let mut written_gprs: alloc::collections::BTreeSet<u8> = alloc::collections::BTreeSet::new();
    let mut written_preds: alloc::collections::BTreeSet<u8> = alloc::collections::BTreeSet::new();
    for inst in insts {
        check_supported_opcode(arch, inst.opcode)?;
        if let Some(SassOperand::Gpr(r)) = inst.dst
            && r != elysian_sass_ir::MAX_GPR_INDEX
        {
            written_gprs.insert(r);
        }
        if let Some(SassOperand::Pred(p)) = inst.dst
            && p != MAX_PRED_INDEX
        {
            written_preds.insert(p);
        }
    }

    // Track loop header phis that need back-edge patching after all blocks are lowered.
    let mut loop_backedge_patches: Vec<(usize, u8, bool, SsaId)> = Vec::new();

    for (b_idx, block) in cfg.blocks.iter().enumerate() {
        let mut ops = Vec::new();
        let mut phis = Vec::new();
        let mut gpr_env: BTreeMap<u8, SsaId> = BTreeMap::new();
        let mut pred_env: BTreeMap<u8, SsaId> = BTreeMap::new();

        if !block.reachable {
            ssa_blocks.push(SsaBlock {
                id: block.id,
                preds: Vec::new(),
                phis,
                ops,
                term: SsaTerminator::Return,
                reachable: false,
            });
            continue;
        }

        // Seed entry block defaults for RZ/PT and constants used later.
        let zero_u32 = alloc_id();
        ops.push(SsaOp::ConstU32 {
            dst: zero_u32,
            value: 0,
        });
        let true_bool = alloc_id();
        ops.push(SsaOp::ConstBool {
            dst: true_bool,
            value: true,
        });
        let false_bool = alloc_id();
        ops.push(SsaOp::ConstBool {
            dst: false_bool,
            value: false,
        });

        // Build incoming environments from predecessors.
        let preds = &block.preds;
        if preds.len() == 1 {
            let p = preds[0].0 as usize;
            gpr_env = block_exit_gpr[p].clone();
            pred_env = block_exit_pred[p].clone();
        } else if preds.len() > 1 {
            for &r in &written_gprs {
                let mut incoming = Vec::with_capacity(preds.len());
                let mut any_from_future = false;
                for &pred in preds {
                    if pred.0 as usize >= b_idx {
                        any_from_future = true;
                        incoming.push((pred, zero_u32));
                    } else if let Some(&v) = block_exit_gpr[pred.0 as usize].get(&r) {
                        incoming.push((pred, v));
                    } else {
                        incoming.push((pred, zero_u32));
                    }
                }
                let first_val = incoming[0].1;
                let all_same = !any_from_future && incoming.iter().all(|&(_, v)| v == first_val);
                if all_same {
                    gpr_env.insert(r, first_val);
                } else {
                    let dst = alloc_id();
                    if any_from_future {
                        loop_backedge_patches.push((b_idx, r, false, dst));
                    }
                    phis.push(SsaPhi {
                        dst,
                        ty: SsaType::U32,
                        incoming,
                        is_predicate: false,
                        source_reg: r,
                    });
                    phi_count += 1;
                    gpr_env.insert(r, dst);
                }
            }
            for &p_reg in &written_preds {
                let mut incoming = Vec::with_capacity(preds.len());
                let mut any_from_future = false;
                for &pred in preds {
                    if pred.0 as usize >= b_idx {
                        any_from_future = true;
                        incoming.push((pred, false_bool));
                    } else if let Some(&v) = block_exit_pred[pred.0 as usize].get(&p_reg) {
                        incoming.push((pred, v));
                    } else {
                        incoming.push((pred, false_bool));
                    }
                }
                let first_val = incoming[0].1;
                let all_same = !any_from_future && incoming.iter().all(|&(_, v)| v == first_val);
                if all_same {
                    pred_env.insert(p_reg, first_val);
                } else {
                    let dst = alloc_id();
                    if any_from_future {
                        loop_backedge_patches.push((b_idx, p_reg, true, dst));
                    }
                    phis.push(SsaPhi {
                        dst,
                        ty: SsaType::Bool,
                        incoming,
                        is_predicate: true,
                        source_reg: p_reg,
                    });
                    phi_count += 1;
                    pred_phi_count += 1;
                    pred_env.insert(p_reg, dst);
                }
            }
        }

        // Helper closures for operand resolution inside this block.
        let read_u32 = |op: Option<SassOperand>,
                        ops: &mut Vec<SsaOp>,
                        gpr_env: &BTreeMap<u8, SsaId>,
                        alloc_id: &mut dyn FnMut() -> SsaId|
         -> SsaId {
            match op {
                Some(SassOperand::Gpr(r)) => {
                    if r == elysian_sass_ir::MAX_GPR_INDEX {
                        zero_u32
                    } else {
                        gpr_env.get(&r).copied().unwrap_or(zero_u32)
                    }
                }
                Some(SassOperand::Ugpr(u)) => {
                    if u == elysian_sass_ir::MAX_UGPR_INDEX {
                        zero_u32
                    } else {
                        gpr_env.get(&u).copied().unwrap_or(zero_u32)
                    }
                }
                Some(SassOperand::Special(sr)) => {
                    let dst = alloc_id();
                    ops.push(SsaOp::LoadSpecial { dst, reg: sr });
                    dst
                }
                Some(SassOperand::Imm32(v)) => {
                    let dst = alloc_id();
                    ops.push(SsaOp::ConstU32 {
                        dst,
                        value: v as u32,
                    });
                    dst
                }
                _ => zero_u32,
            }
        };

        let eval_guard = |guard: PredGuard,
                          pred_env: &BTreeMap<u8, SsaId>,
                          true_id: SsaId,
                          false_id: SsaId|
         -> (SsaId, bool) {
            if is_always_true(guard) {
                return (true_id, false);
            }
            if guard.index == MAX_PRED_INDEX {
                return (if guard.negated { false_id } else { true_id }, false);
            }
            let base = pred_env.get(&guard.index).copied().unwrap_or(false_id);
            (base, guard.negated)
        };

        // Lower instructions inside this block.
        for (pc, inst) in insts
            .iter()
            .enumerate()
            .take(block.end_inst)
            .skip(block.start_inst)
        {
            let (guard_id, guard_neg) = eval_guard(inst.guard, &pred_env, true_bool, false_bool);
            let is_guarded = !is_always_true(inst.guard);

            // Check immediate static bounds for LDS/STS/LDG/STG/ATOM.
            let check_imm_offset =
                |op: Option<SassOperand>, is_wg: bool| -> Result<(), LiftError> {
                    if let Some(SassOperand::Imm32(v)) = op {
                        if v < 0 {
                            return Err(LiftError::MisalignedMemoryAccess {
                                pc,
                                offset: v as i64,
                            });
                        }
                        let off = v as u32;
                        if is_wg {
                            if !check_workgroup_offset(off, opts.shared_bytes) {
                                return Err(LiftError::WorkgroupOutOfBounds {
                                    pc,
                                    offset: off,
                                    shared_bytes: opts.shared_bytes,
                                });
                            }
                        } else if !off.is_multiple_of(4) {
                            return Err(LiftError::MisalignedMemoryAccess {
                                pc,
                                offset: i64::from(off),
                            });
                        }
                    }
                    Ok(())
                };

            let write_gpr_guarded =
                |dst_op: Option<SassOperand>,
                 new_val: SsaId,
                 gpr_env: &mut BTreeMap<u8, SsaId>,
                 ops: &mut Vec<SsaOp>,
                 alloc_id: &mut dyn FnMut() -> SsaId| {
                    if let Some(SassOperand::Gpr(r)) = dst_op {
                        if r == elysian_sass_ir::MAX_GPR_INDEX {
                            return;
                        }
                        if is_guarded {
                            let prev = gpr_env.get(&r).copied().unwrap_or(zero_u32);
                            let sel_dst = alloc_id();
                            let (wt, wf) = if guard_neg {
                                (prev, new_val)
                            } else {
                                (new_val, prev)
                            };
                            ops.push(SsaOp::Select {
                                dst: sel_dst,
                                ty: SsaType::U32,
                                cond: guard_id,
                                when_true: wt,
                                when_false: wf,
                            });
                            gpr_env.insert(r, sel_dst);
                        } else {
                            gpr_env.insert(r, new_val);
                        }
                    }
                };

            match inst.opcode {
                SassOpcode::Mov => {
                    let src = read_u32(inst.src[0], &mut ops, &gpr_env, &mut alloc_id);
                    let dst = alloc_id();
                    ops.push(SsaOp::Copy { dst, src });
                    write_gpr_guarded(inst.dst, dst, &mut gpr_env, &mut ops, &mut alloc_id);
                }
                SassOpcode::Iadd3 => {
                    let a = read_u32(inst.src[0], &mut ops, &gpr_env, &mut alloc_id);
                    let b = read_u32(inst.src[1], &mut ops, &gpr_env, &mut alloc_id);
                    let c = read_u32(inst.src[2], &mut ops, &gpr_env, &mut alloc_id);
                    let dst = alloc_id();
                    ops.push(SsaOp::IAdd3 { dst, a, b, c });
                    write_gpr_guarded(inst.dst, dst, &mut gpr_env, &mut ops, &mut alloc_id);
                }
                SassOpcode::Imad => {
                    let a = read_u32(inst.src[0], &mut ops, &gpr_env, &mut alloc_id);
                    let b = read_u32(inst.src[1], &mut ops, &gpr_env, &mut alloc_id);
                    let c = read_u32(inst.src[2], &mut ops, &gpr_env, &mut alloc_id);
                    let dst = alloc_id();
                    ops.push(SsaOp::IMad { dst, a, b, c });
                    write_gpr_guarded(inst.dst, dst, &mut gpr_env, &mut ops, &mut alloc_id);
                }
                SassOpcode::Lop3 => {
                    let a = read_u32(inst.src[0], &mut ops, &gpr_env, &mut alloc_id);
                    let b = read_u32(inst.src[1], &mut ops, &gpr_env, &mut alloc_id);
                    let c = read_u32(inst.src[2], &mut ops, &gpr_env, &mut alloc_id);
                    let dst = alloc_id();
                    ops.push(SsaOp::Lop3 { dst, a, b, c });
                    write_gpr_guarded(inst.dst, dst, &mut gpr_env, &mut ops, &mut alloc_id);
                }
                SassOpcode::Isetp => {
                    let a = read_u32(inst.src[0], &mut ops, &gpr_env, &mut alloc_id);
                    let b = read_u32(inst.src[1], &mut ops, &gpr_env, &mut alloc_id);
                    let dst = alloc_id();
                    ops.push(SsaOp::ISetpLtU { dst, a, b });
                    if let Some(SassOperand::Pred(p_reg)) = inst.dst
                        && p_reg != MAX_PRED_INDEX
                    {
                        if is_guarded {
                            let prev = pred_env.get(&p_reg).copied().unwrap_or(false_bool);
                            let sel_dst = alloc_id();
                            let (wt, wf) = if guard_neg { (prev, dst) } else { (dst, prev) };
                            ops.push(SsaOp::Select {
                                dst: sel_dst,
                                ty: SsaType::Bool,
                                cond: guard_id,
                                when_true: wt,
                                when_false: wf,
                            });
                            pred_env.insert(p_reg, sel_dst);
                        } else {
                            pred_env.insert(p_reg, dst);
                        }
                    }
                }
                SassOpcode::Iabs => {
                    let src = read_u32(inst.src[0], &mut ops, &gpr_env, &mut alloc_id);
                    let dst = alloc_id();
                    ops.push(SsaOp::IAbs { dst, src });
                    write_gpr_guarded(inst.dst, dst, &mut gpr_env, &mut ops, &mut alloc_id);
                }
                SassOpcode::Shf => {
                    let a = read_u32(inst.src[0], &mut ops, &gpr_env, &mut alloc_id);
                    let b = read_u32(inst.src[1], &mut ops, &gpr_env, &mut alloc_id);
                    let dst = alloc_id();
                    ops.push(SsaOp::Shf { dst, a, b });
                    write_gpr_guarded(inst.dst, dst, &mut gpr_env, &mut ops, &mut alloc_id);
                }
                SassOpcode::Sel => {
                    let a = read_u32(inst.src[0], &mut ops, &gpr_env, &mut alloc_id);
                    let b = read_u32(inst.src[1], &mut ops, &gpr_env, &mut alloc_id);
                    let cond = match inst.src[2] {
                        Some(SassOperand::Pred(p)) => {
                            if p == MAX_PRED_INDEX {
                                true_bool
                            } else {
                                pred_env.get(&p).copied().unwrap_or(false_bool)
                            }
                        }
                        _ => true_bool,
                    };
                    let dst = alloc_id();
                    ops.push(SsaOp::Select {
                        dst,
                        ty: SsaType::U32,
                        cond,
                        when_true: a,
                        when_false: b,
                    });
                    write_gpr_guarded(inst.dst, dst, &mut gpr_env, &mut ops, &mut alloc_id);
                }
                SassOpcode::Fadd => {
                    let a = read_u32(inst.src[0], &mut ops, &gpr_env, &mut alloc_id);
                    let b = read_u32(inst.src[1], &mut ops, &gpr_env, &mut alloc_id);
                    let dst = alloc_id();
                    ops.push(SsaOp::FAdd { dst, a, b });
                    write_gpr_guarded(inst.dst, dst, &mut gpr_env, &mut ops, &mut alloc_id);
                }
                SassOpcode::Fmul => {
                    let a = read_u32(inst.src[0], &mut ops, &gpr_env, &mut alloc_id);
                    let b = read_u32(inst.src[1], &mut ops, &gpr_env, &mut alloc_id);
                    let dst = alloc_id();
                    ops.push(SsaOp::FMul { dst, a, b });
                    write_gpr_guarded(inst.dst, dst, &mut gpr_env, &mut ops, &mut alloc_id);
                }
                SassOpcode::Ffma | SassOpcode::Hfma2 => {
                    let a = read_u32(inst.src[0], &mut ops, &gpr_env, &mut alloc_id);
                    let b = read_u32(inst.src[1], &mut ops, &gpr_env, &mut alloc_id);
                    let c = read_u32(inst.src[2], &mut ops, &gpr_env, &mut alloc_id);
                    let dst = alloc_id();
                    ops.push(SsaOp::FFma { dst, a, b, c });
                    write_gpr_guarded(inst.dst, dst, &mut gpr_env, &mut ops, &mut alloc_id);
                }
                SassOpcode::Ldg => {
                    check_imm_offset(inst.src[0], false)?;
                    let byte_offset = read_u32(inst.src[0], &mut ops, &gpr_env, &mut alloc_id);
                    let dst = alloc_id();
                    ops.push(SsaOp::GlobalLoadU32 {
                        dst,
                        byte_offset,
                        is_bda: opts.use_bda,
                    });
                    if opts.use_bda {
                        bda_access_count += 1;
                    }
                    write_gpr_guarded(inst.dst, dst, &mut gpr_env, &mut ops, &mut alloc_id);
                }
                SassOpcode::Stg => {
                    check_imm_offset(inst.src[0], false)?;
                    let byte_offset = read_u32(inst.src[0], &mut ops, &gpr_env, &mut alloc_id);
                    let value = read_u32(inst.src[1], &mut ops, &gpr_env, &mut alloc_id);
                    ops.push(SsaOp::GlobalStoreU32 {
                        byte_offset,
                        value,
                        is_bda: opts.use_bda,
                    });
                    if opts.use_bda {
                        bda_access_count += 1;
                    }
                }
                SassOpcode::Atom => {
                    check_imm_offset(inst.src[0], false)?;
                    let byte_offset = read_u32(inst.src[0], &mut ops, &gpr_env, &mut alloc_id);
                    let value = read_u32(inst.src[1], &mut ops, &gpr_env, &mut alloc_id);
                    let dst = alloc_id();
                    ops.push(SsaOp::GlobalAtomicAddU32 {
                        dst,
                        byte_offset,
                        value,
                        is_bda: opts.use_bda,
                    });
                    if opts.use_bda {
                        bda_access_count += 1;
                    }
                    write_gpr_guarded(inst.dst, dst, &mut gpr_env, &mut ops, &mut alloc_id);
                }
                SassOpcode::Lds => {
                    if opts.shared_bytes == 0 {
                        return Err(LiftError::WorkgroupOutOfBounds {
                            pc,
                            offset: 0,
                            shared_bytes: 0,
                        });
                    }
                    check_imm_offset(inst.src[0], true)?;
                    uses_workgroup_mem = true;
                    workgroup_access_count += 1;
                    let byte_offset = read_u32(inst.src[0], &mut ops, &gpr_env, &mut alloc_id);
                    let dst = alloc_id();
                    ops.push(SsaOp::WorkgroupLoadU32 { dst, byte_offset });
                    write_gpr_guarded(inst.dst, dst, &mut gpr_env, &mut ops, &mut alloc_id);
                }
                SassOpcode::Sts => {
                    if opts.shared_bytes == 0 {
                        return Err(LiftError::WorkgroupOutOfBounds {
                            pc,
                            offset: 0,
                            shared_bytes: 0,
                        });
                    }
                    check_imm_offset(inst.src[0], true)?;
                    uses_workgroup_mem = true;
                    workgroup_access_count += 1;
                    let byte_offset = read_u32(inst.src[0], &mut ops, &gpr_env, &mut alloc_id);
                    let value = read_u32(inst.src[1], &mut ops, &gpr_env, &mut alloc_id);
                    ops.push(SsaOp::WorkgroupStoreU32 { byte_offset, value });
                }
                SassOpcode::Shfl => {
                    uses_subgroup_shuffle = true;
                    let value = read_u32(inst.src[0], &mut ops, &gpr_env, &mut alloc_id);
                    let lane = read_u32(inst.src[1], &mut ops, &gpr_env, &mut alloc_id);
                    let dst = alloc_id();
                    ops.push(SsaOp::WarpShuffle { dst, value, lane });
                    write_gpr_guarded(inst.dst, dst, &mut gpr_env, &mut ops, &mut alloc_id);
                }
                SassOpcode::Vote => {
                    uses_subgroup_vote = true;
                    let pred = match inst.src[0] {
                        Some(SassOperand::Pred(p)) => {
                            if p == MAX_PRED_INDEX {
                                true_bool
                            } else {
                                pred_env.get(&p).copied().unwrap_or(false_bool)
                            }
                        }
                        _ => true_bool,
                    };
                    let dst = alloc_id();
                    ops.push(SsaOp::WarpBallot { dst, pred });
                    write_gpr_guarded(inst.dst, dst, &mut gpr_env, &mut ops, &mut alloc_id);
                }
                SassOpcode::Bar => {
                    ops.push(SsaOp::WorkgroupBarrier);
                }
                SassOpcode::Bra | SassOpcode::Bssy | SassOpcode::Bsync | SassOpcode::Exit => {
                    // Handled structurally via CFG terminators and reconvergence points.
                }
                SassOpcode::Wmma => {
                    return Err(LiftError::UnsupportedTensorOp {
                        arch,
                        opcode: SassOpcode::Wmma,
                    });
                }
            }
        }

        let term = match block.term {
            Terminator::Branch { target } => SsaTerminator::Branch(target),
            Terminator::CondBranch {
                guard,
                then_target,
                else_target,
            } => {
                let (cond, neg) = eval_guard(guard, &pred_env, true_bool, false_bool);
                if neg {
                    SsaTerminator::CondBranch {
                        cond,
                        then_target: else_target,
                        else_target: then_target,
                    }
                } else {
                    SsaTerminator::CondBranch {
                        cond,
                        then_target,
                        else_target,
                    }
                }
            }
            Terminator::Return => SsaTerminator::Return,
        };

        block_exit_gpr[b_idx] = gpr_env;
        block_exit_pred[b_idx] = pred_env;
        ssa_blocks.push(SsaBlock {
            id: block.id,
            preds: preds.clone(),
            phis,
            ops,
            term,
            reachable: true,
        });
    }

    // Back-patch loop-header phis with final back-edge predecessor definitions.
    for (b_idx, reg, is_pred, phi_dst) in loop_backedge_patches {
        if let Some(phi) = ssa_blocks[b_idx].phis.iter_mut().find(|p| p.dst == phi_dst) {
            for (pred, val) in &mut phi.incoming {
                if pred.0 as usize >= b_idx {
                    let src_map = if is_pred {
                        &block_exit_pred[pred.0 as usize]
                    } else {
                        &block_exit_gpr[pred.0 as usize]
                    };
                    if let Some(&updated) = src_map.get(&reg) {
                        *val = updated;
                    }
                }
            }
        }
    }

    Ok(SsaModule {
        blocks: ssa_blocks,
        value_count: next_id,
        phi_count,
        pred_phi_count,
        bda_access_count,
        workgroup_access_count,
        uses_subgroup_shuffle,
        uses_subgroup_vote,
        uses_workgroup_mem,
        shared_bytes: if uses_workgroup_mem {
            opts.shared_bytes
        } else {
            0
        },
        use_bda: opts.use_bda,
    })
}
