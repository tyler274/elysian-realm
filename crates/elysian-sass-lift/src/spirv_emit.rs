//! Pure-safe `#![no_std]` SPIR-V 1.6 (`0x00010600`) emitter targeting Vulkan 1.3.

use alloc::collections::BTreeMap;
use alloc::vec;
use alloc::vec::Vec;
use elysian_sass_ir::SpecialReg;

use crate::cfg::{BlockId, ControlFlowGraph, StructuredRegion};
use crate::ssa::{SsaId, SsaModule, SsaOp, SsaTerminator, SsaType};
use crate::{LiftError, LiftOptions, SPIRV_GENERATOR_ELYSIA, SPIRV_MAGIC, SPIRV_VERSION_1_6};

// SPIR-V opcodes.
const OP_EXT_INST_IMPORT: u16 = 11;
const OP_EXT_INST: u16 = 12;
const OP_MEMORY_MODEL: u16 = 14;
const OP_ENTRY_POINT: u16 = 15;
const OP_EXECUTION_MODE: u16 = 16;
const OP_CAPABILITY: u16 = 17;
const OP_TYPE_VOID: u16 = 19;
const OP_TYPE_BOOL: u16 = 20;
const OP_TYPE_INT: u16 = 21;
const OP_TYPE_FLOAT: u16 = 22;
const OP_TYPE_VECTOR: u16 = 23;
const OP_TYPE_ARRAY: u16 = 28;
const OP_TYPE_RUNTIME_ARRAY: u16 = 29;
const OP_TYPE_STRUCT: u16 = 30;
const OP_TYPE_POINTER: u16 = 32;
const OP_TYPE_FUNCTION: u16 = 33;
const OP_CONSTANT_TRUE: u16 = 41;
const OP_CONSTANT_FALSE: u16 = 42;
const OP_CONSTANT: u16 = 43;
const OP_FUNCTION: u16 = 54;
const OP_FUNCTION_END: u16 = 56;
const OP_VARIABLE: u16 = 59;
const OP_LOAD: u16 = 61;
const OP_STORE: u16 = 62;
const OP_ACCESS_CHAIN: u16 = 65;
const OP_DECORATE: u16 = 71;
const OP_MEMBER_DECORATE: u16 = 72;
const OP_COMPOSITE_EXTRACT: u16 = 81;
const OP_U_CONVERT: u16 = 113;
const OP_CONVERT_U_TO_PTR: u16 = 120;
const OP_BITCAST: u16 = 124;
const OP_I_ADD: u16 = 128;
const OP_F_ADD: u16 = 129;
const OP_I_MUL: u16 = 132;
const OP_F_MUL: u16 = 133;
const OP_SELECT: u16 = 169;
const OP_U_LESS_THAN: u16 = 176;
const OP_U_LESS_THAN_EQUAL: u16 = 178;
const OP_LOGICAL_AND: u16 = 167;
const OP_I_EQUAL: u16 = 170;
const OP_SHIFT_RIGHT_LOGICAL: u16 = 194;
const OP_SHIFT_LEFT_LOGICAL: u16 = 196;
const OP_BITWISE_OR: u16 = 197;
const OP_BITWISE_AND: u16 = 199;
const OP_CONTROL_BARRIER: u16 = 224;
const OP_ATOMIC_I_ADD: u16 = 234;
const OP_PHI: u16 = 245;
const OP_LOOP_MERGE: u16 = 246;
const OP_SELECTION_MERGE: u16 = 247;
const OP_LABEL: u16 = 248;
const OP_BRANCH: u16 = 249;
const OP_BRANCH_CONDITIONAL: u16 = 250;
const OP_RETURN: u16 = 253;
const OP_GROUP_NON_UNIFORM_BALLOT: u16 = 339;
const OP_GROUP_NON_UNIFORM_SHUFFLE: u16 = 345;

// SPIR-V capabilities, models, storage classes, decorations, scopes.
const CAP_SHADER: u32 = 1;
const CAP_INT64: u32 = 11;
const CAP_GROUP_NON_UNIFORM_BALLOT: u32 = 64;
const CAP_GROUP_NON_UNIFORM_SHUFFLE: u32 = 65;
const CAP_PHYSICAL_STORAGE_BUFFER_ADDRESSES: u32 = 5347;

const ADDR_MODEL_LOGICAL: u32 = 0;
const ADDR_MODEL_PHYSICAL_STORAGE_BUFFER_64: u32 = 5348;
const MEM_MODEL_GLSL450: u32 = 1;
const EXEC_MODEL_GL_COMPUTE: u32 = 5;
const EXEC_MODE_LOCAL_SIZE: u32 = 17;

const SC_INPUT: u32 = 1;
const SC_WORKGROUP: u32 = 4;
const SC_PUSH_CONSTANT: u32 = 9;
const SC_STORAGE_BUFFER: u32 = 12;
const SC_PHYSICAL_STORAGE_BUFFER: u32 = 5349;

const DEC_BLOCK: u32 = 2;
const DEC_ARRAY_STRIDE: u32 = 6;
const DEC_BUILT_IN: u32 = 11;
const DEC_BINDING: u32 = 33;
const DEC_DESCRIPTOR_SET: u32 = 34;
const DEC_OFFSET: u32 = 35;

const BUILTIN_WORKGROUP_SIZE: u32 = 25;
const BUILTIN_WORKGROUP_ID: u32 = 26;
const BUILTIN_LOCAL_INVOCATION_ID: u32 = 27;
const BUILTIN_GLOBAL_INVOCATION_ID: u32 = 28;
const BUILTIN_SUBGROUP_LOCAL_INVOCATION_ID: u32 = 41;

const SCOPE_DEVICE: u32 = 1;
const SCOPE_WORKGROUP: u32 = 2;
const SCOPE_SUBGROUP: u32 = 3;
const SEM_RELAXED: u32 = 0;
const SEM_ACQ_REL_WORKGROUP: u32 = 0x08 | 0x100;
const MEM_ACCESS_ALIGNED: u32 = 0x02;

const GLSL_SABS: u32 = 5;
const GLSL_FMA: u32 = 50;

/// Encodes a SPIR-V instruction header word (`(word_count << 16) | opcode`).
#[must_use]
pub const fn encode_op(word_count: u16, opcode: u16) -> u32 {
    ((word_count as u32) << 16) | (opcode as u32)
}

/// Writes the 5-word SPIR-V 1.6 header into `out`.
pub fn encode_spirv_header(bound: u32) -> [u32; 5] {
    [
        SPIRV_MAGIC,
        SPIRV_VERSION_1_6,
        SPIRV_GENERATOR_ELYSIA,
        bound,
        0,
    ]
}

fn push_op(out: &mut Vec<u32>, opcode: u16, operands: &[u32]) {
    let word_count = (operands.len() + 1) as u16;
    out.push(encode_op(word_count, opcode));
    out.extend_from_slice(operands);
}

fn push_str_words(out: &mut Vec<u32>, s: &str) {
    let bytes = s.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        let mut word = 0u32;
        for shift in 0..4usize {
            if i + shift < bytes.len() {
                word |= u32::from(bytes[i + shift]) << (shift * 8);
            }
        }
        out.push(word);
        i += 4;
    }
    if bytes.len().is_multiple_of(4) {
        out.push(0);
    }
}

fn op_str_word_len(s: &str) -> usize {
    (s.len() / 4) + 1
}

/// Emits a Khronos SPIR-V 1.6 module targeting Vulkan 1.3 from a validated CFG and SSA module.
pub fn emit_spirv_1_6(
    cfg: &ControlFlowGraph,
    ssa: &SsaModule,
    opts: LiftOptions,
) -> Result<Vec<u32>, LiftError> {
    let mut next_id = 1u32;
    let mut alloc = || -> u32 {
        let id = next_id;
        next_id += 1;
        id
    };

    // Inspect which builtins are actually needed.
    let mut need_tid = false;
    let mut need_cta = false;
    let mut need_ntid = false;
    let mut need_lane = false;
    let mut need_global_id = false;
    let mut const_u32_map: BTreeMap<u32, u32> = BTreeMap::new();
    let mut has_const_true = false;
    let mut has_const_false = false;
    let mut need_u64 = ssa.use_bda;

    for block in &ssa.blocks {
        if !block.reachable {
            continue;
        }
        for op in &block.ops {
            match *op {
                SsaOp::ConstU32 { value, .. } => {
                    const_u32_map.entry(value).or_insert(0);
                }
                SsaOp::ConstBool { value: true, .. } => has_const_true = true,
                SsaOp::ConstBool { value: false, .. } => has_const_false = true,
                SsaOp::LoadSpecial { reg, .. } => match reg {
                    SpecialReg::TidX | SpecialReg::TidY | SpecialReg::TidZ => need_tid = true,
                    SpecialReg::CtaIdX | SpecialReg::CtaIdY | SpecialReg::CtaIdZ => need_cta = true,
                    SpecialReg::NtidX | SpecialReg::NtidY | SpecialReg::NtidZ => need_ntid = true,
                    SpecialReg::LaneId => need_lane = true,
                    SpecialReg::ClockLo => need_global_id = true,
                },
                SsaOp::GlobalLoadU32 { is_bda, .. }
                | SsaOp::GlobalStoreU32 { is_bda, .. }
                | SsaOp::GlobalAtomicAddU32 { is_bda, .. }
                    if is_bda =>
                {
                    need_u64 = true;
                }
                _ => {}
            }
        }
    }
    // Always seed 0, 1, 2, 3, 4 for indexing, scopes, and guards.
    for v in [0u32, 1, 2, 3, 4, SEM_ACQ_REL_WORKGROUP] {
        const_u32_map.entry(v).or_insert(0);
    }
    if ssa.uses_workgroup_mem && ssa.shared_bytes > 0 {
        const_u32_map.entry(ssa.shared_bytes).or_insert(0);
        const_u32_map.entry(ssa.shared_bytes / 4).or_insert(0);
    }

    // Check global memory usage.
    let uses_logical_global = !ssa.use_bda
        && ssa.blocks.iter().any(|b| {
            b.reachable
                && b.ops.iter().any(|op| {
                    matches!(
                        op,
                        SsaOp::GlobalLoadU32 { .. }
                            | SsaOp::GlobalStoreU32 { .. }
                            | SsaOp::GlobalAtomicAddU32 { .. }
                    )
                })
        });

    let need_ballot = ssa.uses_subgroup_vote;
    let need_shuffle = ssa.uses_subgroup_shuffle;
    let need_subgroup_cap = need_ballot || need_shuffle || need_lane;

    // 1. Allocate fixed module IDs.
    let ext_glsl = alloc();
    let fn_main = alloc();

    let ty_void = alloc();
    let ty_bool = alloc();
    let ty_u32 = alloc();
    let ty_u64 = if need_u64 { Some(alloc()) } else { None };
    let ty_f32 = alloc();
    let ty_v3u32 = alloc();
    let ty_v4u32 = if need_ballot { Some(alloc()) } else { None };
    let ty_fn_void = alloc();

    let ptr_in_v3u32 = if need_tid || need_cta || need_ntid || need_global_id {
        Some(alloc())
    } else {
        None
    };
    let ptr_in_u32 = if need_tid || need_cta || need_ntid || need_global_id || need_lane {
        Some(alloc())
    } else {
        None
    };

    let var_tid = if need_tid { Some(alloc()) } else { None };
    let var_cta = if need_cta { Some(alloc()) } else { None };
    let var_ntid = if need_ntid { Some(alloc()) } else { None };
    let var_global_id = if need_global_id { Some(alloc()) } else { None };
    let var_lane = if need_lane { Some(alloc()) } else { None };

    // Logical storage buffer (binding 0, set 0).
    let (ty_rt_arr_u32, ty_ssbo_struct, ptr_ssbo_struct, ptr_ssbo_u32, var_ssbo) =
        if uses_logical_global {
            (
                Some(alloc()),
                Some(alloc()),
                Some(alloc()),
                Some(alloc()),
                Some(alloc()),
            )
        } else {
            (None, None, None, None, None)
        };

    // Push constant block holding buffer bounds (and base_addr u64 in BDA mode).
    let need_push_const = ssa.use_bda || uses_logical_global;
    let (ty_push_struct, ptr_push_struct, ptr_push_u64, ptr_push_u32, var_push) = if need_push_const
    {
        (
            Some(alloc()),
            Some(alloc()),
            if ssa.use_bda { Some(alloc()) } else { None },
            Some(alloc()),
            Some(alloc()),
        )
    } else {
        (None, None, None, None, None)
    };

    // PhysicalStorageBuffer pointer to u32 for BDA.
    let ptr_psb_u32 = if ssa.use_bda { Some(alloc()) } else { None };

    // Workgroup shared-memory array.
    let (ty_wg_arr, ptr_wg_arr, ptr_wg_u32, var_wg, const_wg_words) =
        if ssa.uses_workgroup_mem && ssa.shared_bytes > 0 {
            (
                Some(alloc()),
                Some(alloc()),
                Some(alloc()),
                Some(alloc()),
                Some(ssa.shared_bytes / 4),
            )
        } else {
            (None, None, None, None, None)
        };

    // Assign IDs to all u32 constants.
    for val_id in const_u32_map.values_mut() {
        *val_id = alloc();
    }
    let id_const_true = if has_const_true { Some(alloc()) } else { None };
    let id_const_false = if has_const_false { Some(alloc()) } else { None };
    let id_const_u64_4 = if ssa.use_bda { Some(alloc()) } else { None };

    // Pre-allocate SPIR-V label IDs for every reachable basic block.
    let mut block_entry_label: Vec<u32> = vec![0; cfg.blocks.len()];
    for (idx, b) in ssa.blocks.iter().enumerate() {
        if b.reachable {
            block_entry_label[idx] = alloc();
        }
    }

    // Pre-allocate SSA value IDs.
    let mut ssa_to_spv: BTreeMap<SsaId, u32> = BTreeMap::new();
    for b in &ssa.blocks {
        if !b.reachable {
            continue;
        }
        for phi in &b.phis {
            ssa_to_spv.insert(phi.dst, alloc());
        }
        for op in &b.ops {
            match *op {
                SsaOp::ConstU32 { dst, value } => {
                    ssa_to_spv.insert(dst, const_u32_map[&value]);
                }
                SsaOp::ConstBool { dst, value } => {
                    let cid = if value {
                        id_const_true.unwrap_or_else(&mut alloc)
                    } else {
                        id_const_false.unwrap_or_else(&mut alloc)
                    };
                    ssa_to_spv.insert(dst, cid);
                }
                SsaOp::LoadSpecial { dst, .. }
                | SsaOp::Copy { dst, .. }
                | SsaOp::IAdd3 { dst, .. }
                | SsaOp::IMad { dst, .. }
                | SsaOp::Lop3 { dst, .. }
                | SsaOp::ISetpLtU { dst, .. }
                | SsaOp::IAbs { dst, .. }
                | SsaOp::Shf { dst, .. }
                | SsaOp::Select { dst, .. }
                | SsaOp::FAdd { dst, .. }
                | SsaOp::FMul { dst, .. }
                | SsaOp::FFma { dst, .. }
                | SsaOp::GlobalLoadU32 { dst, .. }
                | SsaOp::GlobalAtomicAddU32 { dst, .. }
                | SsaOp::WorkgroupLoadU32 { dst, .. }
                | SsaOp::WarpShuffle { dst, .. }
                | SsaOp::WarpBallot { dst, .. } => {
                    ssa_to_spv.insert(dst, alloc());
                }
                SsaOp::GlobalStoreU32 { .. }
                | SsaOp::WorkgroupStoreU32 { .. }
                | SsaOp::WorkgroupBarrier => {}
            }
        }
    }

    // Check constant 0 ID.
    let c0 = const_u32_map[&0];
    let c1 = const_u32_map[&1];
    let c2 = const_u32_map[&2];
    let c3 = const_u32_map[&3];

    // Emit sections.
    let mut words: Vec<u32> = Vec::with_capacity(256);
    words.extend_from_slice(&[0; 5]); // header placeholder

    // 2. Capabilities.
    push_op(&mut words, OP_CAPABILITY, &[CAP_SHADER]);
    if ssa.use_bda {
        push_op(&mut words, OP_CAPABILITY, &[CAP_INT64]);
        push_op(
            &mut words,
            OP_CAPABILITY,
            &[CAP_PHYSICAL_STORAGE_BUFFER_ADDRESSES],
        );
    }
    if need_subgroup_cap {
        push_op(&mut words, OP_CAPABILITY, &[CAP_GROUP_NON_UNIFORM_BALLOT]);
    }
    if need_shuffle {
        push_op(&mut words, OP_CAPABILITY, &[CAP_GROUP_NON_UNIFORM_SHUFFLE]);
    }

    // 3. ExtInstImport "GLSL.std.450".
    let glsl_name = "GLSL.std.450";
    words.push(encode_op(
        (2 + op_str_word_len(glsl_name)) as u16,
        OP_EXT_INST_IMPORT,
    ));
    words.push(ext_glsl);
    push_str_words(&mut words, glsl_name);

    // 4. Memory model.
    if ssa.use_bda {
        push_op(
            &mut words,
            OP_MEMORY_MODEL,
            &[ADDR_MODEL_PHYSICAL_STORAGE_BUFFER_64, MEM_MODEL_GLSL450],
        );
    } else {
        push_op(
            &mut words,
            OP_MEMORY_MODEL,
            &[ADDR_MODEL_LOGICAL, MEM_MODEL_GLSL450],
        );
    }

    // 5. EntryPoint listing ALL referenced global variables (required by SPIR-V 1.4+).
    let mut interfaces = Vec::new();
    for v in [
        var_tid,
        var_cta,
        var_ntid,
        var_global_id,
        var_lane,
        var_ssbo,
        var_push,
        var_wg,
    ]
    .into_iter()
    .flatten()
    {
        interfaces.push(v);
    }
    let entry_name = "main";
    let ep_wc = (3 + op_str_word_len(entry_name) + interfaces.len()) as u16;
    words.push(encode_op(ep_wc, OP_ENTRY_POINT));
    words.push(EXEC_MODEL_GL_COMPUTE);
    words.push(fn_main);
    push_str_words(&mut words, entry_name);
    words.extend_from_slice(&interfaces);

    // 6. ExecutionMode LocalSize.
    let lx = opts.local_size[0].max(1);
    let ly = opts.local_size[1].max(1);
    let lz = opts.local_size[2].max(1);
    push_op(
        &mut words,
        OP_EXECUTION_MODE,
        &[fn_main, EXEC_MODE_LOCAL_SIZE, lx, ly, lz],
    );

    // 7. Decorations.
    if let Some(v) = var_tid {
        push_op(
            &mut words,
            OP_DECORATE,
            &[v, DEC_BUILT_IN, BUILTIN_LOCAL_INVOCATION_ID],
        );
    }
    if let Some(v) = var_cta {
        push_op(
            &mut words,
            OP_DECORATE,
            &[v, DEC_BUILT_IN, BUILTIN_WORKGROUP_ID],
        );
    }
    if let Some(v) = var_ntid {
        push_op(
            &mut words,
            OP_DECORATE,
            &[v, DEC_BUILT_IN, BUILTIN_WORKGROUP_SIZE],
        );
    }
    if let Some(v) = var_global_id {
        push_op(
            &mut words,
            OP_DECORATE,
            &[v, DEC_BUILT_IN, BUILTIN_GLOBAL_INVOCATION_ID],
        );
    }
    if let Some(v) = var_lane {
        push_op(
            &mut words,
            OP_DECORATE,
            &[v, DEC_BUILT_IN, BUILTIN_SUBGROUP_LOCAL_INVOCATION_ID],
        );
    }
    if let (Some(rt), Some(st), Some(v)) = (ty_rt_arr_u32, ty_ssbo_struct, var_ssbo) {
        push_op(&mut words, OP_DECORATE, &[rt, DEC_ARRAY_STRIDE, 4]);
        push_op(&mut words, OP_MEMBER_DECORATE, &[st, 0, DEC_OFFSET, 0]);
        push_op(&mut words, OP_DECORATE, &[st, DEC_BLOCK]);
        push_op(&mut words, OP_DECORATE, &[v, DEC_DESCRIPTOR_SET, 0]);
        push_op(&mut words, OP_DECORATE, &[v, DEC_BINDING, 0]);
    }
    if let Some(st) = ty_push_struct {
        push_op(&mut words, OP_DECORATE, &[st, DEC_BLOCK]);
        if ssa.use_bda {
            push_op(&mut words, OP_MEMBER_DECORATE, &[st, 0, DEC_OFFSET, 0]);
            push_op(&mut words, OP_MEMBER_DECORATE, &[st, 1, DEC_OFFSET, 8]);
        } else {
            push_op(&mut words, OP_MEMBER_DECORATE, &[st, 0, DEC_OFFSET, 0]);
        }
    }

    // 8. Types, constants, and global variables.
    push_op(&mut words, OP_TYPE_VOID, &[ty_void]);
    push_op(&mut words, OP_TYPE_BOOL, &[ty_bool]);
    push_op(&mut words, OP_TYPE_INT, &[ty_u32, 32, 0]);
    if let Some(u64_id) = ty_u64 {
        push_op(&mut words, OP_TYPE_INT, &[u64_id, 64, 0]);
    }
    push_op(&mut words, OP_TYPE_FLOAT, &[ty_f32, 32]);
    push_op(&mut words, OP_TYPE_VECTOR, &[ty_v3u32, ty_u32, 3]);
    if let Some(v4) = ty_v4u32 {
        push_op(&mut words, OP_TYPE_VECTOR, &[v4, ty_u32, 4]);
    }
    push_op(&mut words, OP_TYPE_FUNCTION, &[ty_fn_void, ty_void]);

    if let Some(p) = ptr_in_v3u32 {
        push_op(&mut words, OP_TYPE_POINTER, &[p, SC_INPUT, ty_v3u32]);
    }
    if let Some(p) = ptr_in_u32 {
        push_op(&mut words, OP_TYPE_POINTER, &[p, SC_INPUT, ty_u32]);
    }

    // Scalar constants (must appear before OpTypeArray referencing them).
    for (&val, &cid) in &const_u32_map {
        push_op(&mut words, OP_CONSTANT, &[ty_u32, cid, val]);
    }
    if let Some(cid) = id_const_true {
        push_op(&mut words, OP_CONSTANT_TRUE, &[ty_bool, cid]);
    }
    if let Some(cid) = id_const_false {
        push_op(&mut words, OP_CONSTANT_FALSE, &[ty_bool, cid]);
    }
    if let (Some(u64_id), Some(cid)) = (ty_u64, id_const_u64_4) {
        push_op(&mut words, OP_CONSTANT, &[u64_id, cid, 4, 0]);
    }

    if let (Some(rt), Some(st), Some(pst), Some(pu), Some(v)) = (
        ty_rt_arr_u32,
        ty_ssbo_struct,
        ptr_ssbo_struct,
        ptr_ssbo_u32,
        var_ssbo,
    ) {
        push_op(&mut words, OP_TYPE_RUNTIME_ARRAY, &[rt, ty_u32]);
        push_op(&mut words, OP_TYPE_STRUCT, &[st, rt]);
        push_op(&mut words, OP_TYPE_POINTER, &[pst, SC_STORAGE_BUFFER, st]);
        push_op(
            &mut words,
            OP_TYPE_POINTER,
            &[pu, SC_STORAGE_BUFFER, ty_u32],
        );
        push_op(&mut words, OP_VARIABLE, &[pst, v, SC_STORAGE_BUFFER]);
    }

    if let (Some(st), Some(pst), Some(pu32), Some(v)) =
        (ty_push_struct, ptr_push_struct, ptr_push_u32, var_push)
    {
        if ssa.use_bda {
            let u64_id = ty_u64.ok_or(LiftError::EmissionError("missing u64 type for BDA"))?;
            let pu64 =
                ptr_push_u64.ok_or(LiftError::EmissionError("missing push u64 ptr for BDA"))?;
            push_op(&mut words, OP_TYPE_STRUCT, &[st, u64_id, u64_id]);
            push_op(&mut words, OP_TYPE_POINTER, &[pst, SC_PUSH_CONSTANT, st]);
            push_op(
                &mut words,
                OP_TYPE_POINTER,
                &[pu64, SC_PUSH_CONSTANT, u64_id],
            );
            push_op(
                &mut words,
                OP_TYPE_POINTER,
                &[pu32, SC_PUSH_CONSTANT, ty_u32],
            );
        } else {
            push_op(&mut words, OP_TYPE_STRUCT, &[st, ty_u32]);
            push_op(&mut words, OP_TYPE_POINTER, &[pst, SC_PUSH_CONSTANT, st]);
            push_op(
                &mut words,
                OP_TYPE_POINTER,
                &[pu32, SC_PUSH_CONSTANT, ty_u32],
            );
        }
        push_op(&mut words, OP_VARIABLE, &[pst, v, SC_PUSH_CONSTANT]);
    }

    if let Some(p_psb) = ptr_psb_u32 {
        push_op(
            &mut words,
            OP_TYPE_POINTER,
            &[p_psb, SC_PHYSICAL_STORAGE_BUFFER, ty_u32],
        );
    }

    if let (Some(arr), Some(parr), Some(pu), Some(v), Some(wg_words)) =
        (ty_wg_arr, ptr_wg_arr, ptr_wg_u32, var_wg, const_wg_words)
    {
        let len_id = const_u32_map[&wg_words];
        push_op(&mut words, OP_TYPE_ARRAY, &[arr, ty_u32, len_id]);
        push_op(&mut words, OP_TYPE_POINTER, &[parr, SC_WORKGROUP, arr]);
        push_op(&mut words, OP_TYPE_POINTER, &[pu, SC_WORKGROUP, ty_u32]);
        push_op(&mut words, OP_VARIABLE, &[parr, v, SC_WORKGROUP]);
    }

    // Input built-in variables.
    if let (Some(p), Some(v)) = (ptr_in_v3u32, var_tid) {
        push_op(&mut words, OP_VARIABLE, &[p, v, SC_INPUT]);
    }
    if let (Some(p), Some(v)) = (ptr_in_v3u32, var_cta) {
        push_op(&mut words, OP_VARIABLE, &[p, v, SC_INPUT]);
    }
    if let (Some(p), Some(v)) = (ptr_in_v3u32, var_ntid) {
        push_op(&mut words, OP_VARIABLE, &[p, v, SC_INPUT]);
    }
    if let (Some(p), Some(v)) = (ptr_in_v3u32, var_global_id) {
        push_op(&mut words, OP_VARIABLE, &[p, v, SC_INPUT]);
    }
    if let (Some(p), Some(v)) = (ptr_in_u32, var_lane) {
        push_op(&mut words, OP_VARIABLE, &[p, v, SC_INPUT]);
    }

    // 9. Function body.
    push_op(&mut words, OP_FUNCTION, &[ty_void, fn_main, 0, ty_fn_void]);

    // Track actual exit label per block for exact OpPhi predecessor patching.
    let mut block_exit_label: Vec<u32> = block_entry_label.clone();
    // (word_index_in_words, logical_pred_block_id)
    let mut phi_pred_patches: Vec<(usize, BlockId)> = Vec::new();

    for (b_idx, block) in ssa.blocks.iter().enumerate() {
        if !block.reachable {
            continue;
        }
        let mut cur_label = block_entry_label[b_idx];
        push_op(&mut words, OP_LABEL, &[cur_label]);

        // Emit OpPhi strictly at the top of the block immediately after OpLabel.
        for phi in &block.phis {
            let dst = ssa_to_spv[&phi.dst];
            let ty = match phi.ty {
                SsaType::Bool => ty_bool,
                SsaType::U32 => ty_u32,
                SsaType::F32 => ty_f32,
            };
            let wc = (3 + phi.incoming.len() * 2) as u16;
            words.push(encode_op(wc, OP_PHI));
            words.push(ty);
            words.push(dst);
            for &(pred, val_ssa) in &phi.incoming {
                let val_id = ssa_to_spv[&val_ssa];
                words.push(val_id);
                let pred_word_idx = words.len();
                words.push(block_entry_label[pred.0 as usize]);
                phi_pred_patches.push((pred_word_idx, pred));
            }
        }

        // Emit block operations.
        for op in &block.ops {
            match *op {
                SsaOp::ConstU32 { .. } | SsaOp::ConstBool { .. } => {}
                SsaOp::LoadSpecial { dst, reg } => {
                    let out_id = ssa_to_spv[&dst];
                    let pin = ptr_in_u32.ok_or(LiftError::EmissionError("missing input ptr"))?;
                    let (src_var, comp) = match reg {
                        SpecialReg::TidX => (var_tid, Some(c0)),
                        SpecialReg::TidY => (var_tid, Some(c1)),
                        SpecialReg::TidZ => (var_tid, Some(c2)),
                        SpecialReg::CtaIdX => (var_cta, Some(c0)),
                        SpecialReg::CtaIdY => (var_cta, Some(c1)),
                        SpecialReg::CtaIdZ => (var_cta, Some(c2)),
                        SpecialReg::NtidX => (var_ntid, Some(c0)),
                        SpecialReg::NtidY => (var_ntid, Some(c1)),
                        SpecialReg::NtidZ => (var_ntid, Some(c2)),
                        SpecialReg::LaneId => (var_lane, None),
                        SpecialReg::ClockLo => (var_global_id, Some(c0)),
                    };
                    let var_id = src_var.ok_or(LiftError::EmissionError("missing builtin var"))?;
                    if let Some(c_idx) = comp {
                        let ptr_id = alloc();
                        push_op(&mut words, OP_ACCESS_CHAIN, &[pin, ptr_id, var_id, c_idx]);
                        push_op(&mut words, OP_LOAD, &[ty_u32, out_id, ptr_id]);
                    } else {
                        push_op(&mut words, OP_LOAD, &[ty_u32, out_id, var_id]);
                    }
                }
                SsaOp::Copy { dst, src } => {
                    let out_id = ssa_to_spv[&dst];
                    let src_id = ssa_to_spv[&src];
                    // Bitwise OR with 0 produces a valid SSA value with exact type u32.
                    push_op(&mut words, OP_BITWISE_OR, &[ty_u32, out_id, src_id, c0]);
                }
                SsaOp::IAdd3 { dst, a, b, c } => {
                    let out_id = ssa_to_spv[&dst];
                    let tmp = alloc();
                    push_op(
                        &mut words,
                        OP_I_ADD,
                        &[ty_u32, tmp, ssa_to_spv[&a], ssa_to_spv[&b]],
                    );
                    push_op(&mut words, OP_I_ADD, &[ty_u32, out_id, tmp, ssa_to_spv[&c]]);
                }
                SsaOp::IMad { dst, a, b, c } => {
                    let out_id = ssa_to_spv[&dst];
                    let prod = alloc();
                    push_op(
                        &mut words,
                        OP_I_MUL,
                        &[ty_u32, prod, ssa_to_spv[&a], ssa_to_spv[&b]],
                    );
                    push_op(
                        &mut words,
                        OP_I_ADD,
                        &[ty_u32, out_id, prod, ssa_to_spv[&c]],
                    );
                }
                SsaOp::Lop3 { dst, a, b, c } => {
                    let out_id = ssa_to_spv[&dst];
                    let tmp = alloc();
                    push_op(
                        &mut words,
                        OP_BITWISE_AND,
                        &[ty_u32, tmp, ssa_to_spv[&a], ssa_to_spv[&b]],
                    );
                    push_op(
                        &mut words,
                        OP_BITWISE_OR,
                        &[ty_u32, out_id, tmp, ssa_to_spv[&c]],
                    );
                }
                SsaOp::ISetpLtU { dst, a, b } => {
                    let out_id = ssa_to_spv[&dst];
                    push_op(
                        &mut words,
                        OP_U_LESS_THAN,
                        &[ty_bool, out_id, ssa_to_spv[&a], ssa_to_spv[&b]],
                    );
                }
                SsaOp::IAbs { dst, src } => {
                    let out_id = ssa_to_spv[&dst];
                    push_op(
                        &mut words,
                        OP_EXT_INST,
                        &[ty_u32, out_id, ext_glsl, GLSL_SABS, ssa_to_spv[&src]],
                    );
                }
                SsaOp::Shf { dst, a, b } => {
                    let out_id = ssa_to_spv[&dst];
                    push_op(
                        &mut words,
                        OP_SHIFT_LEFT_LOGICAL,
                        &[ty_u32, out_id, ssa_to_spv[&a], ssa_to_spv[&b]],
                    );
                }
                SsaOp::Select {
                    dst,
                    ty,
                    cond,
                    when_true,
                    when_false,
                } => {
                    let out_id = ssa_to_spv[&dst];
                    let ty_id = match ty {
                        SsaType::Bool => ty_bool,
                        SsaType::U32 => ty_u32,
                        SsaType::F32 => ty_f32,
                    };
                    push_op(
                        &mut words,
                        OP_SELECT,
                        &[
                            ty_id,
                            out_id,
                            ssa_to_spv[&cond],
                            ssa_to_spv[&when_true],
                            ssa_to_spv[&when_false],
                        ],
                    );
                }
                SsaOp::FAdd { dst, a, b } => {
                    let out_id = ssa_to_spv[&dst];
                    let fa = alloc();
                    let fb = alloc();
                    let fres = alloc();
                    push_op(&mut words, OP_BITCAST, &[ty_f32, fa, ssa_to_spv[&a]]);
                    push_op(&mut words, OP_BITCAST, &[ty_f32, fb, ssa_to_spv[&b]]);
                    push_op(&mut words, OP_F_ADD, &[ty_f32, fres, fa, fb]);
                    push_op(&mut words, OP_BITCAST, &[ty_u32, out_id, fres]);
                }
                SsaOp::FMul { dst, a, b } => {
                    let out_id = ssa_to_spv[&dst];
                    let fa = alloc();
                    let fb = alloc();
                    let fres = alloc();
                    push_op(&mut words, OP_BITCAST, &[ty_f32, fa, ssa_to_spv[&a]]);
                    push_op(&mut words, OP_BITCAST, &[ty_f32, fb, ssa_to_spv[&b]]);
                    push_op(&mut words, OP_F_MUL, &[ty_f32, fres, fa, fb]);
                    push_op(&mut words, OP_BITCAST, &[ty_u32, out_id, fres]);
                }
                SsaOp::FFma { dst, a, b, c } => {
                    let out_id = ssa_to_spv[&dst];
                    let fa = alloc();
                    let fb = alloc();
                    let fc = alloc();
                    let fres = alloc();
                    push_op(&mut words, OP_BITCAST, &[ty_f32, fa, ssa_to_spv[&a]]);
                    push_op(&mut words, OP_BITCAST, &[ty_f32, fb, ssa_to_spv[&b]]);
                    push_op(&mut words, OP_BITCAST, &[ty_f32, fc, ssa_to_spv[&c]]);
                    push_op(
                        &mut words,
                        OP_EXT_INST,
                        &[ty_f32, fres, ext_glsl, GLSL_FMA, fa, fb, fc],
                    );
                    push_op(&mut words, OP_BITCAST, &[ty_u32, out_id, fres]);
                }
                SsaOp::GlobalLoadU32 {
                    dst,
                    byte_offset,
                    is_bda,
                } => {
                    let out_id = ssa_to_spv[&dst];
                    let off_id = ssa_to_spv[&byte_offset];
                    if is_bda {
                        let u64_id =
                            ty_u64.ok_or(LiftError::EmissionError("missing u64 for BDA load"))?;
                        let pu64 =
                            ptr_push_u64.ok_or(LiftError::EmissionError("missing push u64 ptr"))?;
                        let p_psb =
                            ptr_psb_u32.ok_or(LiftError::EmissionError("missing psb ptr"))?;
                        let push_var =
                            var_push.ok_or(LiftError::EmissionError("missing push var"))?;
                        let c4_64 = id_const_u64_4
                            .ok_or(LiftError::EmissionError("missing u64 const 4"))?;

                        let base_ptr = alloc();
                        let base_val = alloc();
                        let bound_ptr = alloc();
                        let bound_val = alloc();
                        let off_u64 = alloc();
                        let end_u64 = alloc();
                        let in_bounds = alloc();
                        let rem = alloc();
                        let aligned = alloc();
                        let ok = alloc();
                        push_op(&mut words, OP_ACCESS_CHAIN, &[pu64, base_ptr, push_var, c0]);
                        push_op(&mut words, OP_LOAD, &[u64_id, base_val, base_ptr]);
                        push_op(
                            &mut words,
                            OP_ACCESS_CHAIN,
                            &[pu64, bound_ptr, push_var, c1],
                        );
                        push_op(&mut words, OP_LOAD, &[u64_id, bound_val, bound_ptr]);
                        push_op(&mut words, OP_U_CONVERT, &[u64_id, off_u64, off_id]);
                        push_op(&mut words, OP_I_ADD, &[u64_id, end_u64, off_u64, c4_64]);
                        push_op(
                            &mut words,
                            OP_U_LESS_THAN_EQUAL,
                            &[ty_bool, in_bounds, end_u64, bound_val],
                        );
                        push_op(&mut words, OP_BITWISE_AND, &[ty_u32, rem, off_id, c3]);
                        push_op(&mut words, OP_I_EQUAL, &[ty_bool, aligned, rem, c0]);
                        push_op(
                            &mut words,
                            OP_LOGICAL_AND,
                            &[ty_bool, ok, in_bounds, aligned],
                        );

                        let then_l = alloc();
                        let merge_l = alloc();
                        let prev_l = cur_label;
                        push_op(&mut words, OP_SELECTION_MERGE, &[merge_l, 0]);
                        push_op(&mut words, OP_BRANCH_CONDITIONAL, &[ok, then_l, merge_l]);
                        push_op(&mut words, OP_LABEL, &[then_l]);
                        let addr = alloc();
                        let psb_ptr = alloc();
                        let loaded = alloc();
                        push_op(&mut words, OP_I_ADD, &[u64_id, addr, base_val, off_u64]);
                        push_op(&mut words, OP_CONVERT_U_TO_PTR, &[p_psb, psb_ptr, addr]);
                        push_op(
                            &mut words,
                            OP_LOAD,
                            &[ty_u32, loaded, psb_ptr, MEM_ACCESS_ALIGNED, 4],
                        );
                        push_op(&mut words, OP_BRANCH, &[merge_l]);
                        push_op(&mut words, OP_LABEL, &[merge_l]);
                        push_op(
                            &mut words,
                            OP_PHI,
                            &[ty_u32, out_id, loaded, then_l, c0, prev_l],
                        );
                        cur_label = merge_l;
                    } else {
                        let pu_ssbo =
                            ptr_ssbo_u32.ok_or(LiftError::EmissionError("missing ssbo ptr"))?;
                        let ssbo_var =
                            var_ssbo.ok_or(LiftError::EmissionError("missing ssbo var"))?;
                        let pu_push =
                            ptr_push_u32.ok_or(LiftError::EmissionError("missing push u32 ptr"))?;
                        let push_var =
                            var_push.ok_or(LiftError::EmissionError("missing push var"))?;

                        let bnd_ptr = alloc();
                        let bnd_val = alloc();
                        let in_bounds = alloc();
                        push_op(
                            &mut words,
                            OP_ACCESS_CHAIN,
                            &[pu_push, bnd_ptr, push_var, c0],
                        );
                        push_op(&mut words, OP_LOAD, &[ty_u32, bnd_val, bnd_ptr]);
                        push_op(
                            &mut words,
                            OP_U_LESS_THAN,
                            &[ty_bool, in_bounds, off_id, bnd_val],
                        );

                        let then_l = alloc();
                        let merge_l = alloc();
                        let prev_l = cur_label;
                        push_op(&mut words, OP_SELECTION_MERGE, &[merge_l, 0]);
                        push_op(
                            &mut words,
                            OP_BRANCH_CONDITIONAL,
                            &[in_bounds, then_l, merge_l],
                        );
                        push_op(&mut words, OP_LABEL, &[then_l]);
                        let widx = alloc();
                        let elem_ptr = alloc();
                        let loaded = alloc();
                        push_op(
                            &mut words,
                            OP_SHIFT_RIGHT_LOGICAL,
                            &[ty_u32, widx, off_id, c2],
                        );
                        push_op(
                            &mut words,
                            OP_ACCESS_CHAIN,
                            &[pu_ssbo, elem_ptr, ssbo_var, c0, widx],
                        );
                        push_op(&mut words, OP_LOAD, &[ty_u32, loaded, elem_ptr]);
                        push_op(&mut words, OP_BRANCH, &[merge_l]);
                        push_op(&mut words, OP_LABEL, &[merge_l]);
                        push_op(
                            &mut words,
                            OP_PHI,
                            &[ty_u32, out_id, loaded, then_l, c0, prev_l],
                        );
                        cur_label = merge_l;
                    }
                }
                SsaOp::GlobalStoreU32 {
                    byte_offset,
                    value,
                    is_bda,
                } => {
                    let off_id = ssa_to_spv[&byte_offset];
                    let val_id = ssa_to_spv[&value];
                    if is_bda {
                        let u64_id =
                            ty_u64.ok_or(LiftError::EmissionError("missing u64 for BDA store"))?;
                        let pu64 =
                            ptr_push_u64.ok_or(LiftError::EmissionError("missing push u64 ptr"))?;
                        let p_psb =
                            ptr_psb_u32.ok_or(LiftError::EmissionError("missing psb ptr"))?;
                        let push_var =
                            var_push.ok_or(LiftError::EmissionError("missing push var"))?;
                        let c4_64 = id_const_u64_4
                            .ok_or(LiftError::EmissionError("missing u64 const 4"))?;

                        let base_ptr = alloc();
                        let base_val = alloc();
                        let bound_ptr = alloc();
                        let bound_val = alloc();
                        let off_u64 = alloc();
                        let end_u64 = alloc();
                        let in_bounds = alloc();
                        let rem = alloc();
                        let aligned = alloc();
                        let ok = alloc();
                        push_op(&mut words, OP_ACCESS_CHAIN, &[pu64, base_ptr, push_var, c0]);
                        push_op(&mut words, OP_LOAD, &[u64_id, base_val, base_ptr]);
                        push_op(
                            &mut words,
                            OP_ACCESS_CHAIN,
                            &[pu64, bound_ptr, push_var, c1],
                        );
                        push_op(&mut words, OP_LOAD, &[u64_id, bound_val, bound_ptr]);
                        push_op(&mut words, OP_U_CONVERT, &[u64_id, off_u64, off_id]);
                        push_op(&mut words, OP_I_ADD, &[u64_id, end_u64, off_u64, c4_64]);
                        push_op(
                            &mut words,
                            OP_U_LESS_THAN_EQUAL,
                            &[ty_bool, in_bounds, end_u64, bound_val],
                        );
                        push_op(&mut words, OP_BITWISE_AND, &[ty_u32, rem, off_id, c3]);
                        push_op(&mut words, OP_I_EQUAL, &[ty_bool, aligned, rem, c0]);
                        push_op(
                            &mut words,
                            OP_LOGICAL_AND,
                            &[ty_bool, ok, in_bounds, aligned],
                        );

                        let then_l = alloc();
                        let merge_l = alloc();
                        push_op(&mut words, OP_SELECTION_MERGE, &[merge_l, 0]);
                        push_op(&mut words, OP_BRANCH_CONDITIONAL, &[ok, then_l, merge_l]);
                        push_op(&mut words, OP_LABEL, &[then_l]);
                        let addr = alloc();
                        let psb_ptr = alloc();
                        push_op(&mut words, OP_I_ADD, &[u64_id, addr, base_val, off_u64]);
                        push_op(&mut words, OP_CONVERT_U_TO_PTR, &[p_psb, psb_ptr, addr]);
                        push_op(
                            &mut words,
                            OP_STORE,
                            &[psb_ptr, val_id, MEM_ACCESS_ALIGNED, 4],
                        );
                        push_op(&mut words, OP_BRANCH, &[merge_l]);
                        push_op(&mut words, OP_LABEL, &[merge_l]);
                        cur_label = merge_l;
                    } else {
                        let pu_ssbo =
                            ptr_ssbo_u32.ok_or(LiftError::EmissionError("missing ssbo ptr"))?;
                        let ssbo_var =
                            var_ssbo.ok_or(LiftError::EmissionError("missing ssbo var"))?;
                        let pu_push =
                            ptr_push_u32.ok_or(LiftError::EmissionError("missing push u32 ptr"))?;
                        let push_var =
                            var_push.ok_or(LiftError::EmissionError("missing push var"))?;

                        let bnd_ptr = alloc();
                        let bnd_val = alloc();
                        let in_bounds = alloc();
                        push_op(
                            &mut words,
                            OP_ACCESS_CHAIN,
                            &[pu_push, bnd_ptr, push_var, c0],
                        );
                        push_op(&mut words, OP_LOAD, &[ty_u32, bnd_val, bnd_ptr]);
                        push_op(
                            &mut words,
                            OP_U_LESS_THAN,
                            &[ty_bool, in_bounds, off_id, bnd_val],
                        );

                        let then_l = alloc();
                        let merge_l = alloc();
                        push_op(&mut words, OP_SELECTION_MERGE, &[merge_l, 0]);
                        push_op(
                            &mut words,
                            OP_BRANCH_CONDITIONAL,
                            &[in_bounds, then_l, merge_l],
                        );
                        push_op(&mut words, OP_LABEL, &[then_l]);
                        let widx = alloc();
                        let elem_ptr = alloc();
                        push_op(
                            &mut words,
                            OP_SHIFT_RIGHT_LOGICAL,
                            &[ty_u32, widx, off_id, c2],
                        );
                        push_op(
                            &mut words,
                            OP_ACCESS_CHAIN,
                            &[pu_ssbo, elem_ptr, ssbo_var, c0, widx],
                        );
                        push_op(&mut words, OP_STORE, &[elem_ptr, val_id]);
                        push_op(&mut words, OP_BRANCH, &[merge_l]);
                        push_op(&mut words, OP_LABEL, &[merge_l]);
                        cur_label = merge_l;
                    }
                }
                SsaOp::GlobalAtomicAddU32 {
                    dst,
                    byte_offset,
                    value,
                    is_bda,
                } => {
                    let out_id = ssa_to_spv[&dst];
                    let off_id = ssa_to_spv[&byte_offset];
                    let val_id = ssa_to_spv[&value];
                    let scope_id = const_u32_map[&SCOPE_DEVICE];
                    let sem_id = const_u32_map[&SEM_RELAXED];
                    if is_bda {
                        let u64_id =
                            ty_u64.ok_or(LiftError::EmissionError("missing u64 for BDA atom"))?;
                        let pu64 =
                            ptr_push_u64.ok_or(LiftError::EmissionError("missing push u64 ptr"))?;
                        let p_psb =
                            ptr_psb_u32.ok_or(LiftError::EmissionError("missing psb ptr"))?;
                        let push_var =
                            var_push.ok_or(LiftError::EmissionError("missing push var"))?;
                        let c4_64 = id_const_u64_4
                            .ok_or(LiftError::EmissionError("missing u64 const 4"))?;

                        let base_ptr = alloc();
                        let base_val = alloc();
                        let bound_ptr = alloc();
                        let bound_val = alloc();
                        let off_u64 = alloc();
                        let end_u64 = alloc();
                        let in_bounds = alloc();
                        let rem = alloc();
                        let aligned = alloc();
                        let ok = alloc();
                        push_op(&mut words, OP_ACCESS_CHAIN, &[pu64, base_ptr, push_var, c0]);
                        push_op(&mut words, OP_LOAD, &[u64_id, base_val, base_ptr]);
                        push_op(
                            &mut words,
                            OP_ACCESS_CHAIN,
                            &[pu64, bound_ptr, push_var, c1],
                        );
                        push_op(&mut words, OP_LOAD, &[u64_id, bound_val, bound_ptr]);
                        push_op(&mut words, OP_U_CONVERT, &[u64_id, off_u64, off_id]);
                        push_op(&mut words, OP_I_ADD, &[u64_id, end_u64, off_u64, c4_64]);
                        push_op(
                            &mut words,
                            OP_U_LESS_THAN_EQUAL,
                            &[ty_bool, in_bounds, end_u64, bound_val],
                        );
                        push_op(&mut words, OP_BITWISE_AND, &[ty_u32, rem, off_id, c3]);
                        push_op(&mut words, OP_I_EQUAL, &[ty_bool, aligned, rem, c0]);
                        push_op(
                            &mut words,
                            OP_LOGICAL_AND,
                            &[ty_bool, ok, in_bounds, aligned],
                        );

                        let then_l = alloc();
                        let merge_l = alloc();
                        let prev_l = cur_label;
                        push_op(&mut words, OP_SELECTION_MERGE, &[merge_l, 0]);
                        push_op(&mut words, OP_BRANCH_CONDITIONAL, &[ok, then_l, merge_l]);
                        push_op(&mut words, OP_LABEL, &[then_l]);
                        let addr = alloc();
                        let psb_ptr = alloc();
                        let old_val = alloc();
                        push_op(&mut words, OP_I_ADD, &[u64_id, addr, base_val, off_u64]);
                        push_op(&mut words, OP_CONVERT_U_TO_PTR, &[p_psb, psb_ptr, addr]);
                        push_op(
                            &mut words,
                            OP_ATOMIC_I_ADD,
                            &[ty_u32, old_val, psb_ptr, scope_id, sem_id, val_id],
                        );
                        push_op(&mut words, OP_BRANCH, &[merge_l]);
                        push_op(&mut words, OP_LABEL, &[merge_l]);
                        push_op(
                            &mut words,
                            OP_PHI,
                            &[ty_u32, out_id, old_val, then_l, c0, prev_l],
                        );
                        cur_label = merge_l;
                    } else {
                        let pu_ssbo =
                            ptr_ssbo_u32.ok_or(LiftError::EmissionError("missing ssbo ptr"))?;
                        let ssbo_var =
                            var_ssbo.ok_or(LiftError::EmissionError("missing ssbo var"))?;
                        let widx = alloc();
                        let elem_ptr = alloc();
                        push_op(
                            &mut words,
                            OP_SHIFT_RIGHT_LOGICAL,
                            &[ty_u32, widx, off_id, c2],
                        );
                        push_op(
                            &mut words,
                            OP_ACCESS_CHAIN,
                            &[pu_ssbo, elem_ptr, ssbo_var, c0, widx],
                        );
                        push_op(
                            &mut words,
                            OP_ATOMIC_I_ADD,
                            &[ty_u32, out_id, elem_ptr, scope_id, sem_id, val_id],
                        );
                    }
                }
                SsaOp::WorkgroupLoadU32 { dst, byte_offset } => {
                    let out_id = ssa_to_spv[&dst];
                    let off_id = ssa_to_spv[&byte_offset];
                    let pu_wg =
                        ptr_wg_u32.ok_or(LiftError::EmissionError("missing workgroup ptr"))?;
                    let wg_var = var_wg.ok_or(LiftError::EmissionError("missing workgroup var"))?;
                    let wg_bound = const_u32_map[&ssa.shared_bytes];
                    let in_bounds = alloc();
                    push_op(
                        &mut words,
                        OP_U_LESS_THAN,
                        &[ty_bool, in_bounds, off_id, wg_bound],
                    );
                    let then_l = alloc();
                    let merge_l = alloc();
                    let prev_l = cur_label;
                    push_op(&mut words, OP_SELECTION_MERGE, &[merge_l, 0]);
                    push_op(
                        &mut words,
                        OP_BRANCH_CONDITIONAL,
                        &[in_bounds, then_l, merge_l],
                    );
                    push_op(&mut words, OP_LABEL, &[then_l]);
                    let widx = alloc();
                    let elem_ptr = alloc();
                    let loaded = alloc();
                    push_op(
                        &mut words,
                        OP_SHIFT_RIGHT_LOGICAL,
                        &[ty_u32, widx, off_id, c2],
                    );
                    push_op(
                        &mut words,
                        OP_ACCESS_CHAIN,
                        &[pu_wg, elem_ptr, wg_var, widx],
                    );
                    push_op(&mut words, OP_LOAD, &[ty_u32, loaded, elem_ptr]);
                    push_op(&mut words, OP_BRANCH, &[merge_l]);
                    push_op(&mut words, OP_LABEL, &[merge_l]);
                    push_op(
                        &mut words,
                        OP_PHI,
                        &[ty_u32, out_id, loaded, then_l, c0, prev_l],
                    );
                    cur_label = merge_l;
                }
                SsaOp::WorkgroupStoreU32 { byte_offset, value } => {
                    let off_id = ssa_to_spv[&byte_offset];
                    let val_id = ssa_to_spv[&value];
                    let pu_wg =
                        ptr_wg_u32.ok_or(LiftError::EmissionError("missing workgroup ptr"))?;
                    let wg_var = var_wg.ok_or(LiftError::EmissionError("missing workgroup var"))?;
                    let wg_bound = const_u32_map[&ssa.shared_bytes];
                    let in_bounds = alloc();
                    push_op(
                        &mut words,
                        OP_U_LESS_THAN,
                        &[ty_bool, in_bounds, off_id, wg_bound],
                    );
                    let then_l = alloc();
                    let merge_l = alloc();
                    push_op(&mut words, OP_SELECTION_MERGE, &[merge_l, 0]);
                    push_op(
                        &mut words,
                        OP_BRANCH_CONDITIONAL,
                        &[in_bounds, then_l, merge_l],
                    );
                    push_op(&mut words, OP_LABEL, &[then_l]);
                    let widx = alloc();
                    let elem_ptr = alloc();
                    push_op(
                        &mut words,
                        OP_SHIFT_RIGHT_LOGICAL,
                        &[ty_u32, widx, off_id, c2],
                    );
                    push_op(
                        &mut words,
                        OP_ACCESS_CHAIN,
                        &[pu_wg, elem_ptr, wg_var, widx],
                    );
                    push_op(&mut words, OP_STORE, &[elem_ptr, val_id]);
                    push_op(&mut words, OP_BRANCH, &[merge_l]);
                    push_op(&mut words, OP_LABEL, &[merge_l]);
                    cur_label = merge_l;
                }
                SsaOp::WarpShuffle { dst, value, lane } => {
                    let out_id = ssa_to_spv[&dst];
                    let sg_id = const_u32_map[&SCOPE_SUBGROUP];
                    push_op(
                        &mut words,
                        OP_GROUP_NON_UNIFORM_SHUFFLE,
                        &[ty_u32, out_id, sg_id, ssa_to_spv[&value], ssa_to_spv[&lane]],
                    );
                }
                SsaOp::WarpBallot { dst, pred } => {
                    let out_id = ssa_to_spv[&dst];
                    let v4 =
                        ty_v4u32.ok_or(LiftError::EmissionError("missing v4u32 for ballot"))?;
                    let sg_id = const_u32_map[&SCOPE_SUBGROUP];
                    let ballot_vec = alloc();
                    push_op(
                        &mut words,
                        OP_GROUP_NON_UNIFORM_BALLOT,
                        &[v4, ballot_vec, sg_id, ssa_to_spv[&pred]],
                    );
                    push_op(
                        &mut words,
                        OP_COMPOSITE_EXTRACT,
                        &[ty_u32, out_id, ballot_vec, 0],
                    );
                }
                SsaOp::WorkgroupBarrier => {
                    let wg_scope = const_u32_map[&SCOPE_WORKGROUP];
                    // Ensure semantics constant exists (allocate dynamically? No, use preallocated!).
                    // Wait: allocate SEM_ACQ_REL_WORKGROUP in const_u32_map before body emission.
                    let sem = const_u32_map
                        .get(&SEM_ACQ_REL_WORKGROUP)
                        .copied()
                        .unwrap_or(c0);
                    push_op(&mut words, OP_CONTROL_BARRIER, &[wg_scope, wg_scope, sem]);
                }
            }
        }

        // Record actual exit label for this block before emitting its terminator.
        block_exit_label[b_idx] = cur_label;

        // Emit structured merge header right before branch if this block is a region header.
        if let Some(region) = cfg.region_for_header(block.id) {
            match region {
                StructuredRegion::Selection { merge, .. } => {
                    if let SsaTerminator::CondBranch { .. } = block.term {
                        push_op(
                            &mut words,
                            OP_SELECTION_MERGE,
                            &[block_entry_label[merge.0 as usize], 0],
                        );
                    }
                }
                StructuredRegion::Loop {
                    continue_block,
                    merge,
                    ..
                } => {
                    if matches!(
                        block.term,
                        SsaTerminator::CondBranch { .. } | SsaTerminator::Branch(_)
                    ) {
                        push_op(
                            &mut words,
                            OP_LOOP_MERGE,
                            &[
                                block_entry_label[merge.0 as usize],
                                block_entry_label[continue_block.0 as usize],
                                0,
                            ],
                        );
                    }
                }
            }
        }

        match block.term {
            SsaTerminator::Branch(target) => {
                push_op(
                    &mut words,
                    OP_BRANCH,
                    &[block_entry_label[target.0 as usize]],
                );
            }
            SsaTerminator::CondBranch {
                cond,
                then_target,
                else_target,
            } => {
                push_op(
                    &mut words,
                    OP_BRANCH_CONDITIONAL,
                    &[
                        ssa_to_spv[&cond],
                        block_entry_label[then_target.0 as usize],
                        block_entry_label[else_target.0 as usize],
                    ],
                );
            }
            SsaTerminator::Return => {
                push_op(&mut words, OP_RETURN, &[]);
            }
        }
    }

    push_op(&mut words, OP_FUNCTION_END, &[]);

    // Patch OpPhi predecessor labels with actual post-split exit labels.
    for (word_idx, pred_block) in phi_pred_patches {
        words[word_idx] = block_exit_label[pred_block.0 as usize];
    }

    // Write final SPIR-V 1.6 header.
    let header = encode_spirv_header(next_id);
    words[0..5].copy_from_slice(&header);

    Ok(words)
}
