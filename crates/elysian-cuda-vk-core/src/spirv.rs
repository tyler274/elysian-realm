//! Pure-Rust PTX -> SPIR-V 1.5 `GLCompute` compiler.
//!
//! Emits vendor-agnostic SPIR-V 1.5 binaries using:
//! - Descriptor Set `0`, bindings `0..storage_binding_count` (`StorageBuffer`
//!   backed by `struct { uint data[]; }`, bound at offset `0`).
//! - Push constants (`VK_SHADER_STAGE_COMPUTE_BIT`, offset `0`, up to `128`
//!   bytes) holding raw scalar arguments and resolved `u64` buffer base
//!   offsets (low `u32` word read inside the shader, so zero `Int64`
//!   capability is required for pointer arithmetic).
//! - Optional `Workgroup` storage array for `.shared` / `extern .shared` and
//!   `OpControlBarrier` for `bar.sync`.

use std::collections::{BTreeMap, BTreeSet, HashMap};

use crate::ptx::{Operand, PtxEntry, PtxItem, PtxModule, PtxType, SpecialReg};

/// SPIR-V magic number (`0x07230203`).
pub const SPIRV_MAGIC: u32 = 0x0723_0203;
/// SPIR-V 1.5 version word (`0x00010500`).
pub const SPIRV_VERSION_1_5: u32 = 0x0001_0500;
/// Generator magic (`"ELYS"`).
pub const SPIRV_GENERATOR_ELYSIA: u32 = 0x454C_5953;
/// Default workgroup size when caller passes zero dimensions.
pub const DEFAULT_LOCAL_SIZE: [u32; 3] = [64, 1, 1];
/// Maximum push constant block size guaranteed by Vulkan 1.1+ (128 bytes).
pub const MAX_PUSH_CONSTANT_BYTES: u32 = 128;

// SPIR-V opcodes used by this emitter.
const OP_CAPABILITY: u16 = 17;
const OP_EXT_INST_IMPORT: u16 = 11;
const OP_EXT_INST: u16 = 12;
const OP_MEMORY_MODEL: u16 = 14;
const OP_ENTRY_POINT: u16 = 15;
const OP_EXECUTION_MODE: u16 = 16;
const OP_NAME: u16 = 5;
const OP_DECORATE: u16 = 71;
const OP_MEMBER_DECORATE: u16 = 72;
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
const OP_CONVERT_F_TO_U: u16 = 109;
const OP_CONVERT_F_TO_S: u16 = 110;
const OP_CONVERT_S_TO_F: u16 = 111;
const OP_CONVERT_U_TO_F: u16 = 112;
const OP_BITCAST: u16 = 124;
const OP_S_NEGATE: u16 = 126;
const OP_F_NEGATE: u16 = 127;
const OP_I_ADD: u16 = 128;
const OP_F_ADD: u16 = 129;
const OP_I_SUB: u16 = 130;
const OP_F_SUB: u16 = 131;
const OP_I_MUL: u16 = 132;
const OP_F_MUL: u16 = 133;
const OP_U_DIV: u16 = 134;
const OP_S_DIV: u16 = 135;
const OP_F_DIV: u16 = 136;
const OP_U_MOD: u16 = 137;
const OP_S_REM: u16 = 138;
const OP_LOGICAL_NOT_EQUAL: u16 = 165;
const OP_LOGICAL_OR: u16 = 166;
const OP_LOGICAL_AND: u16 = 167;
const OP_LOGICAL_NOT: u16 = 168;
const OP_SELECT: u16 = 169;
const OP_I_EQUAL: u16 = 170;
const OP_I_NOT_EQUAL: u16 = 171;
const OP_U_GREATER_THAN: u16 = 172;
const OP_S_GREATER_THAN: u16 = 173;
const OP_U_GREATER_THAN_EQUAL: u16 = 174;
const OP_S_GREATER_THAN_EQUAL: u16 = 175;
const OP_U_LESS_THAN: u16 = 176;
const OP_S_LESS_THAN: u16 = 177;
const OP_U_LESS_THAN_EQUAL: u16 = 178;
const OP_S_LESS_THAN_EQUAL: u16 = 179;
const OP_F_ORD_EQUAL: u16 = 180;
const OP_F_ORD_NOT_EQUAL: u16 = 182;
const OP_F_ORD_LESS_THAN: u16 = 184;
const OP_F_ORD_GREATER_THAN: u16 = 186;
const OP_F_ORD_LESS_THAN_EQUAL: u16 = 188;
const OP_F_ORD_GREATER_THAN_EQUAL: u16 = 190;
const OP_SHIFT_RIGHT_LOGICAL: u16 = 194;
const OP_SHIFT_RIGHT_ARITHMETIC: u16 = 195;
const OP_SHIFT_LEFT_LOGICAL: u16 = 196;
const OP_BITWISE_OR: u16 = 197;
const OP_BITWISE_XOR: u16 = 198;
const OP_BITWISE_AND: u16 = 199;
const OP_NOT: u16 = 200;
const OP_CONTROL_BARRIER: u16 = 224;
const OP_ATOMIC_EXCHANGE: u16 = 229;
const OP_ATOMIC_I_ADD: u16 = 234;
const OP_ATOMIC_S_MIN: u16 = 237;
const OP_ATOMIC_U_MIN: u16 = 238;
const OP_ATOMIC_S_MAX: u16 = 239;
const OP_ATOMIC_U_MAX: u16 = 240;
const OP_ATOMIC_AND: u16 = 241;
const OP_ATOMIC_OR: u16 = 242;
const OP_ATOMIC_XOR: u16 = 243;
const OP_ATOMIC_COMPARE_EXCHANGE: u16 = 230;
const OP_LOOP_MERGE: u16 = 246;
const OP_SELECTION_MERGE: u16 = 247;
const OP_LABEL: u16 = 248;
const OP_BRANCH: u16 = 249;
const OP_BRANCH_CONDITIONAL: u16 = 250;
const OP_SWITCH: u16 = 251;
const OP_KILL: u16 = 252;
const OP_RETURN: u16 = 253;
const OP_RETURN_VALUE: u16 = 254;
const OP_UNREACHABLE: u16 = 255;
const OP_TERMINATE_INVOCATION: u16 = 4416;

// SPIR-V enums.
const CAP_SHADER: u32 = 1;
const ADDR_MODEL_LOGICAL: u32 = 0;
const MEM_MODEL_GLSL450: u32 = 1;
const EXEC_MODEL_GL_COMPUTE: u32 = 5;
const EXEC_MODE_LOCAL_SIZE: u32 = 17;
const DEC_BLOCK: u32 = 2;
const DEC_ARRAY_STRIDE: u32 = 6;
const DEC_BUILT_IN: u32 = 11;
const DEC_BINDING: u32 = 33;
const DEC_DESCRIPTOR_SET: u32 = 34;
const DEC_OFFSET: u32 = 35;
const BUILTIN_NUM_WORKGROUPS: u32 = 24;
const BUILTIN_WORKGROUP_ID: u32 = 26;
const BUILTIN_LOCAL_INVOCATION_ID: u32 = 27;
const BUILTIN_GLOBAL_INVOCATION_ID: u32 = 28;
const SC_INPUT: u32 = 1;
const SC_WORKGROUP: u32 = 4;
const SC_FUNCTION: u32 = 7;
const SC_PUSH_CONSTANT: u32 = 9;
const SC_STORAGE_BUFFER: u32 = 12;
const SCOPE_DEVICE: u32 = 1;
const SCOPE_WORKGROUP: u32 = 2;
const SEM_RELAXED: u32 = 0;
const SEM_ACQ_REL_WORKGROUP: u32 = 0x08 | 0x100;

// GLSL.std.450 extended instruction opcodes.
const GLSL_FABS: u32 = 4;
const GLSL_SABS: u32 = 5;
const GLSL_FMIN: u32 = 37;
const GLSL_UMIN: u32 = 38;
const GLSL_SMIN: u32 = 39;
const GLSL_FMAX: u32 = 40;
const GLSL_UMAX: u32 = 41;
const GLSL_SMAX: u32 = 42;
const GLSL_FMA: u32 = 50;

/// Options controlling SPIR-V 1.5 code generation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CompileOptions {
    /// Compute workgroup dimensions `[x, y, z]`.
    pub local_size: [u32; 3],
    /// Extra dynamic shared memory requested at `cuLaunchKernel`.
    pub dynamic_shared_bytes: u32,
}

impl Default for CompileOptions {
    fn default() -> Self {
        Self {
            local_size: DEFAULT_LOCAL_SIZE,
            dynamic_shared_bytes: 0,
        }
    }
}

/// ABI binding metadata for one CUDA kernel parameter.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParamBinding {
    /// Index in `PtxEntry::params` / `kernelParams[]`.
    pub param_index: usize,
    /// Parameter name.
    pub param_name: String,
    /// Byte offset inside the push-constant block.
    pub byte_offset: u32,
    /// Raw byte size of the parameter.
    pub byte_size: u32,
    /// Descriptor binding index in Set `0` (`Some(b)` for pointer params).
    pub descriptor_binding: Option<u32>,
}

/// Compiled SPIR-V 1.5 compute shader ready for `vkCreateShaderModule`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CompiledKernel {
    /// Original CUDA kernel entry symbol name.
    pub entry_name: String,
    /// Valid SPIR-V 1.5 binary words (`OpEntryPoint` name is `"main"`).
    pub spirv_words: Vec<u32>,
    /// Compiled `LocalSize` `[x, y, z]`.
    pub local_size: [u32; 3],
    /// Push constant block size in bytes (4-byte aligned, `<= 128`).
    pub push_constant_size: u32,
    /// Number of `StorageBuffer` descriptor bindings in Set `0` (`0..N`).
    pub storage_binding_count: u32,
    /// Parameter-to-push-constant/descriptor mapping in declaration order.
    pub params: Vec<ParamBinding>,
    /// True if shader emits `OpControlBarrier`.
    pub uses_barriers: bool,
    /// True if shader declares a `Workgroup` shared memory array.
    pub uses_shared_memory: bool,
    /// Total allocated `Workgroup` shared memory in bytes (4-byte aligned).
    pub shared_memory_bytes: u32,
}

/// Errors returned by [`compile_entry`] and [`validate_spirv_words`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SpirvError {
    /// Requested entry symbol was not found in the module.
    EntryNotFound(String),
    /// Push constants exceed the guaranteed Vulkan 1.1+ limit (128 bytes).
    PushConstantOverflow(u32),
    /// Unsupported PTX instruction or operand shape.
    Unsupported(String),
    /// Invalid or malformed SPIR-V word stream.
    InvalidSpirv(String),
    /// Internal invariant failure (missing register/label).
    Internal(String),
}

/// Zero-allocation structural framing check for a SPIR-V word stream.
///
/// Used by both [`validate_spirv_words`] and bounded model-checking proofs.
#[must_use]
pub const fn is_valid_spirv_framing(words: &[u32]) -> bool {
    if words.len() < 5 || words[0] != SPIRV_MAGIC || words[3] == 0 {
        return false;
    }
    let version = words[1];
    if (version & 0xFF00_00FF) != 0 {
        return false;
    }
    let major = (version >> 16) & 0xFF;
    let minor = (version >> 8) & 0xFF;
    if major != 1 || minor > 6 {
        return false;
    }
    let mut pos = 5usize;
    while pos < words.len() {
        let head = words[pos];
        let wc = (head >> 16) as usize;
        let opcode = head & 0xFFFF;
        if wc == 0 || opcode == 0 {
            return false;
        }
        let Some(next) = pos.checked_add(wc) else {
            return false;
        };
        if next > words.len() {
            return false;
        }
        pos = next;
    }
    true
}

/// Returns `true` if `opcode` is a valid SPIR-V 1.5 basic-block terminator.
#[must_use]
pub const fn is_spirv_terminator(opcode: u16) -> bool {
    matches!(
        opcode,
        OP_BRANCH
            | OP_BRANCH_CONDITIONAL
            | OP_SWITCH
            | OP_KILL
            | OP_RETURN
            | OP_RETURN_VALUE
            | OP_UNREACHABLE
            | OP_TERMINATE_INVOCATION
    )
}

/// Zero-allocation SPIR-V 1.5 CFG block-termination validator.
///
/// Verifies:
/// 1. Framing and header pass [`is_valid_spirv_framing`].
/// 2. Inside every `OpFunction .. OpFunctionEnd`, every `OpLabel` opens a basic
///    block that terminates with a valid terminator instruction (see
///    [`is_spirv_terminator`]) before the next `OpLabel` or `OpFunctionEnd`.
/// 3. No instruction appears after a terminator before the next `OpLabel` or
///    `OpFunctionEnd`.
/// 4. Every opened `OpFunction` is closed by `OpFunctionEnd`.
#[must_use]
pub const fn is_valid_cfg_terminators(words: &[u32]) -> bool {
    if !is_valid_spirv_framing(words) {
        return false;
    }
    let mut pos = 5usize;
    let mut in_func = false;
    let mut in_block = false;
    let mut saw_terminator = false;
    while pos < words.len() {
        let head = words[pos];
        let wc = (head >> 16) as usize;
        let opcode = (head & 0xFFFF) as u16;
        let Some(next) = pos.checked_add(wc) else {
            return false;
        };
        if opcode == OP_FUNCTION {
            if in_func {
                return false;
            }
            in_func = true;
            in_block = false;
            saw_terminator = false;
        } else if opcode == OP_FUNCTION_END {
            if !in_func || (in_block && !saw_terminator) {
                return false;
            }
            in_func = false;
            in_block = false;
            saw_terminator = false;
        } else if in_func {
            if opcode == OP_LABEL {
                if in_block && !saw_terminator {
                    return false;
                }
                in_block = true;
                saw_terminator = false;
            } else if opcode == 55 {
                // OpFunctionParameter may appear before the first OpLabel.
                if in_block {
                    return false;
                }
            } else {
                if !in_block || saw_terminator {
                    return false;
                }
                if is_spirv_terminator(opcode) {
                    saw_terminator = true;
                }
            }
        }
        pos = next;
    }
    !in_func
}

/// Validates SPIR-V 1.5 CFG block termination, returning a descriptive error
/// when any basic block lacks a terminator or violates function/block nesting.
pub fn validate_cfg_terminators(words: &[u32]) -> Result<(), SpirvError> {
    if is_valid_cfg_terminators(words) {
        Ok(())
    } else {
        Err(SpirvError::InvalidSpirv(
            "SPIR-V CFG violation: unterminated or malformed basic block".to_owned(),
        ))
    }
}

/// Pure-safe structural validator for a SPIR-V binary word stream.
///
/// Checks header magic, version (`>= 1.0`), non-zero ID bound, and exact
/// instruction word-count framing with zero panics or unchecked indexing.
pub fn validate_spirv_words(words: &[u32]) -> Result<(), SpirvError> {
    if is_valid_spirv_framing(words) {
        return Ok(());
    }
    if words.len() < 5 {
        return Err(SpirvError::InvalidSpirv(
            "SPIR-V stream shorter than 5-word header".to_owned(),
        ));
    }
    if words[0] != SPIRV_MAGIC {
        return Err(SpirvError::InvalidSpirv(format!(
            "bad SPIR-V magic: {:#x}",
            words[0]
        )));
    }
    let major = (words[1] >> 16) & 0xFF;
    let minor = (words[1] >> 8) & 0xFF;
    if (words[1] & 0xFF00_00FF) != 0 || major != 1 || minor > 6 {
        return Err(SpirvError::InvalidSpirv(format!(
            "unsupported SPIR-V version word {:#x}",
            words[1]
        )));
    }
    let bound = words[3];
    if bound == 0 {
        return Err(SpirvError::InvalidSpirv(
            "SPIR-V id bound is zero".to_owned(),
        ));
    }
    let mut pos = 5usize;
    while pos < words.len() {
        let head = words[pos];
        let wc = (head >> 16) as usize;
        let opcode = head & 0xFFFF;
        if wc == 0 || opcode == 0 {
            return Err(SpirvError::InvalidSpirv(format!(
                "invalid instruction header at word {pos}: {head:#x}"
            )));
        }
        let next = pos
            .checked_add(wc)
            .ok_or_else(|| SpirvError::InvalidSpirv("word count overflow".to_owned()))?;
        if next > words.len() {
            return Err(SpirvError::InvalidSpirv(format!(
                "truncated instruction at word {pos} (need {wc}, have {})",
                words.len() - pos
            )));
        }
        pos = next;
    }
    Ok(())
}

/// Compiles a named kernel entry from `module` into a SPIR-V 1.5 compute shader.
pub fn compile_entry(
    module: &PtxModule,
    entry_name: &str,
    opts: CompileOptions,
) -> Result<CompiledKernel, SpirvError> {
    let entry = module
        .entries
        .iter()
        .find(|e| e.name == entry_name)
        .ok_or_else(|| SpirvError::EntryNotFound(entry_name.to_owned()))?;

    let local_size = [
        opts.local_size[0].max(1),
        opts.local_size[1].max(1),
        opts.local_size[2].max(1),
    ];

    let prov = analyze_params_and_provenance(entry)?;
    let (param_bindings, reg_binding, storage_binding_count, push_constant_size) = (
        prov.param_bindings,
        prov.reg_binding,
        prov.storage_binding_count,
        prov.push_constant_size,
    );

    if push_constant_size > MAX_PUSH_CONSTANT_BYTES {
        return Err(SpirvError::PushConstantOverflow(push_constant_size));
    }

    let raw_shared = entry
        .static_shared_bytes
        .checked_add(opts.dynamic_shared_bytes)
        .ok_or_else(|| SpirvError::InvalidSpirv("shared memory overflow".to_owned()))?;
    let shared_memory_bytes = (raw_shared.saturating_add(3)) & !3;

    let mut builder = SpirvBuilder::new(
        entry,
        local_size,
        param_bindings,
        reg_binding,
        storage_binding_count,
        push_constant_size,
        shared_memory_bytes,
    );
    let kernel = builder.compile()?;
    validate_spirv_words(&kernel.spirv_words)?;
    validate_cfg_terminators(&kernel.spirv_words)?;
    Ok(kernel)
}

struct ProvenanceResult {
    param_bindings: Vec<ParamBinding>,
    reg_binding: HashMap<String, u32>,
    storage_binding_count: u32,
    push_constant_size: u32,
}

/// Infers which `.param` entries are `StorageBuffer` pointers via forward
/// dataflow from `ld.param` -> pointer arithmetic -> `ld/st/atom.global`.
fn analyze_params_and_provenance(entry: &PtxEntry) -> Result<ProvenanceResult, SpirvError> {
    // Map param name -> index.
    let param_index_by_name: HashMap<&str, usize> = entry
        .params
        .iter()
        .enumerate()
        .map(|(i, p)| (p.name.as_str(), i))
        .collect();

    // Propagate candidate param index through registers (bounded fixed-point).
    let mut reg_param: HashMap<String, usize> = HashMap::new();
    let mut pointer_param_indices: BTreeSet<usize> = BTreeSet::new();

    for (i, p) in entry.params.iter().enumerate() {
        if p.is_explicit_ptr {
            pointer_param_indices.insert(i);
        }
    }

    for _ in 0..8 {
        let mut changed = false;
        for item in &entry.body {
            let PtxItem::Inst {
                opcode, operands, ..
            } = item
            else {
                continue;
            };
            match opcode.as_str() {
                "ld" => {
                    if let (Some(Operand::Reg(dst)), Some(Operand::Mem { base, .. })) =
                        (operands.first(), operands.get(1))
                        && let Some(&pidx) = param_index_by_name.get(base.as_str())
                        && entry.params[pidx].ty.is_64bit()
                        && reg_param.insert(dst.clone(), pidx).is_none()
                    {
                        changed = true;
                    }
                }
                "mov" | "cvta" | "cvt" => {
                    if let (Some(Operand::Reg(dst)), Some(Operand::Reg(src))) =
                        (operands.first(), operands.get(1))
                        && let Some(&pidx) = reg_param.get(src)
                        && !reg_param.contains_key(dst)
                    {
                        reg_param.insert(dst.clone(), pidx);
                        changed = true;
                    }
                }
                "add" | "sub" | "mad" => {
                    if let Some(Operand::Reg(dst)) = operands.first()
                        && !reg_param.contains_key(dst)
                    {
                        for op in &operands[1..] {
                            if let Operand::Reg(r) = op
                                && let Some(&pidx) = reg_param.get(r)
                            {
                                reg_param.insert(dst.clone(), pidx);
                                changed = true;
                                break;
                            }
                        }
                    }
                }
                _ => {}
            }
        }
        if !changed {
            break;
        }
    }

    // Any candidate param reaching global load/store/atomic becomes a descriptor binding.
    for item in &entry.body {
        let PtxItem::Inst {
            opcode,
            modifiers,
            operands,
            ..
        } = item
        else {
            continue;
        };
        let is_global_mem = (opcode == "ld" || opcode == "st" || opcode == "atom")
            && modifiers.iter().any(|m| m == "global");
        if is_global_mem {
            for op in operands {
                if let Operand::Mem { base, .. } = op
                    && let Some(&pidx) = reg_param.get(base)
                {
                    pointer_param_indices.insert(pidx);
                }
            }
        }
    }

    let mut binding_by_param: HashMap<usize, u32> = HashMap::new();
    let mut next_binding = 0u32;
    let mut param_bindings = Vec::with_capacity(entry.params.len());
    let mut end_byte = 0u32;

    for (i, p) in entry.params.iter().enumerate() {
        let desc = if pointer_param_indices.contains(&i) {
            let b = next_binding;
            next_binding += 1;
            binding_by_param.insert(i, b);
            Some(b)
        } else {
            None
        };
        let param_end = p.byte_offset.saturating_add(p.byte_size);
        if param_end > end_byte {
            end_byte = param_end;
        }
        param_bindings.push(ParamBinding {
            param_index: i,
            param_name: p.name.clone(),
            byte_offset: p.byte_offset,
            byte_size: p.byte_size,
            descriptor_binding: desc,
        });
    }

    let push_constant_size = (end_byte.saturating_add(3)) & !3;

    let mut reg_binding: HashMap<String, u32> = HashMap::new();
    for (reg, pidx) in reg_param {
        if let Some(&b) = binding_by_param.get(&pidx) {
            reg_binding.insert(reg, b);
        }
    }

    Ok(ProvenanceResult {
        param_bindings,
        reg_binding,
        storage_binding_count: next_binding,
        push_constant_size,
    })
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum RegKind {
    Bool,
    U32,
    F32,
}

#[derive(Clone, Debug)]
struct BasicBlock {
    label: Option<String>,
    items: Vec<usize>, // indices into entry.body
}

struct SpirvBuilder<'a> {
    entry: &'a PtxEntry,
    local_size: [u32; 3],
    params: Vec<ParamBinding>,
    reg_binding: HashMap<String, u32>,
    storage_binding_count: u32,
    push_constant_size: u32,
    shared_memory_bytes: u32,

    next_id: u32,
    uses_barriers: bool,
    uses_glsl: bool,

    // Pre-allocated type IDs.
    t_void: u32,
    t_bool: u32,
    t_u32: u32,
    t_i32: u32,
    t_f32: u32,
    t_v3u32: u32,
    t_fn_void: u32,
    t_ptr_in_v3u32: u32,
    t_ptr_in_u32: u32,
    t_ptr_fn_bool: u32,
    t_ptr_fn_u32: u32,
    t_ptr_fn_f32: u32,
    t_ptr_ssbo_u32: u32,
    t_ptr_ssbo_struct: u32,
    t_ssbo_rtarr: u32,
    t_ssbo_struct: u32,
    t_ptr_push_u32: u32,
    t_ptr_push_struct: u32,
    t_push_arr: u32,
    t_push_struct: u32,
    t_ptr_wg_u32: u32,
    t_ptr_wg_arr: u32,
    t_wg_arr: u32,

    glsl_ext_id: u32,
    main_fn_id: u32,
    gl_gid_id: u32,
    gl_lid_id: u32,
    gl_wgid_id: u32,
    gl_nwg_id: u32,
    ssbo_vars: Vec<u32>,
    push_var: Option<u32>,
    smem_var: Option<u32>,

    consts_u32: BTreeMap<u32, u32>,
    consts_f32: BTreeMap<u32, u32>,
    const_true: u32,
    const_false: u32,

    reg_kinds: HashMap<String, RegKind>,
    reg_vars: HashMap<String, u32>,
    shared_offsets: HashMap<String, u32>,
    param_by_name: HashMap<String, usize>,

    fn_decls: Vec<u32>,
    fn_body: Vec<u32>,
}

impl<'a> SpirvBuilder<'a> {
    fn new(
        entry: &'a PtxEntry,
        local_size: [u32; 3],
        params: Vec<ParamBinding>,
        reg_binding: HashMap<String, u32>,
        storage_binding_count: u32,
        push_constant_size: u32,
        shared_memory_bytes: u32,
    ) -> Self {
        let mut s = Self {
            entry,
            local_size,
            params,
            reg_binding,
            storage_binding_count,
            push_constant_size,
            shared_memory_bytes,
            next_id: 1,
            uses_barriers: false,
            uses_glsl: false,
            t_void: 0,
            t_bool: 0,
            t_u32: 0,
            t_i32: 0,
            t_f32: 0,
            t_v3u32: 0,
            t_fn_void: 0,
            t_ptr_in_v3u32: 0,
            t_ptr_in_u32: 0,
            t_ptr_fn_bool: 0,
            t_ptr_fn_u32: 0,
            t_ptr_fn_f32: 0,
            t_ptr_ssbo_u32: 0,
            t_ptr_ssbo_struct: 0,
            t_ssbo_rtarr: 0,
            t_ssbo_struct: 0,
            t_ptr_push_u32: 0,
            t_ptr_push_struct: 0,
            t_push_arr: 0,
            t_push_struct: 0,
            t_ptr_wg_u32: 0,
            t_ptr_wg_arr: 0,
            t_wg_arr: 0,
            glsl_ext_id: 0,
            main_fn_id: 0,
            gl_gid_id: 0,
            gl_lid_id: 0,
            gl_wgid_id: 0,
            gl_nwg_id: 0,
            ssbo_vars: Vec::new(),
            push_var: None,
            smem_var: None,
            consts_u32: BTreeMap::new(),
            consts_f32: BTreeMap::new(),
            const_true: 0,
            const_false: 0,
            reg_kinds: HashMap::new(),
            reg_vars: HashMap::new(),
            shared_offsets: HashMap::new(),
            param_by_name: HashMap::new(),
            fn_decls: Vec::new(),
            fn_body: Vec::new(),
        };

        // Pre-allocate core IDs.
        s.glsl_ext_id = s.fresh_id();
        s.main_fn_id = s.fresh_id();
        s.t_void = s.fresh_id();
        s.t_bool = s.fresh_id();
        s.t_u32 = s.fresh_id();
        s.t_i32 = s.fresh_id();
        s.t_f32 = s.fresh_id();
        s.t_v3u32 = s.fresh_id();
        s.t_fn_void = s.fresh_id();
        s.t_ptr_in_v3u32 = s.fresh_id();
        s.t_ptr_in_u32 = s.fresh_id();
        s.t_ptr_fn_bool = s.fresh_id();
        s.t_ptr_fn_u32 = s.fresh_id();
        s.t_ptr_fn_f32 = s.fresh_id();

        s.gl_gid_id = s.fresh_id();
        s.gl_lid_id = s.fresh_id();
        s.gl_wgid_id = s.fresh_id();
        s.gl_nwg_id = s.fresh_id();

        s.const_true = s.fresh_id();
        s.const_false = s.fresh_id();

        if s.storage_binding_count > 0 {
            s.t_ssbo_rtarr = s.fresh_id();
            s.t_ssbo_struct = s.fresh_id();
            s.t_ptr_ssbo_struct = s.fresh_id();
            s.t_ptr_ssbo_u32 = s.fresh_id();
            for _ in 0..s.storage_binding_count {
                let id = s.fresh_id();
                s.ssbo_vars.push(id);
            }
        }
        if s.push_constant_size > 0 {
            s.t_push_arr = s.fresh_id();
            s.t_push_struct = s.fresh_id();
            s.t_ptr_push_struct = s.fresh_id();
            s.t_ptr_push_u32 = s.fresh_id();
            s.push_var = Some(s.fresh_id());
        }
        if s.shared_memory_bytes > 0 {
            s.t_wg_arr = s.fresh_id();
            s.t_ptr_wg_arr = s.fresh_id();
            s.t_ptr_wg_u32 = s.fresh_id();
            s.smem_var = Some(s.fresh_id());
        }

        for r in &entry.regs {
            let kind = match r.ty {
                PtxType::Pred => RegKind::Bool,
                PtxType::F32 | PtxType::F64 => RegKind::F32,
                _ => RegKind::U32,
            };
            let id = s.fresh_id();
            s.reg_kinds.insert(r.name.clone(), kind);
            s.reg_vars.insert(r.name.clone(), id);
        }
        for sh in &entry.shared {
            s.shared_offsets.insert(sh.name.clone(), sh.byte_offset);
        }
        for (i, p) in s.params.iter().enumerate() {
            s.param_by_name.insert(p.param_name.clone(), i);
        }
        // Ensure constants 0, 1, 2, workgroup dims exist.
        let _ = s.const_u32(0);
        let _ = s.const_u32(1);
        let _ = s.const_u32(2);
        let _ = s.const_u32(local_size[0]);
        let _ = s.const_u32(local_size[1]);
        let _ = s.const_u32(local_size[2]);
        if s.push_constant_size > 0 {
            let _ = s.const_u32(s.push_constant_size / 4);
        }
        if s.shared_memory_bytes > 0 {
            let _ = s.const_u32(s.shared_memory_bytes / 4);
        }
        s
    }

    fn fresh_id(&mut self) -> u32 {
        let id = self.next_id;
        self.next_id = self.next_id.checked_add(1).expect("SPIR-V id overflow");
        id
    }

    fn const_u32(&mut self, val: u32) -> u32 {
        if let Some(&id) = self.consts_u32.get(&val) {
            return id;
        }
        let id = self.fresh_id();
        self.consts_u32.insert(val, id);
        id
    }

    fn const_f32(&mut self, val: f32) -> u32 {
        let bits = val.to_bits();
        if let Some(&id) = self.consts_f32.get(&bits) {
            return id;
        }
        let id = self.fresh_id();
        self.consts_f32.insert(bits, id);
        id
    }

    fn ensure_reg(&mut self, name: &str, preferred: RegKind) -> (u32, RegKind) {
        if let (Some(&var), Some(&kind)) = (self.reg_vars.get(name), self.reg_kinds.get(name)) {
            return (var, kind);
        }
        let id = self.fresh_id();
        self.reg_kinds.insert(name.to_owned(), preferred);
        self.reg_vars.insert(name.to_owned(), id);
        (id, preferred)
    }

    fn ptr_ty_for(&self, kind: RegKind) -> u32 {
        match kind {
            RegKind::Bool => self.t_ptr_fn_bool,
            RegKind::U32 => self.t_ptr_fn_u32,
            RegKind::F32 => self.t_ptr_fn_f32,
        }
    }

    fn val_ty_for(&self, kind: RegKind) -> u32 {
        match kind {
            RegKind::Bool => self.t_bool,
            RegKind::U32 => self.t_u32,
            RegKind::F32 => self.t_f32,
        }
    }

    fn compile(&mut self) -> Result<CompiledKernel, SpirvError> {
        let entry_lbl = self.fresh_id();
        let blocks = split_basic_blocks(self.entry);
        let label_to_block: HashMap<String, usize> = blocks
            .iter()
            .enumerate()
            .filter_map(|(i, b)| b.label.clone().map(|l| (l, i)))
            .collect();
        let block_labels: Vec<u32> = (0..blocks.len()).map(|_| self.fresh_id()).collect();

        // Emit structured control flow for all blocks.
        self.emit_structured_blocks(&blocks, &label_to_block, &block_labels)?;

        // Populate Function-storage OpVariable declarations inside entry block.
        let mut reg_list: Vec<(String, u32, RegKind)> = self
            .reg_vars
            .iter()
            .map(|(n, &v)| {
                (
                    n.clone(),
                    v,
                    *self.reg_kinds.get(n).unwrap_or(&RegKind::U32),
                )
            })
            .collect();
        reg_list.sort_by(|a, b| a.0.cmp(&b.0));
        for (_, var_id, kind) in reg_list {
            let ptr_ty = self.ptr_ty_for(kind);
            emit_inst(
                &mut self.fn_decls,
                OP_VARIABLE,
                &[ptr_ty, var_id, SC_FUNCTION],
            );
        }

        // Assemble full SPIR-V 1.5 module in Section 2.4 Logical Layout order.
        let mut words = Vec::with_capacity(256 + self.fn_body.len());
        words.extend_from_slice(&[
            SPIRV_MAGIC,
            SPIRV_VERSION_1_5,
            SPIRV_GENERATOR_ELYSIA,
            0, // bound patched at end
            0,
        ]);

        // 1. Capabilities
        emit_inst(&mut words, OP_CAPABILITY, &[CAP_SHADER]);

        // 2. ExtInstImport
        if self.uses_glsl {
            let mut ops = vec![self.glsl_ext_id];
            push_spv_string(&mut ops, "GLSL.std.450");
            emit_inst(&mut words, OP_EXT_INST_IMPORT, &ops);
        }

        // 3. MemoryModel
        emit_inst(
            &mut words,
            OP_MEMORY_MODEL,
            &[ADDR_MODEL_LOGICAL, MEM_MODEL_GLSL450],
        );

        // 4. EntryPoint (SPIR-V 1.5 requires listing ALL global interface variables)
        let mut ep_ops = vec![EXEC_MODEL_GL_COMPUTE, self.main_fn_id];
        push_spv_string(&mut ep_ops, "main");
        ep_ops.extend_from_slice(&[
            self.gl_gid_id,
            self.gl_lid_id,
            self.gl_wgid_id,
            self.gl_nwg_id,
        ]);
        ep_ops.extend_from_slice(&self.ssbo_vars);
        if let Some(pv) = self.push_var {
            ep_ops.push(pv);
        }
        if let Some(sv) = self.smem_var {
            ep_ops.push(sv);
        }
        emit_inst(&mut words, OP_ENTRY_POINT, &ep_ops);

        // 5. ExecutionMode
        emit_inst(
            &mut words,
            OP_EXECUTION_MODE,
            &[
                self.main_fn_id,
                EXEC_MODE_LOCAL_SIZE,
                self.local_size[0],
                self.local_size[1],
                self.local_size[2],
            ],
        );

        // 6. Debug OpName
        {
            let mut name_ops = vec![self.main_fn_id];
            push_spv_string(&mut name_ops, "main");
            emit_inst(&mut words, OP_NAME, &name_ops);
        }

        // 7. Decorations
        emit_inst(
            &mut words,
            OP_DECORATE,
            &[self.gl_gid_id, DEC_BUILT_IN, BUILTIN_GLOBAL_INVOCATION_ID],
        );
        emit_inst(
            &mut words,
            OP_DECORATE,
            &[self.gl_lid_id, DEC_BUILT_IN, BUILTIN_LOCAL_INVOCATION_ID],
        );
        emit_inst(
            &mut words,
            OP_DECORATE,
            &[self.gl_wgid_id, DEC_BUILT_IN, BUILTIN_WORKGROUP_ID],
        );
        emit_inst(
            &mut words,
            OP_DECORATE,
            &[self.gl_nwg_id, DEC_BUILT_IN, BUILTIN_NUM_WORKGROUPS],
        );
        if self.storage_binding_count > 0 {
            emit_inst(
                &mut words,
                OP_DECORATE,
                &[self.t_ssbo_rtarr, DEC_ARRAY_STRIDE, 4],
            );
            emit_inst(&mut words, OP_DECORATE, &[self.t_ssbo_struct, DEC_BLOCK]);
            emit_inst(
                &mut words,
                OP_MEMBER_DECORATE,
                &[self.t_ssbo_struct, 0, DEC_OFFSET, 0],
            );
            for (binding, &var_id) in self.ssbo_vars.iter().enumerate() {
                emit_inst(&mut words, OP_DECORATE, &[var_id, DEC_DESCRIPTOR_SET, 0]);
                emit_inst(
                    &mut words,
                    OP_DECORATE,
                    &[var_id, DEC_BINDING, binding as u32],
                );
            }
        }
        if self.push_constant_size > 0 {
            emit_inst(
                &mut words,
                OP_DECORATE,
                &[self.t_push_arr, DEC_ARRAY_STRIDE, 4],
            );
            emit_inst(&mut words, OP_DECORATE, &[self.t_push_struct, DEC_BLOCK]);
            emit_inst(
                &mut words,
                OP_MEMBER_DECORATE,
                &[self.t_push_struct, 0, DEC_OFFSET, 0],
            );
        }

        // 8. Types, Constants, Global Variables
        emit_inst(&mut words, OP_TYPE_VOID, &[self.t_void]);
        emit_inst(&mut words, OP_TYPE_BOOL, &[self.t_bool]);
        emit_inst(&mut words, OP_TYPE_INT, &[self.t_u32, 32, 0]);
        emit_inst(&mut words, OP_TYPE_INT, &[self.t_i32, 32, 1]);
        emit_inst(&mut words, OP_TYPE_FLOAT, &[self.t_f32, 32]);
        emit_inst(&mut words, OP_TYPE_VECTOR, &[self.t_v3u32, self.t_u32, 3]);
        emit_inst(&mut words, OP_TYPE_FUNCTION, &[self.t_fn_void, self.t_void]);
        emit_inst(
            &mut words,
            OP_TYPE_POINTER,
            &[self.t_ptr_in_v3u32, SC_INPUT, self.t_v3u32],
        );
        emit_inst(
            &mut words,
            OP_TYPE_POINTER,
            &[self.t_ptr_in_u32, SC_INPUT, self.t_u32],
        );
        emit_inst(
            &mut words,
            OP_TYPE_POINTER,
            &[self.t_ptr_fn_bool, SC_FUNCTION, self.t_bool],
        );
        emit_inst(
            &mut words,
            OP_TYPE_POINTER,
            &[self.t_ptr_fn_u32, SC_FUNCTION, self.t_u32],
        );
        emit_inst(
            &mut words,
            OP_TYPE_POINTER,
            &[self.t_ptr_fn_f32, SC_FUNCTION, self.t_f32],
        );

        emit_inst(
            &mut words,
            OP_CONSTANT_TRUE,
            &[self.t_bool, self.const_true],
        );
        emit_inst(
            &mut words,
            OP_CONSTANT_FALSE,
            &[self.t_bool, self.const_false],
        );
        for (&val, &id) in &self.consts_u32 {
            emit_inst(&mut words, OP_CONSTANT, &[self.t_u32, id, val]);
        }
        for (&bits, &id) in &self.consts_f32 {
            emit_inst(&mut words, OP_CONSTANT, &[self.t_f32, id, bits]);
        }

        if self.storage_binding_count > 0 {
            emit_inst(
                &mut words,
                OP_TYPE_RUNTIME_ARRAY,
                &[self.t_ssbo_rtarr, self.t_u32],
            );
            emit_inst(
                &mut words,
                OP_TYPE_STRUCT,
                &[self.t_ssbo_struct, self.t_ssbo_rtarr],
            );
            emit_inst(
                &mut words,
                OP_TYPE_POINTER,
                &[
                    self.t_ptr_ssbo_struct,
                    SC_STORAGE_BUFFER,
                    self.t_ssbo_struct,
                ],
            );
            emit_inst(
                &mut words,
                OP_TYPE_POINTER,
                &[self.t_ptr_ssbo_u32, SC_STORAGE_BUFFER, self.t_u32],
            );
        }
        if self.push_constant_size > 0 {
            let count_id = *self
                .consts_u32
                .get(&(self.push_constant_size / 4))
                .expect("push constant array length constant");
            emit_inst(
                &mut words,
                OP_TYPE_ARRAY,
                &[self.t_push_arr, self.t_u32, count_id],
            );
            emit_inst(
                &mut words,
                OP_TYPE_STRUCT,
                &[self.t_push_struct, self.t_push_arr],
            );
            emit_inst(
                &mut words,
                OP_TYPE_POINTER,
                &[self.t_ptr_push_struct, SC_PUSH_CONSTANT, self.t_push_struct],
            );
            emit_inst(
                &mut words,
                OP_TYPE_POINTER,
                &[self.t_ptr_push_u32, SC_PUSH_CONSTANT, self.t_u32],
            );
        }
        if self.shared_memory_bytes > 0 {
            let count_id = *self
                .consts_u32
                .get(&(self.shared_memory_bytes / 4))
                .expect("shared memory array length constant");
            emit_inst(
                &mut words,
                OP_TYPE_ARRAY,
                &[self.t_wg_arr, self.t_u32, count_id],
            );
            emit_inst(
                &mut words,
                OP_TYPE_POINTER,
                &[self.t_ptr_wg_arr, SC_WORKGROUP, self.t_wg_arr],
            );
            emit_inst(
                &mut words,
                OP_TYPE_POINTER,
                &[self.t_ptr_wg_u32, SC_WORKGROUP, self.t_u32],
            );
        }

        // Global variables.
        emit_inst(
            &mut words,
            OP_VARIABLE,
            &[self.t_ptr_in_v3u32, self.gl_gid_id, SC_INPUT],
        );
        emit_inst(
            &mut words,
            OP_VARIABLE,
            &[self.t_ptr_in_v3u32, self.gl_lid_id, SC_INPUT],
        );
        emit_inst(
            &mut words,
            OP_VARIABLE,
            &[self.t_ptr_in_v3u32, self.gl_wgid_id, SC_INPUT],
        );
        emit_inst(
            &mut words,
            OP_VARIABLE,
            &[self.t_ptr_in_v3u32, self.gl_nwg_id, SC_INPUT],
        );
        for &var_id in &self.ssbo_vars {
            emit_inst(
                &mut words,
                OP_VARIABLE,
                &[self.t_ptr_ssbo_struct, var_id, SC_STORAGE_BUFFER],
            );
        }
        if let Some(pv) = self.push_var {
            emit_inst(
                &mut words,
                OP_VARIABLE,
                &[self.t_ptr_push_struct, pv, SC_PUSH_CONSTANT],
            );
        }
        if let Some(sv) = self.smem_var {
            emit_inst(
                &mut words,
                OP_VARIABLE,
                &[self.t_ptr_wg_arr, sv, SC_WORKGROUP],
            );
        }

        // 9. Function body
        emit_inst(
            &mut words,
            OP_FUNCTION,
            &[self.t_void, self.main_fn_id, 0, self.t_fn_void],
        );
        emit_inst(&mut words, OP_LABEL, &[entry_lbl]);
        words.extend_from_slice(&self.fn_decls);
        if let Some(&first_lbl) = block_labels.first() {
            emit_inst(&mut words, OP_BRANCH, &[first_lbl]);
        } else {
            emit_inst(&mut words, OP_RETURN, &[]);
        }
        words.extend_from_slice(&self.fn_body);
        emit_inst(&mut words, OP_FUNCTION_END, &[]);

        // Patch ID bound.
        words[3] = self.next_id;

        Ok(CompiledKernel {
            entry_name: self.entry.name.clone(),
            spirv_words: words,
            local_size: self.local_size,
            push_constant_size: self.push_constant_size,
            storage_binding_count: self.storage_binding_count,
            params: self.params.clone(),
            uses_barriers: self.uses_barriers,
            uses_shared_memory: self.shared_memory_bytes > 0,
            shared_memory_bytes: self.shared_memory_bytes,
        })
    }

    fn emit_structured_blocks(
        &mut self,
        blocks: &[BasicBlock],
        label_to_block: &HashMap<String, usize>,
        block_labels: &[u32],
    ) -> Result<(), SpirvError> {
        if blocks.is_empty() {
            return Ok(());
        }

        // Detect natural loops: map header_block_idx -> latch_block_idx.
        let mut loops: BTreeMap<usize, usize> = BTreeMap::new();
        for (bi, blk) in blocks.iter().enumerate() {
            if let Some(&last_idx) = blk.items.last()
                && let PtxItem::Inst {
                    opcode, operands, ..
                } = &self.entry.body[last_idx]
                && opcode == "bra"
                && let Some(Operand::Symbol(lbl)) = operands.first()
                && let Some(&target_idx) = label_to_block.get(lbl)
                && target_idx <= bi
            {
                loops.entry(target_idx).or_insert(bi);
            }
        }

        // Pre-allocate dedicated continue/merge labels for each detected loop.
        let mut loop_cont: HashMap<usize, u32> = HashMap::new();
        let mut loop_merge: HashMap<usize, u32> = HashMap::new();
        for &hdr in loops.keys() {
            loop_cont.insert(hdr, self.fresh_id());
            loop_merge.insert(hdr, self.fresh_id());
        }

        // Track which block indices are loop latches so we route their back-edge
        // through the loop's dedicated Continue Target cleanly.
        let latch_to_hdr: HashMap<usize, usize> = loops.iter().map(|(&h, &l)| (l, h)).collect();

        let mut bi = 0;
        while bi < blocks.len() {
            let blk = &blocks[bi];
            emit_inst(&mut self.fn_body, OP_LABEL, &[block_labels[bi]]);

            if let Some(&latch_idx) = loops.get(&bi) {
                // Insert a valid SPIR-V 1.5 Loop Header right before body.
                let body_lbl = self.fresh_id();
                let cont_lbl = loop_cont[&bi];
                let merge_lbl = loop_merge[&bi];
                emit_inst(&mut self.fn_body, OP_LOOP_MERGE, &[merge_lbl, cont_lbl, 0]);
                emit_inst(&mut self.fn_body, OP_BRANCH, &[body_lbl]);
                emit_inst(&mut self.fn_body, OP_LABEL, &[body_lbl]);
                let _ = latch_idx;
            }

            let mut terminated = false;
            let last_pos = blk.items.len().saturating_sub(1);

            for (pos_in_blk, &item_idx) in blk.items.iter().enumerate() {
                let item = &self.entry.body[item_idx];
                let PtxItem::Inst {
                    pred,
                    opcode,
                    modifiers,
                    operands,
                } = item
                else {
                    continue;
                };

                // Terminators at end of block.
                if pos_in_blk == last_pos && opcode == "bra" {
                    let Some(Operand::Symbol(lbl)) = operands.first() else {
                        return Err(SpirvError::Unsupported("indirect bra".to_owned()));
                    };
                    let Some(&target_idx) = label_to_block.get(lbl) else {
                        return Err(SpirvError::Internal(format!("unknown branch label: {lbl}")));
                    };

                    if let Some(&hdr_idx) = latch_to_hdr.get(&bi)
                        && target_idx == hdr_idx
                    {
                        let cont_lbl = loop_cont[&hdr_idx];
                        let merge_lbl = loop_merge[&hdr_idx];
                        if let Some(pg) = pred {
                            let cond = self.eval_pred(pg)?;
                            let exit_sel = self.fresh_id();
                            emit_inst(&mut self.fn_body, OP_BRANCH, &[cont_lbl]);
                            emit_inst(&mut self.fn_body, OP_LABEL, &[cont_lbl]);
                            emit_inst(
                                &mut self.fn_body,
                                OP_BRANCH_CONDITIONAL,
                                &[cond, block_labels[hdr_idx], merge_lbl],
                            );
                            // Open unreachable pad only if more blocks stay inside loop? No, emit merge now.
                            let _ = exit_sel;
                        } else {
                            emit_inst(&mut self.fn_body, OP_BRANCH, &[cont_lbl]);
                            emit_inst(&mut self.fn_body, OP_LABEL, &[cont_lbl]);
                            emit_inst(&mut self.fn_body, OP_BRANCH, &[block_labels[hdr_idx]]);
                        }
                        emit_inst(&mut self.fn_body, OP_LABEL, &[merge_lbl]);
                        if bi + 1 < blocks.len() {
                            emit_inst(&mut self.fn_body, OP_BRANCH, &[block_labels[bi + 1]]);
                        } else {
                            emit_inst(&mut self.fn_body, OP_RETURN, &[]);
                        }
                        terminated = true;
                        break;
                    }

                    if let Some(pg) = pred {
                        let cond = self.eval_pred(pg)?;
                        let is_exit_ret = target_idx > bi
                            && blocks[target_idx].items.len() == 1
                            && matches!(
                                self.entry.body.get(blocks[target_idx].items[0]),
                                Some(PtxItem::Inst { opcode, pred: None, .. }) if opcode == "ret"
                            );
                        let fallthrough = if bi + 1 < blocks.len() {
                            block_labels[bi + 1]
                        } else {
                            let r = self.fresh_id();
                            emit_inst(&mut self.fn_body, OP_SELECTION_MERGE, &[r, 0]);
                            let ret_blk = self.fresh_id();
                            emit_inst(
                                &mut self.fn_body,
                                OP_BRANCH_CONDITIONAL,
                                &[cond, ret_blk, r],
                            );
                            emit_inst(&mut self.fn_body, OP_LABEL, &[ret_blk]);
                            emit_inst(&mut self.fn_body, OP_RETURN, &[]);
                            emit_inst(&mut self.fn_body, OP_LABEL, &[r]);
                            emit_inst(&mut self.fn_body, OP_RETURN, &[]);
                            terminated = true;
                            break;
                        };
                        if is_exit_ret {
                            // Structured early return: if (cond) { return; } fallthrough
                            let ret_blk = self.fresh_id();
                            emit_inst(&mut self.fn_body, OP_SELECTION_MERGE, &[fallthrough, 0]);
                            emit_inst(
                                &mut self.fn_body,
                                OP_BRANCH_CONDITIONAL,
                                &[cond, ret_blk, fallthrough],
                            );
                            emit_inst(&mut self.fn_body, OP_LABEL, &[ret_blk]);
                            emit_inst(&mut self.fn_body, OP_RETURN, &[]);
                        } else {
                            emit_inst(
                                &mut self.fn_body,
                                OP_SELECTION_MERGE,
                                &[block_labels[target_idx], 0],
                            );
                            emit_inst(
                                &mut self.fn_body,
                                OP_BRANCH_CONDITIONAL,
                                &[cond, block_labels[target_idx], fallthrough],
                            );
                        }
                        terminated = true;
                        break;
                    }
                    emit_inst(&mut self.fn_body, OP_BRANCH, &[block_labels[target_idx]]);
                    terminated = true;
                    break;
                }

                if pos_in_blk == last_pos && opcode == "ret" && pred.is_none() {
                    emit_inst(&mut self.fn_body, OP_RETURN, &[]);
                    terminated = true;
                    break;
                }

                // Predicated non-terminator instruction: wrap in SelectionMerge!
                if let Some(pg) = pred {
                    let cond = self.eval_pred(pg)?;
                    let then_lbl = self.fresh_id();
                    let after_lbl = self.fresh_id();
                    emit_inst(&mut self.fn_body, OP_SELECTION_MERGE, &[after_lbl, 0]);
                    emit_inst(
                        &mut self.fn_body,
                        OP_BRANCH_CONDITIONAL,
                        &[cond, then_lbl, after_lbl],
                    );
                    emit_inst(&mut self.fn_body, OP_LABEL, &[then_lbl]);
                    if opcode == "ret" {
                        emit_inst(&mut self.fn_body, OP_RETURN, &[]);
                    } else {
                        self.emit_inst_body(opcode, modifiers, operands)?;
                        emit_inst(&mut self.fn_body, OP_BRANCH, &[after_lbl]);
                    }
                    emit_inst(&mut self.fn_body, OP_LABEL, &[after_lbl]);
                    continue;
                }

                self.emit_inst_body(opcode, modifiers, operands)?;
            }

            if !terminated {
                if bi + 1 < blocks.len() {
                    emit_inst(&mut self.fn_body, OP_BRANCH, &[block_labels[bi + 1]]);
                } else {
                    emit_inst(&mut self.fn_body, OP_RETURN, &[]);
                }
            }

            bi += 1;
        }
        Ok(())
    }

    fn eval_pred(&mut self, pg: &crate::ptx::PredicateGuard) -> Result<u32, SpirvError> {
        let (var, _) = self.ensure_reg(&pg.reg, RegKind::Bool);
        let val = self.fresh_id();
        emit_inst(&mut self.fn_body, OP_LOAD, &[self.t_bool, val, var]);
        if pg.negated {
            let neg = self.fresh_id();
            emit_inst(&mut self.fn_body, OP_LOGICAL_NOT, &[self.t_bool, neg, val]);
            Ok(neg)
        } else {
            Ok(val)
        }
    }

    fn load_operand_u32(&mut self, op: &Operand) -> Result<u32, SpirvError> {
        match op {
            Operand::Reg(r) => {
                let (var, kind) = self.ensure_reg(r, RegKind::U32);
                let val_ty = self.val_ty_for(kind);
                let val = self.fresh_id();
                emit_inst(&mut self.fn_body, OP_LOAD, &[val_ty, val, var]);
                if kind == RegKind::F32 {
                    let bc = self.fresh_id();
                    emit_inst(&mut self.fn_body, OP_BITCAST, &[self.t_u32, bc, val]);
                    Ok(bc)
                } else if kind == RegKind::Bool {
                    let c0 = self.const_u32(0);
                    let c1 = self.const_u32(1);
                    let sel = self.fresh_id();
                    emit_inst(
                        &mut self.fn_body,
                        OP_SELECT,
                        &[self.t_u32, sel, val, c1, c0],
                    );
                    Ok(sel)
                } else {
                    Ok(val)
                }
            }
            Operand::Special(sp) => self.load_special(*sp),
            Operand::IntImm(v) => Ok(self.const_u32(*v as u32)),
            Operand::FloatImm(f) => Ok(self.const_u32(f.to_bits())),
            Operand::DoubleImm(d) => Ok(self.const_u32((*d as f32).to_bits())),
            _ => Err(SpirvError::Unsupported(format!(
                "expected u32 operand, got {op:?}"
            ))),
        }
    }

    fn load_operand_f32(&mut self, op: &Operand) -> Result<u32, SpirvError> {
        match op {
            Operand::Reg(r) => {
                let (var, kind) = self.ensure_reg(r, RegKind::F32);
                let val_ty = self.val_ty_for(kind);
                let val = self.fresh_id();
                emit_inst(&mut self.fn_body, OP_LOAD, &[val_ty, val, var]);
                if kind == RegKind::U32 {
                    let bc = self.fresh_id();
                    emit_inst(&mut self.fn_body, OP_BITCAST, &[self.t_f32, bc, val]);
                    Ok(bc)
                } else if kind == RegKind::F32 {
                    Ok(val)
                } else {
                    Err(SpirvError::Unsupported(format!("bool used as f32: {r}")))
                }
            }
            Operand::FloatImm(f) => Ok(self.const_f32(*f)),
            Operand::IntImm(i) => Ok(self.const_f32(f32::from_bits(*i as u32))),
            Operand::DoubleImm(d) => Ok(self.const_f32(*d as f32)),
            _ => Err(SpirvError::Unsupported(format!(
                "expected f32 operand, got {op:?}"
            ))),
        }
    }

    fn load_special(&mut self, sp: SpecialReg) -> Result<u32, SpirvError> {
        let (var_id, dim) = match sp {
            SpecialReg::Tid(d) => (self.gl_lid_id, d),
            SpecialReg::Ctaid(d) => (self.gl_wgid_id, d),
            SpecialReg::Nctaid(d) => (self.gl_nwg_id, d),
            SpecialReg::Ntid(d) => {
                return Ok(self.const_u32(self.local_size[d.min(2) as usize]));
            }
        };
        let idx = self.const_u32(u32::from(dim));
        let ptr = self.fresh_id();
        emit_inst(
            &mut self.fn_body,
            OP_ACCESS_CHAIN,
            &[self.t_ptr_in_u32, ptr, var_id, idx],
        );
        let val = self.fresh_id();
        emit_inst(&mut self.fn_body, OP_LOAD, &[self.t_u32, val, ptr]);
        Ok(val)
    }

    fn store_reg_u32(&mut self, dst: &Operand, val: u32) -> Result<(), SpirvError> {
        let Operand::Reg(name) = dst else {
            return if matches!(dst, Operand::Sink) {
                Ok(())
            } else {
                Err(SpirvError::Unsupported(format!(
                    "non-reg destination: {dst:?}"
                )))
            };
        };
        let (var, kind) = self.ensure_reg(name, RegKind::U32);
        let store_val = if kind == RegKind::F32 {
            let bc = self.fresh_id();
            emit_inst(&mut self.fn_body, OP_BITCAST, &[self.t_f32, bc, val]);
            bc
        } else {
            val
        };
        emit_inst(&mut self.fn_body, OP_STORE, &[var, store_val]);
        Ok(())
    }

    fn store_reg_f32(&mut self, dst: &Operand, val: u32) -> Result<(), SpirvError> {
        let Operand::Reg(name) = dst else {
            return if matches!(dst, Operand::Sink) {
                Ok(())
            } else {
                Err(SpirvError::Unsupported(format!(
                    "non-reg destination: {dst:?}"
                )))
            };
        };
        let (var, kind) = self.ensure_reg(name, RegKind::F32);
        let store_val = if kind == RegKind::U32 {
            let bc = self.fresh_id();
            emit_inst(&mut self.fn_body, OP_BITCAST, &[self.t_u32, bc, val]);
            bc
        } else {
            val
        };
        emit_inst(&mut self.fn_body, OP_STORE, &[var, store_val]);
        Ok(())
    }

    fn load_operand_bool(&mut self, op: &Operand) -> Result<u32, SpirvError> {
        match op {
            Operand::Reg(r) => {
                let (var, kind) = self.ensure_reg(r, RegKind::Bool);
                let val_ty = self.val_ty_for(kind);
                let val = self.fresh_id();
                emit_inst(&mut self.fn_body, OP_LOAD, &[val_ty, val, var]);
                match kind {
                    RegKind::Bool => Ok(val),
                    RegKind::U32 => {
                        let c0 = self.const_u32(0);
                        let res = self.fresh_id();
                        emit_inst(
                            &mut self.fn_body,
                            OP_I_NOT_EQUAL,
                            &[self.t_bool, res, val, c0],
                        );
                        Ok(res)
                    }
                    RegKind::F32 => Err(SpirvError::Unsupported(format!(
                        "float register used as pred: {r}"
                    ))),
                }
            }
            Operand::IntImm(v) => Ok(if *v != 0 {
                self.const_true
            } else {
                self.const_false
            }),
            _ => Err(SpirvError::Unsupported(format!(
                "expected predicate operand, got {op:?}"
            ))),
        }
    }

    fn store_reg_bool(&mut self, dst: &Operand, val: u32) -> Result<(), SpirvError> {
        let Operand::Reg(name) = dst else {
            return Err(SpirvError::Unsupported(format!(
                "non-reg pred dst: {dst:?}"
            )));
        };
        let (var, _) = self.ensure_reg(name, RegKind::Bool);
        emit_inst(&mut self.fn_body, OP_STORE, &[var, val]);
        Ok(())
    }

    fn global_word_ptr(&mut self, base: &str, offset: i64) -> Result<u32, SpirvError> {
        let Some(&binding) = self.reg_binding.get(base) else {
            return Err(SpirvError::Unsupported(format!(
                "global address register {base} has no tracked StorageBuffer provenance"
            )));
        };
        let ssbo_var = self.ssbo_vars[binding as usize];
        let byte_off = self.load_operand_u32(&Operand::Reg(base.to_owned()))?;
        let final_bytes = if offset != 0 {
            let imm = self.const_u32(offset as u32);
            let sum = self.fresh_id();
            emit_inst(
                &mut self.fn_body,
                OP_I_ADD,
                &[self.t_u32, sum, byte_off, imm],
            );
            sum
        } else {
            byte_off
        };
        let shift2 = self.const_u32(2);
        let word_idx = self.fresh_id();
        emit_inst(
            &mut self.fn_body,
            OP_SHIFT_RIGHT_LOGICAL,
            &[self.t_u32, word_idx, final_bytes, shift2],
        );
        let c0 = self.const_u32(0);
        let ptr = self.fresh_id();
        emit_inst(
            &mut self.fn_body,
            OP_ACCESS_CHAIN,
            &[self.t_ptr_ssbo_u32, ptr, ssbo_var, c0, word_idx],
        );
        Ok(ptr)
    }

    fn shared_word_ptr(
        &mut self,
        base: &str,
        index_reg: Option<&str>,
        offset: i64,
    ) -> Result<u32, SpirvError> {
        let Some(smem_var) = self.smem_var else {
            return Err(SpirvError::Unsupported(
                "shared memory op without .shared or dynamic shared bytes".to_owned(),
            ));
        };
        let mut cur_bytes = if let Some(&sym_off) = self.shared_offsets.get(base) {
            self.const_u32(sym_off)
        } else {
            self.load_operand_u32(&Operand::Reg(base.to_owned()))?
        };
        if let Some(idx_r) = index_reg {
            let dyn_off = self.load_operand_u32(&Operand::Reg(idx_r.to_owned()))?;
            let sum = self.fresh_id();
            emit_inst(
                &mut self.fn_body,
                OP_I_ADD,
                &[self.t_u32, sum, cur_bytes, dyn_off],
            );
            cur_bytes = sum;
        }
        let final_bytes = if offset != 0 {
            let imm = self.const_u32(offset as u32);
            let sum = self.fresh_id();
            emit_inst(
                &mut self.fn_body,
                OP_I_ADD,
                &[self.t_u32, sum, cur_bytes, imm],
            );
            sum
        } else {
            cur_bytes
        };
        let shift2 = self.const_u32(2);
        let word_idx = self.fresh_id();
        emit_inst(
            &mut self.fn_body,
            OP_SHIFT_RIGHT_LOGICAL,
            &[self.t_u32, word_idx, final_bytes, shift2],
        );
        let ptr = self.fresh_id();
        emit_inst(
            &mut self.fn_body,
            OP_ACCESS_CHAIN,
            &[self.t_ptr_wg_u32, ptr, smem_var, word_idx],
        );
        Ok(ptr)
    }

    fn emit_inst_body(
        &mut self,
        opcode: &str,
        mods: &[String],
        ops: &[Operand],
    ) -> Result<(), SpirvError> {
        let ty = mods
            .iter()
            .rev()
            .find_map(|m| PtxType::parse(m))
            .unwrap_or(PtxType::U32);
        let is_float = ty.is_float();
        let is_signed = ty.is_signed_int();

        match opcode {
            "mov" | "cvta" => {
                if ops.len() < 2 {
                    return Err(SpirvError::Unsupported(format!(
                        "{opcode} missing operands"
                    )));
                }
                if is_float {
                    let v = self.load_operand_f32(&ops[1])?;
                    self.store_reg_f32(&ops[0], v)?;
                } else {
                    let v = self.load_operand_u32(&ops[1])?;
                    self.store_reg_u32(&ops[0], v)?;
                }
            }
            "ld" => {
                let space = mods.first().map(String::as_str).unwrap_or("global");
                if ops.len() < 2 {
                    return Err(SpirvError::Unsupported("ld missing operands".to_owned()));
                }
                let Operand::Mem {
                    base,
                    index_reg,
                    offset,
                } = &ops[1]
                else {
                    return Err(SpirvError::Unsupported(format!(
                        "ld expects mem operand: {:?}",
                        ops[1]
                    )));
                };
                match space {
                    "param" => {
                        let Some(&pidx) = self.param_by_name.get(base) else {
                            return Err(SpirvError::Internal(format!("unknown param: {base}")));
                        };
                        let pv = self.push_var.ok_or_else(|| {
                            SpirvError::Internal("missing push constant var".to_owned())
                        })?;
                        let word_off =
                            (self.params[pidx].byte_offset.saturating_add(*offset as u32)) / 4;
                        let c0 = self.const_u32(0);
                        let cidx = self.const_u32(word_off);
                        let ptr = self.fresh_id();
                        emit_inst(
                            &mut self.fn_body,
                            OP_ACCESS_CHAIN,
                            &[self.t_ptr_push_u32, ptr, pv, c0, cidx],
                        );
                        let val = self.fresh_id();
                        emit_inst(&mut self.fn_body, OP_LOAD, &[self.t_u32, val, ptr]);
                        if is_float {
                            let bc = self.fresh_id();
                            emit_inst(&mut self.fn_body, OP_BITCAST, &[self.t_f32, bc, val]);
                            self.store_reg_f32(&ops[0], bc)?;
                        } else {
                            self.store_reg_u32(&ops[0], val)?;
                        }
                    }
                    "global" => {
                        let ptr = self.global_word_ptr(base, *offset)?;
                        let val = self.fresh_id();
                        emit_inst(&mut self.fn_body, OP_LOAD, &[self.t_u32, val, ptr]);
                        if is_float {
                            let bc = self.fresh_id();
                            emit_inst(&mut self.fn_body, OP_BITCAST, &[self.t_f32, bc, val]);
                            self.store_reg_f32(&ops[0], bc)?;
                        } else {
                            self.store_reg_u32(&ops[0], val)?;
                        }
                    }
                    "shared" => {
                        let ptr = self.shared_word_ptr(base, index_reg.as_deref(), *offset)?;
                        let val = self.fresh_id();
                        emit_inst(&mut self.fn_body, OP_LOAD, &[self.t_u32, val, ptr]);
                        if is_float {
                            let bc = self.fresh_id();
                            emit_inst(&mut self.fn_body, OP_BITCAST, &[self.t_f32, bc, val]);
                            self.store_reg_f32(&ops[0], bc)?;
                        } else {
                            self.store_reg_u32(&ops[0], val)?;
                        }
                    }
                    other => {
                        return Err(SpirvError::Unsupported(format!("ld.{other}")));
                    }
                }
            }
            "st" => {
                let space = mods.first().map(String::as_str).unwrap_or("global");
                if ops.len() < 2 {
                    return Err(SpirvError::Unsupported("st missing operands".to_owned()));
                }
                let Operand::Mem {
                    base,
                    index_reg,
                    offset,
                } = &ops[0]
                else {
                    return Err(SpirvError::Unsupported(format!(
                        "st expects mem operand: {:?}",
                        ops[0]
                    )));
                };
                let val_u32 = if is_float {
                    let f = self.load_operand_f32(&ops[1])?;
                    let bc = self.fresh_id();
                    emit_inst(&mut self.fn_body, OP_BITCAST, &[self.t_u32, bc, f]);
                    bc
                } else {
                    self.load_operand_u32(&ops[1])?
                };
                match space {
                    "global" => {
                        let ptr = self.global_word_ptr(base, *offset)?;
                        emit_inst(&mut self.fn_body, OP_STORE, &[ptr, val_u32]);
                    }
                    "shared" => {
                        let ptr = self.shared_word_ptr(base, index_reg.as_deref(), *offset)?;
                        emit_inst(&mut self.fn_body, OP_STORE, &[ptr, val_u32]);
                    }
                    other => return Err(SpirvError::Unsupported(format!("st.{other}"))),
                }
            }
            "add" => self.emit_binop(is_float, OP_F_ADD, OP_I_ADD, ops)?,
            "sub" => self.emit_binop(is_float, OP_F_SUB, OP_I_SUB, ops)?,
            "mul" => self.emit_binop(is_float, OP_F_MUL, OP_I_MUL, ops)?,
            "div" => {
                let iop = if is_signed { OP_S_DIV } else { OP_U_DIV };
                self.emit_binop(is_float, OP_F_DIV, iop, ops)?;
            }
            "rem" => {
                let iop = if is_signed { OP_S_REM } else { OP_U_MOD };
                self.emit_binop(false, iop, iop, ops)?;
            }
            "and" => {
                if ty == PtxType::Pred {
                    if ops.len() < 3 {
                        return Err(SpirvError::Unsupported(
                            "and.pred missing operands".to_owned(),
                        ));
                    }
                    let a = self.load_operand_bool(&ops[1])?;
                    let b = self.load_operand_bool(&ops[2])?;
                    let res = self.fresh_id();
                    emit_inst(&mut self.fn_body, OP_LOGICAL_AND, &[self.t_bool, res, a, b]);
                    self.store_reg_bool(&ops[0], res)?;
                } else {
                    self.emit_binop(false, OP_BITWISE_AND, OP_BITWISE_AND, ops)?;
                }
            }
            "or" => {
                if ty == PtxType::Pred {
                    if ops.len() < 3 {
                        return Err(SpirvError::Unsupported(
                            "or.pred missing operands".to_owned(),
                        ));
                    }
                    let a = self.load_operand_bool(&ops[1])?;
                    let b = self.load_operand_bool(&ops[2])?;
                    let res = self.fresh_id();
                    emit_inst(&mut self.fn_body, OP_LOGICAL_OR, &[self.t_bool, res, a, b]);
                    self.store_reg_bool(&ops[0], res)?;
                } else {
                    self.emit_binop(false, OP_BITWISE_OR, OP_BITWISE_OR, ops)?;
                }
            }
            "xor" => {
                if ty == PtxType::Pred {
                    if ops.len() < 3 {
                        return Err(SpirvError::Unsupported(
                            "xor.pred missing operands".to_owned(),
                        ));
                    }
                    let a = self.load_operand_bool(&ops[1])?;
                    let b = self.load_operand_bool(&ops[2])?;
                    let res = self.fresh_id();
                    emit_inst(
                        &mut self.fn_body,
                        OP_LOGICAL_NOT_EQUAL,
                        &[self.t_bool, res, a, b],
                    );
                    self.store_reg_bool(&ops[0], res)?;
                } else {
                    self.emit_binop(false, OP_BITWISE_XOR, OP_BITWISE_XOR, ops)?;
                }
            }
            "shl" => self.emit_binop(false, OP_SHIFT_LEFT_LOGICAL, OP_SHIFT_LEFT_LOGICAL, ops)?,
            "shr" => {
                let iop = if is_signed {
                    OP_SHIFT_RIGHT_ARITHMETIC
                } else {
                    OP_SHIFT_RIGHT_LOGICAL
                };
                self.emit_binop(false, iop, iop, ops)?;
            }
            "not" => {
                if ty == PtxType::Pred {
                    if ops.len() < 2 {
                        return Err(SpirvError::Unsupported(
                            "not.pred missing operands".to_owned(),
                        ));
                    }
                    let a = self.load_operand_bool(&ops[1])?;
                    let res = self.fresh_id();
                    emit_inst(&mut self.fn_body, OP_LOGICAL_NOT, &[self.t_bool, res, a]);
                    self.store_reg_bool(&ops[0], res)?;
                } else {
                    let a = self.load_operand_u32(&ops[1])?;
                    let res = self.fresh_id();
                    emit_inst(&mut self.fn_body, OP_NOT, &[self.t_u32, res, a]);
                    self.store_reg_u32(&ops[0], res)?;
                }
            }
            "neg" => {
                if is_float {
                    let a = self.load_operand_f32(&ops[1])?;
                    let res = self.fresh_id();
                    emit_inst(&mut self.fn_body, OP_F_NEGATE, &[self.t_f32, res, a]);
                    self.store_reg_f32(&ops[0], res)?;
                } else {
                    let a = self.load_operand_u32(&ops[1])?;
                    let res = self.fresh_id();
                    emit_inst(&mut self.fn_body, OP_S_NEGATE, &[self.t_u32, res, a]);
                    self.store_reg_u32(&ops[0], res)?;
                }
            }
            "abs" => {
                self.uses_glsl = true;
                if is_float {
                    let a = self.load_operand_f32(&ops[1])?;
                    let res = self.fresh_id();
                    emit_inst(
                        &mut self.fn_body,
                        OP_EXT_INST,
                        &[self.t_f32, res, self.glsl_ext_id, GLSL_FABS, a],
                    );
                    self.store_reg_f32(&ops[0], res)?;
                } else {
                    let a = self.load_operand_u32(&ops[1])?;
                    let res = self.fresh_id();
                    emit_inst(
                        &mut self.fn_body,
                        OP_EXT_INST,
                        &[self.t_u32, res, self.glsl_ext_id, GLSL_SABS, a],
                    );
                    self.store_reg_u32(&ops[0], res)?;
                }
            }
            "min" => {
                self.uses_glsl = true;
                let glsl = if is_float {
                    GLSL_FMIN
                } else if is_signed {
                    GLSL_SMIN
                } else {
                    GLSL_UMIN
                };
                self.emit_glsl_binop(is_float, glsl, ops)?;
            }
            "max" => {
                self.uses_glsl = true;
                let glsl = if is_float {
                    GLSL_FMAX
                } else if is_signed {
                    GLSL_SMAX
                } else {
                    GLSL_UMAX
                };
                self.emit_glsl_binop(is_float, glsl, ops)?;
            }
            "mad" | "fma" => {
                if ops.len() < 4 {
                    return Err(SpirvError::Unsupported(format!(
                        "{opcode} needs 4 operands"
                    )));
                }
                if is_float {
                    self.uses_glsl = true;
                    let a = self.load_operand_f32(&ops[1])?;
                    let b = self.load_operand_f32(&ops[2])?;
                    let c = self.load_operand_f32(&ops[3])?;
                    let res = self.fresh_id();
                    emit_inst(
                        &mut self.fn_body,
                        OP_EXT_INST,
                        &[self.t_f32, res, self.glsl_ext_id, GLSL_FMA, a, b, c],
                    );
                    self.store_reg_f32(&ops[0], res)?;
                } else {
                    let a = self.load_operand_u32(&ops[1])?;
                    let b = self.load_operand_u32(&ops[2])?;
                    let c = self.load_operand_u32(&ops[3])?;
                    let prod = self.fresh_id();
                    let sum = self.fresh_id();
                    emit_inst(&mut self.fn_body, OP_I_MUL, &[self.t_u32, prod, a, b]);
                    emit_inst(&mut self.fn_body, OP_I_ADD, &[self.t_u32, sum, prod, c]);
                    self.store_reg_u32(&ops[0], sum)?;
                }
            }
            "cvt" => {
                if ops.len() < 2 {
                    return Err(SpirvError::Unsupported("cvt needs 2 operands".to_owned()));
                }
                // Last two type modifiers: dst_type, src_type.
                let types: Vec<PtxType> = mods.iter().filter_map(|m| PtxType::parse(m)).collect();
                let dst_ty = types.first().copied().unwrap_or(PtxType::U32);
                let src_ty = types.get(1).copied().unwrap_or(PtxType::U32);
                match (dst_ty.is_float(), src_ty.is_float()) {
                    (true, false) => {
                        let a = self.load_operand_u32(&ops[1])?;
                        let res = self.fresh_id();
                        let cvt_op = if src_ty.is_signed_int() {
                            OP_CONVERT_S_TO_F
                        } else {
                            OP_CONVERT_U_TO_F
                        };
                        emit_inst(&mut self.fn_body, cvt_op, &[self.t_f32, res, a]);
                        self.store_reg_f32(&ops[0], res)?;
                    }
                    (false, true) => {
                        let a = self.load_operand_f32(&ops[1])?;
                        let res = self.fresh_id();
                        let cvt_op = if dst_ty.is_signed_int() {
                            OP_CONVERT_F_TO_S
                        } else {
                            OP_CONVERT_F_TO_U
                        };
                        emit_inst(&mut self.fn_body, cvt_op, &[self.t_u32, res, a]);
                        self.store_reg_u32(&ops[0], res)?;
                    }
                    (true, true) => {
                        let a = self.load_operand_f32(&ops[1])?;
                        self.store_reg_f32(&ops[0], a)?;
                    }
                    (false, false) => {
                        let a = self.load_operand_u32(&ops[1])?;
                        self.store_reg_u32(&ops[0], a)?;
                    }
                }
            }
            "setp" => {
                if ops.len() < 3 {
                    return Err(SpirvError::Unsupported("setp needs 3 operands".to_owned()));
                }
                let cmp = mods.first().map(String::as_str).unwrap_or("eq");
                let spv_op = if is_float {
                    match cmp {
                        "eq" => OP_F_ORD_EQUAL,
                        "ne" => OP_F_ORD_NOT_EQUAL,
                        "lt" => OP_F_ORD_LESS_THAN,
                        "le" => OP_F_ORD_LESS_THAN_EQUAL,
                        "gt" => OP_F_ORD_GREATER_THAN,
                        "ge" => OP_F_ORD_GREATER_THAN_EQUAL,
                        _ => return Err(SpirvError::Unsupported(format!("setp.{cmp}.f32"))),
                    }
                } else if is_signed {
                    match cmp {
                        "eq" => OP_I_EQUAL,
                        "ne" => OP_I_NOT_EQUAL,
                        "lt" => OP_S_LESS_THAN,
                        "le" => OP_S_LESS_THAN_EQUAL,
                        "gt" => OP_S_GREATER_THAN,
                        "ge" => OP_S_GREATER_THAN_EQUAL,
                        "lo" => OP_U_LESS_THAN,
                        "ls" => OP_U_LESS_THAN_EQUAL,
                        "hi" => OP_U_GREATER_THAN,
                        "hs" => OP_U_GREATER_THAN_EQUAL,
                        _ => return Err(SpirvError::Unsupported(format!("setp.{cmp}.s32"))),
                    }
                } else {
                    match cmp {
                        "eq" => OP_I_EQUAL,
                        "ne" => OP_I_NOT_EQUAL,
                        "lt" | "lo" => OP_U_LESS_THAN,
                        "le" | "ls" => OP_U_LESS_THAN_EQUAL,
                        "gt" | "hi" => OP_U_GREATER_THAN,
                        "ge" | "hs" => OP_U_GREATER_THAN_EQUAL,
                        _ => return Err(SpirvError::Unsupported(format!("setp.{cmp}.u32"))),
                    }
                };
                let (a, b) = if is_float {
                    (
                        self.load_operand_f32(&ops[1])?,
                        self.load_operand_f32(&ops[2])?,
                    )
                } else {
                    (
                        self.load_operand_u32(&ops[1])?,
                        self.load_operand_u32(&ops[2])?,
                    )
                };
                let res = self.fresh_id();
                emit_inst(&mut self.fn_body, spv_op, &[self.t_bool, res, a, b]);
                self.store_reg_bool(&ops[0], res)?;
            }
            "selp" => {
                if ops.len() < 4 {
                    return Err(SpirvError::Unsupported("selp needs 4 operands".to_owned()));
                }
                let Operand::Reg(preg) = &ops[3] else {
                    return Err(SpirvError::Unsupported("selp expects pred reg".to_owned()));
                };
                let (pvar, _) = self.ensure_reg(preg, RegKind::Bool);
                let pval = self.fresh_id();
                emit_inst(&mut self.fn_body, OP_LOAD, &[self.t_bool, pval, pvar]);
                if is_float {
                    let a = self.load_operand_f32(&ops[1])?;
                    let b = self.load_operand_f32(&ops[2])?;
                    let res = self.fresh_id();
                    emit_inst(&mut self.fn_body, OP_SELECT, &[self.t_f32, res, pval, a, b]);
                    self.store_reg_f32(&ops[0], res)?;
                } else {
                    let a = self.load_operand_u32(&ops[1])?;
                    let b = self.load_operand_u32(&ops[2])?;
                    let res = self.fresh_id();
                    emit_inst(&mut self.fn_body, OP_SELECT, &[self.t_u32, res, pval, a, b]);
                    self.store_reg_u32(&ops[0], res)?;
                }
            }
            "bar" | "barrier" => {
                self.uses_barriers = true;
                let scope = self.const_u32(SCOPE_WORKGROUP);
                let sem = self.const_u32(SEM_ACQ_REL_WORKGROUP);
                emit_inst(&mut self.fn_body, OP_CONTROL_BARRIER, &[scope, scope, sem]);
            }
            "atom" => {
                // atom.global.<op>.<type> %dst, [%addr], %val
                if ops.len() < 3 {
                    return Err(SpirvError::Unsupported("atom needs 3 operands".to_owned()));
                }
                let atom_op = mods.get(1).map(String::as_str).unwrap_or("add");
                let Operand::Mem { base, offset, .. } = &ops[1] else {
                    return Err(SpirvError::Unsupported(
                        "atom expects mem operand".to_owned(),
                    ));
                };
                let ptr = self.global_word_ptr(base, *offset)?;
                let scope = self.const_u32(SCOPE_DEVICE);
                let sem = self.const_u32(SEM_RELAXED);

                if is_float && atom_op == "add" {
                    // CAS loop for f32 atomic add (universal, zero extension needed).
                    let addend = self.load_operand_f32(&ops[2])?;
                    let cur_init = self.fresh_id();
                    emit_inst(&mut self.fn_body, OP_LOAD, &[self.t_u32, cur_init, ptr]);
                    let old_var = self.fresh_id();
                    let _ = old_var; // store in a temp reg
                    let tmp_name = format!("__cas_{}", self.next_id);
                    let (cas_var, _) = self.ensure_reg(&tmp_name, RegKind::U32);
                    emit_inst(&mut self.fn_body, OP_STORE, &[cas_var, cur_init]);

                    let hdr = self.fresh_id();
                    let body = self.fresh_id();
                    let cont = self.fresh_id();
                    let merge = self.fresh_id();
                    emit_inst(&mut self.fn_body, OP_BRANCH, &[hdr]);
                    emit_inst(&mut self.fn_body, OP_LABEL, &[hdr]);
                    emit_inst(&mut self.fn_body, OP_LOOP_MERGE, &[merge, cont, 0]);
                    emit_inst(&mut self.fn_body, OP_BRANCH, &[body]);
                    emit_inst(&mut self.fn_body, OP_LABEL, &[body]);
                    let expected = self.fresh_id();
                    emit_inst(&mut self.fn_body, OP_LOAD, &[self.t_u32, expected, cas_var]);
                    let exp_f = self.fresh_id();
                    emit_inst(
                        &mut self.fn_body,
                        OP_BITCAST,
                        &[self.t_f32, exp_f, expected],
                    );
                    let new_f = self.fresh_id();
                    emit_inst(
                        &mut self.fn_body,
                        OP_F_ADD,
                        &[self.t_f32, new_f, exp_f, addend],
                    );
                    let desired = self.fresh_id();
                    emit_inst(&mut self.fn_body, OP_BITCAST, &[self.t_u32, desired, new_f]);
                    let observed = self.fresh_id();
                    emit_inst(
                        &mut self.fn_body,
                        OP_ATOMIC_COMPARE_EXCHANGE,
                        &[
                            self.t_u32, observed, ptr, scope, sem, sem, desired, expected,
                        ],
                    );
                    emit_inst(&mut self.fn_body, OP_STORE, &[cas_var, observed]);
                    let retry = self.fresh_id();
                    emit_inst(
                        &mut self.fn_body,
                        OP_I_NOT_EQUAL,
                        &[self.t_bool, retry, observed, expected],
                    );
                    emit_inst(&mut self.fn_body, OP_BRANCH, &[cont]);
                    emit_inst(&mut self.fn_body, OP_LABEL, &[cont]);
                    emit_inst(
                        &mut self.fn_body,
                        OP_BRANCH_CONDITIONAL,
                        &[retry, hdr, merge],
                    );
                    emit_inst(&mut self.fn_body, OP_LABEL, &[merge]);
                    if !matches!(ops[0], Operand::Sink) {
                        let out_f = self.fresh_id();
                        emit_inst(
                            &mut self.fn_body,
                            OP_BITCAST,
                            &[self.t_f32, out_f, observed],
                        );
                        self.store_reg_f32(&ops[0], out_f)?;
                    }
                } else {
                    let spv_op = match atom_op {
                        "add" => OP_ATOMIC_I_ADD,
                        "exch" => OP_ATOMIC_EXCHANGE,
                        "min" => {
                            if is_signed {
                                OP_ATOMIC_S_MIN
                            } else {
                                OP_ATOMIC_U_MIN
                            }
                        }
                        "max" => {
                            if is_signed {
                                OP_ATOMIC_S_MAX
                            } else {
                                OP_ATOMIC_U_MAX
                            }
                        }
                        "and" => OP_ATOMIC_AND,
                        "or" => OP_ATOMIC_OR,
                        "xor" => OP_ATOMIC_XOR,
                        _ => return Err(SpirvError::Unsupported(format!("atom.{atom_op}"))),
                    };
                    let val = self.load_operand_u32(&ops[2])?;
                    let res = self.fresh_id();
                    emit_inst(
                        &mut self.fn_body,
                        spv_op,
                        &[self.t_u32, res, ptr, scope, sem, val],
                    );
                    if !matches!(ops[0], Operand::Sink) {
                        self.store_reg_u32(&ops[0], res)?;
                    }
                }
            }
            "ret" => {
                emit_inst(&mut self.fn_body, OP_RETURN, &[]);
            }
            other => {
                return Err(SpirvError::Unsupported(format!("PTX opcode: {other}")));
            }
        }
        Ok(())
    }

    fn emit_binop(
        &mut self,
        is_float: bool,
        fop: u16,
        iop: u16,
        ops: &[Operand],
    ) -> Result<(), SpirvError> {
        if ops.len() < 3 {
            return Err(SpirvError::Unsupported("binop needs 3 operands".to_owned()));
        }
        if is_float {
            let a = self.load_operand_f32(&ops[1])?;
            let b = self.load_operand_f32(&ops[2])?;
            let res = self.fresh_id();
            emit_inst(&mut self.fn_body, fop, &[self.t_f32, res, a, b]);
            self.store_reg_f32(&ops[0], res)?;
        } else {
            let a = self.load_operand_u32(&ops[1])?;
            let b = self.load_operand_u32(&ops[2])?;
            let res = self.fresh_id();
            emit_inst(&mut self.fn_body, iop, &[self.t_u32, res, a, b]);
            self.store_reg_u32(&ops[0], res)?;
        }
        Ok(())
    }

    fn emit_glsl_binop(
        &mut self,
        is_float: bool,
        glsl_op: u32,
        ops: &[Operand],
    ) -> Result<(), SpirvError> {
        if ops.len() < 3 {
            return Err(SpirvError::Unsupported(
                "glsl binop needs 3 operands".to_owned(),
            ));
        }
        if is_float {
            let a = self.load_operand_f32(&ops[1])?;
            let b = self.load_operand_f32(&ops[2])?;
            let res = self.fresh_id();
            emit_inst(
                &mut self.fn_body,
                OP_EXT_INST,
                &[self.t_f32, res, self.glsl_ext_id, glsl_op, a, b],
            );
            self.store_reg_f32(&ops[0], res)?;
        } else {
            let a = self.load_operand_u32(&ops[1])?;
            let b = self.load_operand_u32(&ops[2])?;
            let res = self.fresh_id();
            emit_inst(
                &mut self.fn_body,
                OP_EXT_INST,
                &[self.t_u32, res, self.glsl_ext_id, glsl_op, a, b],
            );
            self.store_reg_u32(&ops[0], res)?;
        }
        Ok(())
    }
}

fn split_basic_blocks(entry: &PtxEntry) -> Vec<BasicBlock> {
    let mut blocks = Vec::new();
    let mut cur = BasicBlock {
        label: None,
        items: Vec::new(),
    };
    for (idx, item) in entry.body.iter().enumerate() {
        match item {
            PtxItem::Label(name) => {
                if cur.label.is_some() || !cur.items.is_empty() {
                    blocks.push(cur);
                }
                cur = BasicBlock {
                    label: Some(name.clone()),
                    items: Vec::new(),
                };
            }
            PtxItem::Inst { opcode, .. } => {
                cur.items.push(idx);
                if opcode == "bra" || opcode == "ret" {
                    // Only split immediately on unconditional or conditional branch/ret.
                    blocks.push(cur);
                    cur = BasicBlock {
                        label: None,
                        items: Vec::new(),
                    };
                }
            }
        }
    }
    if cur.label.is_some() || !cur.items.is_empty() {
        blocks.push(cur);
    }
    blocks
}

fn emit_inst(out: &mut Vec<u32>, opcode: u16, operands: &[u32]) {
    let wc = (1 + operands.len()) as u32;
    out.push((wc << 16) | u32::from(opcode));
    out.extend_from_slice(operands);
}

fn push_spv_string(out: &mut Vec<u32>, s: &str) {
    let bytes = s.as_bytes();
    let mut word = 0u32;
    let mut shift = 0u32;
    for &b in bytes {
        word |= u32::from(b) << shift;
        shift += 8;
        if shift == 32 {
            out.push(word);
            word = 0;
            shift = 0;
        }
    }
    // Always append NUL terminator byte (padding remainder of word with zeroes).
    out.push(word);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ptx::parse_ptx;

    #[test]
    fn compile_vector_add_saxpy_atomic_and_shared_reduce() {
        let ptx = r#"
        .version 8.0
        .target sm_89
        .address_size 64

        .visible .entry vector_add(
            .param .u64 ptr_a,
            .param .u64 ptr_b,
            .param .u64 ptr_c,
            .param .u32 n
        )
        {
            .reg .pred %p<2>;
            .reg .f32 %f<4>;
            .reg .b32 %r<4>;
            .reg .b64 %rd<8>;
            mov.u32 %r0, %tid.x;
            mov.u32 %r1, %ctaid.x;
            mov.u32 %r2, %ntid.x;
            mad.lo.s32 %r0, %r1, %r2, %r0;
            ld.param.u32 %r3, [n];
            setp.ge.u32 %p1, %r0, %r3;
            @%p1 bra EXIT;
            mul.wide.u32 %rd0, %r0, 4;
            ld.param.u64 %rd1, [ptr_a];
            ld.param.u64 %rd2, [ptr_b];
            ld.param.u64 %rd3, [ptr_c];
            add.u64 %rd4, %rd1, %rd0;
            add.u64 %rd5, %rd2, %rd0;
            add.u64 %rd6, %rd3, %rd0;
            ld.global.f32 %f0, [%rd4];
            ld.global.f32 %f1, [%rd5];
            add.f32 %f2, %f0, %f1;
            st.global.f32 [%rd6], %f2;
        EXIT:
            ret;
        }

        .visible .entry saxpy(
            .param .f32 alpha,
            .param .u64 x,
            .param .u64 y,
            .param .u32 n
        )
        {
            .reg .pred %p<2>;
            .reg .f32 %f<4>;
            .reg .b32 %r<4>;
            .reg .b64 %rd<6>;
            mov.u32 %r0, %tid.x;
            mov.u32 %r1, %ctaid.x;
            mov.u32 %r2, %ntid.x;
            mad.lo.s32 %r0, %r1, %r2, %r0;
            ld.param.u32 %r3, [n];
            setp.ge.u32 %p1, %r0, %r3;
            @%p1 bra DONE;
            mul.wide.u32 %rd0, %r0, 4;
            ld.param.f32 %f0, [alpha];
            ld.param.u64 %rd1, [x];
            ld.param.u64 %rd2, [y];
            add.u64 %rd3, %rd1, %rd0;
            add.u64 %rd4, %rd2, %rd0;
            ld.global.f32 %f1, [%rd3];
            ld.global.f32 %f2, [%rd4];
            fma.rn.f32 %f3, %f0, %f1, %f2;
            st.global.f32 [%rd4], %f3;
        DONE:
            ret;
        }

        .visible .entry int32_atomic_sum(
            .param .u64 in_ptr,
            .param .u64 out_ptr,
            .param .u32 n
        )
        {
            .reg .pred %p<2>;
            .reg .b32 %r<6>;
            .reg .b64 %rd<5>;
            mov.u32 %r0, %tid.x;
            mov.u32 %r1, %ctaid.x;
            mov.u32 %r2, %ntid.x;
            mad.lo.s32 %r0, %r1, %r2, %r0;
            ld.param.u32 %r3, [n];
            setp.ge.u32 %p1, %r0, %r3;
            @%p1 bra EXIT;
            mul.wide.u32 %rd0, %r0, 4;
            ld.param.u64 %rd1, [in_ptr];
            ld.param.u64 %rd2, [out_ptr];
            add.u64 %rd3, %rd1, %rd0;
            ld.global.s32 %r4, [%rd3];
            atom.global.add.s32 %r5, [%rd2], %r4;
        EXIT:
            ret;
        }

        .visible .entry shared_reduce(
            .param .u64 in_ptr,
            .param .u64 out_ptr,
            .param .u32 n
        )
        {
            .shared .align 4 .f32 sdata[64];
            .reg .pred %p<4>;
            .reg .f32 %f<4>;
            .reg .b32 %r<8>;
            .reg .b64 %rd<6>;
            mov.u32 %r0, %tid.x;
            ld.param.u32 %r1, [n];
            ld.param.u64 %rd0, [in_ptr];
            ld.param.u64 %rd1, [out_ptr];
            mul.wide.u32 %rd2, %r0, 4;
            add.u64 %rd3, %rd0, %rd2;
            mov.f32 %f0, 0f00000000;
            setp.lt.u32 %p1, %r0, %r1;
            @%p1 ld.global.f32 %f0, [%rd3];
            st.shared.f32 [sdata+%rd2], %f0;
            bar.sync 0;
            mov.u32 %r2, 32;
        LOOP:
            setp.lt.u32 %p2, %r0, %r2;
            @%p2 add.u32 %r3, %r0, %r2;
            @%p2 mul.wide.u32 %r4, %r3, 4;
            @%p2 ld.shared.f32 %f1, [sdata+%r4];
            @%p2 add.f32 %f0, %f0, %f1;
            @%p2 st.shared.f32 [sdata+%rd2], %f0;
            bar.sync 0;
            shr.u32 %r2, %r2, 1;
            setp.gt.u32 %p3, %r2, 0;
            @%p3 bra LOOP;
            setp.eq.u32 %p0, %r0, 0;
            @%p0 st.global.f32 [%rd1], %f0;
            ret;
        }
        "#;

        let module = parse_ptx(ptx).unwrap();
        let va = compile_entry(&module, "vector_add", CompileOptions::default()).unwrap();
        assert_eq!(va.storage_binding_count, 3);
        assert_eq!(va.push_constant_size, 28);
        assert_eq!(va.params[3].descriptor_binding, None);
        assert_eq!(va.spirv_words[0], SPIRV_MAGIC);
        assert_eq!(va.spirv_words[1], SPIRV_VERSION_1_5);

        let sx = compile_entry(&module, "saxpy", CompileOptions::default()).unwrap();
        assert_eq!(sx.storage_binding_count, 2);
        assert_eq!(sx.params[0].descriptor_binding, None);
        assert_eq!(sx.params[1].descriptor_binding, Some(0));
        assert_eq!(sx.params[2].descriptor_binding, Some(1));

        let at = compile_entry(&module, "int32_atomic_sum", CompileOptions::default()).unwrap();
        assert_eq!(at.storage_binding_count, 2);

        let sr = compile_entry(&module, "shared_reduce", CompileOptions::default()).unwrap();
        assert_eq!(sr.storage_binding_count, 2);
        assert!(sr.uses_barriers);
        assert!(sr.uses_shared_memory);
        assert_eq!(sr.shared_memory_bytes, 256);
    }

    #[test]
    fn spirv_validator_rejects_corrupt_streams() {
        assert!(validate_spirv_words(&[]).is_err());
        assert!(validate_spirv_words(&[0, SPIRV_VERSION_1_5, 0, 1, 0]).is_err());
        assert!(validate_spirv_words(&[SPIRV_MAGIC, SPIRV_VERSION_1_5, 0, 0, 0]).is_err());
        assert!(
            validate_spirv_words(&[SPIRV_MAGIC, SPIRV_VERSION_1_5, 0, 2, 0, 0x0005_0011]).is_err()
        );
        // Non-zero reserved version bytes (0xFF00_00FF) must be rejected.
        assert!(validate_spirv_words(&[SPIRV_MAGIC, 0x0101_0500, 0, 2, 0]).is_err());
        assert!(validate_spirv_words(&[SPIRV_MAGIC, 0x0001_0501, 0, 2, 0]).is_err());
    }

    #[test]
    fn cfg_validator_accepts_well_formed_and_rejects_missing_terminator() {
        let mut valid = vec![SPIRV_MAGIC, SPIRV_VERSION_1_5, SPIRV_GENERATOR_ELYSIA, 8, 0];
        emit_inst(&mut valid, OP_FUNCTION, &[1, 2, 0, 3]);
        emit_inst(&mut valid, OP_LABEL, &[4]);
        emit_inst(&mut valid, OP_BRANCH, &[5]);
        emit_inst(&mut valid, OP_LABEL, &[5]);
        emit_inst(&mut valid, OP_RETURN, &[]);
        emit_inst(&mut valid, OP_FUNCTION_END, &[]);
        assert_eq!(validate_cfg_terminators(&valid), Ok(()));

        // Negative counterexample: label 4 falls straight into label 5 without a branch
        // (exact bug class that caused Lavapipe VK_ERROR_UNKNOWN on shared_reduce).
        let mut missing_branch = vec![SPIRV_MAGIC, SPIRV_VERSION_1_5, SPIRV_GENERATOR_ELYSIA, 8, 0];
        emit_inst(&mut missing_branch, OP_FUNCTION, &[1, 2, 0, 3]);
        emit_inst(&mut missing_branch, OP_LABEL, &[4]);
        emit_inst(&mut missing_branch, OP_LABEL, &[5]);
        emit_inst(&mut missing_branch, OP_RETURN, &[]);
        emit_inst(&mut missing_branch, OP_FUNCTION_END, &[]);
        assert!(validate_cfg_terminators(&missing_branch).is_err());

        // Negative counterexample: final block lacks terminator before OpFunctionEnd.
        let mut missing_ret = vec![SPIRV_MAGIC, SPIRV_VERSION_1_5, SPIRV_GENERATOR_ELYSIA, 8, 0];
        emit_inst(&mut missing_ret, OP_FUNCTION, &[1, 2, 0, 3]);
        emit_inst(&mut missing_ret, OP_LABEL, &[4]);
        emit_inst(&mut missing_ret, OP_FUNCTION_END, &[]);
        assert!(validate_cfg_terminators(&missing_ret).is_err());

        // Negative counterexample: instruction emitted after terminator.
        let mut dead_after_term =
            vec![SPIRV_MAGIC, SPIRV_VERSION_1_5, SPIRV_GENERATOR_ELYSIA, 8, 0];
        emit_inst(&mut dead_after_term, OP_FUNCTION, &[1, 2, 0, 3]);
        emit_inst(&mut dead_after_term, OP_LABEL, &[4]);
        emit_inst(&mut dead_after_term, OP_RETURN, &[]);
        emit_inst(&mut dead_after_term, OP_RETURN, &[]);
        emit_inst(&mut dead_after_term, OP_FUNCTION_END, &[]);
        assert!(validate_cfg_terminators(&dead_after_term).is_err());

        // Unclosed OpFunction must fail closed.
        let mut unclosed_fn = vec![SPIRV_MAGIC, SPIRV_VERSION_1_5, SPIRV_GENERATOR_ELYSIA, 8, 0];
        emit_inst(&mut unclosed_fn, OP_FUNCTION, &[1, 2, 0, 3]);
        emit_inst(&mut unclosed_fn, OP_LABEL, &[4]);
        emit_inst(&mut unclosed_fn, OP_RETURN, &[]);
        assert!(validate_cfg_terminators(&unclosed_fn).is_err());
    }

    #[test]
    fn predicate_logic_emits_spirv_logical_ops() {
        let ptx = r#"
.version 7.0
.target sm_80
.address_size 64
.visible .entry pred_ops(.param .u64 out_ptr, .param .u32 a, .param .u32 b) {
    .reg .pred %p<6>;
    .reg .u32 %r<4>;
    .reg .u64 %rd<2>;
    ld.param.u64 %rd0, [out_ptr];
    ld.param.u32 %r0, [a];
    ld.param.u32 %r1, [b];
    setp.ne.u32 %p0, %r0, 0;
    setp.ne.u32 %p1, %r1, 0;
    and.pred %p2, %p0, %p1;
    or.pred %p3, %p0, %p1;
    xor.pred %p4, %p2, %p3;
    not.pred %p5, %p4;
    selp.u32 %r2, 1, 0, %p5;
    st.global.u32 [%rd0], %r2;
    ret;
}
"#;
        let module = crate::ptx::parse_ptx(ptx).expect("parse pred_ops PTX");
        let compiled = compile_entry(&module, "pred_ops", CompileOptions::default())
            .expect("compile pred_ops");
        let words = &compiled.spirv_words;
        assert!(is_valid_spirv_framing(words));
        assert!(validate_cfg_terminators(words).is_ok());

        let mut ops = Vec::new();
        let mut idx = 5usize;
        while idx < words.len() {
            let wc = (words[idx] >> 16) as usize;
            assert!(wc >= 1 && idx + wc <= words.len());
            ops.push((words[idx] & 0xFFFF) as u16);
            idx += wc;
        }
        assert!(ops.contains(&OP_LOGICAL_AND));
        assert!(ops.contains(&OP_LOGICAL_OR));
        assert!(ops.contains(&OP_LOGICAL_NOT_EQUAL));
        assert!(ops.contains(&OP_LOGICAL_NOT));
        assert!(!ops.contains(&OP_BITWISE_AND));
        assert!(!ops.contains(&OP_BITWISE_OR));
        assert!(!ops.contains(&OP_BITWISE_XOR));
    }
}
