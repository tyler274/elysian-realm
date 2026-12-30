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
/// SPIR-V 1.6 version word (`0x00010600`, Vulkan 1.3 default).
pub const SPIRV_VERSION_1_6: u32 = 0x0001_0600;
/// Maximum permitted nested structured control-flow depth (`OpSelectionMerge` /
/// `OpLoopMerge`).
pub const MAX_STRUCTURED_CFG_DEPTH: u32 = 64;
/// Generator magic (`"ELYS"`).
pub const SPIRV_GENERATOR_ELYSIA: u32 = 0x454C_5953;
/// Default workgroup size when caller passes zero dimensions.
pub const DEFAULT_LOCAL_SIZE: [u32; 3] = [64, 1, 1];
/// Maximum push constant block size guaranteed by Vulkan 1.1+ (128 bytes).
pub const MAX_PUSH_CONSTANT_BYTES: u32 = 128;

// SPIR-V opcodes used by this emitter.
const OP_CAPABILITY: u16 = 17;
const OP_EXTENSION: u16 = 10;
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
const OP_U_CONVERT: u16 = 113;
const OP_CONVERT_U_TO_PTR: u16 = 120;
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
const OP_COMPOSITE_CONSTRUCT: u16 = 80;
const OP_COMPOSITE_EXTRACT: u16 = 81;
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
const OP_GROUP_NON_UNIFORM_ALL: u16 = 334;
const OP_GROUP_NON_UNIFORM_ANY: u16 = 335;
const OP_GROUP_NON_UNIFORM_ALL_EQUAL: u16 = 336;
const OP_GROUP_NON_UNIFORM_BALLOT: u16 = 339;
const OP_GROUP_NON_UNIFORM_SHUFFLE: u16 = 345;
const OP_GROUP_NON_UNIFORM_SHUFFLE_XOR: u16 = 346;
const OP_GROUP_NON_UNIFORM_SHUFFLE_UP: u16 = 347;
const OP_GROUP_NON_UNIFORM_SHUFFLE_DOWN: u16 = 348;
const OP_GROUP_NON_UNIFORM_I_ADD: u16 = 349;
const OP_GROUP_NON_UNIFORM_F_ADD: u16 = 350;
const OP_GROUP_NON_UNIFORM_S_MIN: u16 = 353;
const OP_GROUP_NON_UNIFORM_U_MIN: u16 = 354;
const OP_GROUP_NON_UNIFORM_F_MIN: u16 = 355;
const OP_GROUP_NON_UNIFORM_S_MAX: u16 = 356;
const OP_GROUP_NON_UNIFORM_U_MAX: u16 = 357;
const OP_GROUP_NON_UNIFORM_F_MAX: u16 = 358;
const OP_GROUP_NON_UNIFORM_BITWISE_AND: u16 = 359;
const OP_GROUP_NON_UNIFORM_BITWISE_OR: u16 = 360;
const OP_GROUP_NON_UNIFORM_BITWISE_XOR: u16 = 361;
const OP_TERMINATE_INVOCATION: u16 = 4416;

// SPIR-V enums.
const CAP_SHADER: u32 = 1;
const CAP_INT64: u32 = 11;
const CAP_GROUP_NON_UNIFORM_VOTE: u32 = 62;
const CAP_GROUP_NON_UNIFORM_ARITHMETIC: u32 = 63;
const CAP_GROUP_NON_UNIFORM_BALLOT: u32 = 64;
const CAP_GROUP_NON_UNIFORM_SHUFFLE: u32 = 65;
const CAP_GROUP_NON_UNIFORM_SHUFFLE_RELATIVE: u32 = 66;
const CAP_PHYSICAL_STORAGE_BUFFER_ADDRESSES: u32 = 5347;
const CAP_COOPERATIVE_MATRIX_KHR: u32 = 6022;
const ADDR_MODEL_LOGICAL: u32 = 0;
const ADDR_MODEL_PHYSICAL_STORAGE_BUFFER_64: u32 = 5348;
const SC_PHYSICAL_STORAGE_BUFFER: u32 = 5349;
const GROUP_OP_REDUCE: u32 = 0;
const MEM_ACCESS_ALIGNED: u32 = 0x02;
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
const SCOPE_SUBGROUP: u32 = 3;
const SEM_RELAXED: u32 = 0;
const SEM_ACQ_REL_WORKGROUP: u32 = 0x08 | 0x100;

// GLSL.std.450 extended instruction opcodes.
const GLSL_FABS: u32 = 4;
const GLSL_SABS: u32 = 5;
const GLSL_SIN: u32 = 13;
const GLSL_COS: u32 = 14;
const GLSL_EXP2: u32 = 29;
const GLSL_LOG2: u32 = 30;
const GLSL_SQRT: u32 = 31;
const GLSL_INVERSE_SQRT: u32 = 32;
const GLSL_FMIN: u32 = 37;
const GLSL_UMIN: u32 = 38;
const GLSL_SMIN: u32 = 39;
const GLSL_FMAX: u32 = 40;
const GLSL_UMAX: u32 = 41;
const GLSL_SMAX: u32 = 42;
const GLSL_FMA: u32 = 50;
const GLSL_PACK_HALF_2X16: u32 = 58;
const GLSL_UNPACK_HALF_2X16: u32 = 62;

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

/// Optional Vulkan device capabilities negotiated when compiling extended PTX
/// instructions (`shfl.sync`, `mma.sync`, `cuTile`).
///
/// Kept separate from [`CompileOptions`] so existing downstream callers remain
/// source-compatible while defaulting conservatively to zero extra capabilities.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CompileCapabilities {
    /// Enables `GroupNonUniformShuffle` / `GroupNonUniformShuffleRelative`
    /// lowering for `shfl.sync.{idx,bfly,down,up}`.
    pub subgroup_shuffle: bool,
    /// Negotiates `VK_KHR_cooperative_matrix` (`SPV_KHR_cooperative_matrix`)
    /// for `mma.sync` / `wmma` / `cuTile` lowering hooks instead of scalar fallback.
    pub cooperative_matrix_khr: bool,
    /// Emits SPIR-V 1.6 (`0x00010600`) targeting Vulkan 1.3 when `true`,
    /// otherwise preserves SPIR-V 1.5 (`0x00010500`).
    pub emit_spirv_1_6: bool,
    /// Enables `VK_KHR_buffer_device_address` (`PhysicalStorageBuffer64`)
    /// 64-bit pointer lowering metadata.
    pub buffer_device_address: bool,
    /// Enables `GroupNonUniformVote` / `GroupNonUniformBallot` lowering for
    /// `vote.sync.{all,any,uni,ballot}`.
    pub subgroup_ballot: bool,
    /// Enables `GroupNonUniformArithmetic` lowering for
    /// `redux.sync.{add,min,max,and,or,xor}`.
    pub subgroup_arithmetic: bool,
}

impl CompileCapabilities {
    /// Default Vulkan 1.3 / SPIR-V 1.6 capability profile with subgroup
    /// shuffle, ballot, and arithmetic enabled.
    #[must_use]
    pub const fn vulkan_1_3_default() -> Self {
        Self {
            subgroup_shuffle: true,
            cooperative_matrix_khr: false,
            emit_spirv_1_6: true,
            buffer_device_address: false,
            subgroup_ballot: true,
            subgroup_arithmetic: true,
        }
    }

    /// Packs enabled capabilities into a stable bitmask for shader-cache keys.
    #[must_use]
    pub const fn capability_bits(&self) -> u32 {
        (self.subgroup_shuffle as u32)
            | ((self.cooperative_matrix_khr as u32) << 1)
            | ((self.emit_spirv_1_6 as u32) << 2)
            | ((self.buffer_device_address as u32) << 3)
            | ((self.subgroup_ballot as u32) << 4)
            | ((self.subgroup_arithmetic as u32) << 5)
    }
}

/// Tile shape and element type for `mma.sync` / `cuTile` lowering selection.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CoOpMatrixTileSpec {
    /// Matrix tile rows (`M`).
    pub m: u32,
    /// Matrix tile columns (`N`).
    pub n: u32,
    /// Matrix tile inner dimension (`K`).
    pub k: u32,
    /// Input operand element type (`F16`, `BF16`, or `F32`).
    pub elem: PtxType,
}

/// Selected backend lowering path for cooperative-matrix operations.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CoOpMatrixLowering {
    /// Hardware-accelerated `VK_KHR_cooperative_matrix` path negotiated.
    CooperativeMatrixKhr,
    /// Portable scalar / shared-memory fallback path.
    ScalarSharedFallback,
}

/// Validates whether a cooperative-matrix tile specification uses positive
/// supported dimensions and a floating-point element type.
#[must_use]
pub const fn validate_coop_matrix_tile(spec: CoOpMatrixTileSpec) -> bool {
    matches!(spec.elem, PtxType::F16 | PtxType::BF16 | PtxType::F32)
        && matches!(
            (spec.m, spec.n, spec.k),
            (16, 8, 16) | (16, 16, 16) | (8, 16, 16) | (8, 8, 4)
        )
}

/// Selects hardware `VK_KHR_cooperative_matrix` lowering only when negotiated
/// **and** the tile shape is supported; otherwise fails over to scalar/shared.
#[must_use]
pub const fn select_mma_lowering(
    spec: CoOpMatrixTileSpec,
    khr_coop_matrix_negotiated: bool,
) -> CoOpMatrixLowering {
    if khr_coop_matrix_negotiated && validate_coop_matrix_tile(spec) {
        CoOpMatrixLowering::CooperativeMatrixKhr
    } else {
        CoOpMatrixLowering::ScalarSharedFallback
    }
}

/// Returns `true` when a workgroup barrier is emitted at uniform control-flow
/// depth (no active divergent predicate guard).
#[must_use]
pub const fn is_barrier_uniform(pred_depth: u32) -> bool {
    pred_depth == 0
}

/// Extended compilation output including capability and lowering metadata.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CompiledKernelDetails {
    /// Compiled SPIR-V 1.5 kernel artifact.
    pub kernel: CompiledKernel,
    /// True if `OpGroupNonUniformShuffle` or `OpGroupNonUniformShuffleXor` was emitted.
    pub uses_subgroup_shuffle: bool,
    /// True if `OpGroupNonUniformShuffleUp` or `OpGroupNonUniformShuffleDown` was emitted.
    pub uses_subgroup_shuffle_relative: bool,
    /// True if global or shared atomic instructions were emitted.
    pub uses_atomics: bool,
    /// Selected lowering path if `mma.sync` / `cuTile` appeared in the kernel.
    pub coop_matrix_lowering: Option<CoOpMatrixLowering>,
    /// True if all emitted barriers occurred in uniform (unpredicated) control flow.
    pub uniform_barriers: bool,
    /// Emitted SPIR-V header version word (`SPIRV_VERSION_1_5` or `SPIRV_VERSION_1_6`).
    pub spirv_version: u32,
    /// True if `VK_KHR_buffer_device_address` mode was active during compilation.
    pub uses_bda: bool,
    /// True if `OpGroupNonUniform{All,Any,AllEqual,Ballot}` was emitted.
    pub uses_subgroup_ballot: bool,
    /// True if `OpGroupNonUniform{IAdd,FAdd,SMin,UMin,FMin,SMax,UMax,FMax,Bitwise*}` was emitted.
    pub uses_subgroup_arithmetic: bool,
    /// Maximum nested structured CFG depth observed in the compiled binary.
    pub max_cfg_depth: u32,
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

/// Validates structured SPIR-V 1.5 merge rules (`OpSelectionMerge` and `OpLoopMerge`).
///
/// Checks:
/// 1. Framing and block termination pass [`is_valid_cfg_terminators`].
/// 2. Every `OpSelectionMerge` has a valid label target `< bound` and is
///    immediately followed by `OpBranchConditional` or `OpSwitch`.
/// 3. Every `OpLoopMerge` has valid merge and continue label targets `< bound`
///    and is immediately followed by `OpBranch` or `OpBranchConditional`.
/// 4. At most one merge instruction appears per basic block.
/// 5. Every referenced merge/continue target is defined as an `OpLabel` in the
///    same function.
#[must_use]
pub fn is_valid_structured_merges(words: &[u32]) -> bool {
    if !is_valid_cfg_terminators(words) {
        return false;
    }
    let bound = words[3];
    let mut pos = 5usize;
    let mut in_func = false;
    let mut saw_merge_in_block = false;
    let mut pending_merge: Option<u16> = None;
    let mut defined_labels: BTreeSet<u32> = BTreeSet::new();
    let mut required_targets: Vec<u32> = Vec::new();

    while pos < words.len() {
        let head = words[pos];
        let wc = (head >> 16) as usize;
        let opcode = (head & 0xFFFF) as u16;
        let Some(next) = pos.checked_add(wc) else {
            return false;
        };

        if let Some(merge_op) = pending_merge.take() {
            let valid_follow = match merge_op {
                OP_SELECTION_MERGE => opcode == OP_BRANCH_CONDITIONAL || opcode == OP_SWITCH,
                OP_LOOP_MERGE => opcode == OP_BRANCH || opcode == OP_BRANCH_CONDITIONAL,
                _ => false,
            };
            if !valid_follow {
                return false;
            }
        }

        match opcode {
            OP_FUNCTION => {
                in_func = true;
                defined_labels.clear();
                required_targets.clear();
                saw_merge_in_block = false;
            }
            OP_FUNCTION_END => {
                for tgt in &required_targets {
                    if !defined_labels.contains(tgt) {
                        return false;
                    }
                }
                in_func = false;
                saw_merge_in_block = false;
            }
            OP_LABEL if in_func => {
                if wc < 2 {
                    return false;
                }
                let lbl = words[pos + 1];
                if lbl == 0 || lbl >= bound || !defined_labels.insert(lbl) {
                    return false;
                }
                saw_merge_in_block = false;
            }
            OP_SELECTION_MERGE if in_func => {
                if wc < 3 || saw_merge_in_block {
                    return false;
                }
                let merge_lbl = words[pos + 1];
                if merge_lbl == 0 || merge_lbl >= bound {
                    return false;
                }
                required_targets.push(merge_lbl);
                saw_merge_in_block = true;
                pending_merge = Some(OP_SELECTION_MERGE);
            }
            OP_LOOP_MERGE if in_func => {
                if wc < 4 || saw_merge_in_block {
                    return false;
                }
                let merge_lbl = words[pos + 1];
                let cont_lbl = words[pos + 2];
                if merge_lbl == 0 || merge_lbl >= bound || cont_lbl == 0 || cont_lbl >= bound {
                    return false;
                }
                required_targets.push(merge_lbl);
                required_targets.push(cont_lbl);
                saw_merge_in_block = true;
                pending_merge = Some(OP_LOOP_MERGE);
            }
            _ => {}
        }
        pos = next;
    }

    pending_merge.is_none() && !in_func
}

/// Validates structured SPIR-V 1.5/1.6 CFG block termination, merge instructions,
/// and bounded nesting depth ([`MAX_STRUCTURED_CFG_DEPTH`]).
pub fn validate_structured_cfg(words: &[u32]) -> Result<(), SpirvError> {
    if !is_valid_structured_merges(words) {
        return Err(SpirvError::InvalidSpirv(
            "SPIR-V structured CFG violation: invalid OpSelectionMerge/OpLoopMerge".to_owned(),
        ));
    }
    let _ = validate_structured_cfg_depth(words, MAX_STRUCTURED_CFG_DEPTH)?;
    Ok(())
}

/// Validates that nested `OpSelectionMerge`/`OpLoopMerge` depth never exceeds
/// `max_depth` and returns the observed peak depth.
pub fn validate_structured_cfg_depth(words: &[u32], max_depth: u32) -> Result<u32, SpirvError> {
    if !is_valid_spirv_framing(words) {
        return Err(SpirvError::InvalidSpirv("invalid framing".to_owned()));
    }
    let mut active_merges: Vec<u32> = Vec::new();
    let mut max_seen = 0u32;
    let mut pos = 5usize;
    while pos < words.len() {
        let head = words[pos];
        let wc = (head >> 16) as usize;
        let opcode = (head & 0xFFFF) as u16;
        match opcode {
            OP_LABEL if wc >= 2 => {
                let lbl = words[pos + 1];
                active_merges.retain(|&m| m != lbl);
            }
            OP_SELECTION_MERGE | OP_LOOP_MERGE if wc >= 3 => {
                let merge_lbl = words[pos + 1];
                active_merges.push(merge_lbl);
                let depth = active_merges.len() as u32;
                if depth > max_depth {
                    return Err(SpirvError::InvalidSpirv(format!(
                        "structured CFG depth {depth} exceeds limit {max_depth}"
                    )));
                }
                if depth > max_seen {
                    max_seen = depth;
                }
            }
            OP_FUNCTION_END => {
                active_merges.clear();
            }
            _ => {}
        }
        pos += wc;
    }
    Ok(max_seen)
}

/// Specification for emitting a standalone checked `VK_KHR_buffer_device_address`
/// (`PhysicalStorageBuffer64`) SPIR-V 1.6 vector-add compute shader.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BdaVectorAddSpec {
    /// Compute workgroup X dimension (`>= 1`).
    pub local_size_x: u32,
    /// When `true`, emits explicit 64-bit byte-range bounds checks against
    /// per-pointer allocation sizes before dereferencing `PhysicalStorageBuffer`.
    pub require_bounds_check: bool,
}

impl Default for BdaVectorAddSpec {
    fn default() -> Self {
        Self {
            local_size_x: 64,
            require_bounds_check: true,
        }
    }
}

/// Emits a standalone Vulkan 1.3 / SPIR-V 1.6 compute module performing
/// `out[i] = a[i] + b[i]` over true 64-bit `VK_KHR_buffer_device_address`
/// (`PhysicalStorageBuffer64`) pointers with optional checked 64-bit byte-range
/// bounds guards before `OpConvertUToPtr` + `OpLoad`/`OpStore [Aligned 4]`.
///
/// Push constant block layout (52 bytes, aligned to 8 bytes):
/// `ptr_a: u64 (0), size_a: u64 (8), ptr_b: u64 (16), size_b: u64 (24),`
/// `ptr_out: u64 (32), size_out: u64 (40), n: u32 (48)`.
pub fn emit_bda_vector_add_spirv16(spec: BdaVectorAddSpec) -> Result<Vec<u32>, SpirvError> {
    let lx = spec.local_size_x.max(1);
    let mut next_id = 1u32;
    let mut id = || {
        let cur = next_id;
        next_id += 1;
        cur
    };

    let main_id = id();
    let t_void = id();
    let t_bool = id();
    let t_u32 = id();
    let t_u64 = id();
    let t_f32 = id();
    let t_v3u32 = id();
    let t_fn_void = id();
    let t_ptr_in_v3u32 = id();
    let t_ptr_in_u32 = id();
    let t_ptr_push_u64 = id();
    let t_ptr_push_u32 = id();
    let t_push_struct = id();
    let t_ptr_push_struct = id();
    let t_ptr_psb_f32 = id();

    let c_u32_0 = id();
    let c_u32_1 = id();
    let c_u32_2 = id();
    let c_u32_3 = id();
    let c_u32_4 = id();
    let c_u32_5 = id();
    let c_u32_6 = id();
    let c_u64_4 = id();

    let v_gid = id();
    let v_push = id();

    let lbl_entry = id();
    let lbl_then = id();
    let lbl_merge = id();

    let mut words = Vec::with_capacity(256);
    words.extend_from_slice(&[
        SPIRV_MAGIC,
        SPIRV_VERSION_1_6,
        SPIRV_GENERATOR_ELYSIA,
        0, // bound patched below
        0,
    ]);

    // 1. Capabilities
    emit_inst(&mut words, OP_CAPABILITY, &[CAP_SHADER]);
    emit_inst(&mut words, OP_CAPABILITY, &[CAP_INT64]);
    emit_inst(
        &mut words,
        OP_CAPABILITY,
        &[CAP_PHYSICAL_STORAGE_BUFFER_ADDRESSES],
    );

    // 2. MemoryModel (PhysicalStorageBuffer64)
    emit_inst(
        &mut words,
        OP_MEMORY_MODEL,
        &[ADDR_MODEL_PHYSICAL_STORAGE_BUFFER_64, MEM_MODEL_GLSL450],
    );

    // 3. EntryPoint
    let mut ep = vec![EXEC_MODEL_GL_COMPUTE, main_id];
    push_spv_string(&mut ep, "main");
    ep.push(v_gid);
    ep.push(v_push);
    emit_inst(&mut words, OP_ENTRY_POINT, &ep);

    // 4. ExecutionMode
    emit_inst(
        &mut words,
        OP_EXECUTION_MODE,
        &[main_id, EXEC_MODE_LOCAL_SIZE, lx, 1, 1],
    );

    // 5. Decorations
    emit_inst(&mut words, OP_DECORATE, &[t_push_struct, DEC_BLOCK]);
    for (member, off) in [
        (0u32, 0u32),
        (1, 8),
        (2, 16),
        (3, 24),
        (4, 32),
        (5, 40),
        (6, 48),
    ] {
        emit_inst(
            &mut words,
            OP_MEMBER_DECORATE,
            &[t_push_struct, member, DEC_OFFSET, off],
        );
    }
    emit_inst(
        &mut words,
        OP_DECORATE,
        &[v_gid, DEC_BUILT_IN, BUILTIN_GLOBAL_INVOCATION_ID],
    );

    // 6. Types
    emit_inst(&mut words, OP_TYPE_VOID, &[t_void]);
    emit_inst(&mut words, OP_TYPE_BOOL, &[t_bool]);
    emit_inst(&mut words, OP_TYPE_INT, &[t_u32, 32, 0]);
    emit_inst(&mut words, OP_TYPE_INT, &[t_u64, 64, 0]);
    emit_inst(&mut words, OP_TYPE_FLOAT, &[t_f32, 32]);
    emit_inst(&mut words, OP_TYPE_VECTOR, &[t_v3u32, t_u32, 3]);
    emit_inst(&mut words, OP_TYPE_FUNCTION, &[t_fn_void, t_void]);
    emit_inst(
        &mut words,
        OP_TYPE_POINTER,
        &[t_ptr_in_v3u32, SC_INPUT, t_v3u32],
    );
    emit_inst(
        &mut words,
        OP_TYPE_POINTER,
        &[t_ptr_in_u32, SC_INPUT, t_u32],
    );
    emit_inst(
        &mut words,
        OP_TYPE_POINTER,
        &[t_ptr_push_u64, SC_PUSH_CONSTANT, t_u64],
    );
    emit_inst(
        &mut words,
        OP_TYPE_POINTER,
        &[t_ptr_push_u32, SC_PUSH_CONSTANT, t_u32],
    );
    emit_inst(
        &mut words,
        OP_TYPE_STRUCT,
        &[
            t_push_struct,
            t_u64,
            t_u64,
            t_u64,
            t_u64,
            t_u64,
            t_u64,
            t_u32,
        ],
    );
    emit_inst(
        &mut words,
        OP_TYPE_POINTER,
        &[t_ptr_push_struct, SC_PUSH_CONSTANT, t_push_struct],
    );
    emit_inst(
        &mut words,
        OP_TYPE_POINTER,
        &[t_ptr_psb_f32, SC_PHYSICAL_STORAGE_BUFFER, t_f32],
    );

    // 7. Constants
    emit_inst(&mut words, OP_CONSTANT, &[t_u32, c_u32_0, 0]);
    emit_inst(&mut words, OP_CONSTANT, &[t_u32, c_u32_1, 1]);
    emit_inst(&mut words, OP_CONSTANT, &[t_u32, c_u32_2, 2]);
    emit_inst(&mut words, OP_CONSTANT, &[t_u32, c_u32_3, 3]);
    emit_inst(&mut words, OP_CONSTANT, &[t_u32, c_u32_4, 4]);
    emit_inst(&mut words, OP_CONSTANT, &[t_u32, c_u32_5, 5]);
    emit_inst(&mut words, OP_CONSTANT, &[t_u32, c_u32_6, 6]);
    emit_inst(&mut words, OP_CONSTANT, &[t_u64, c_u64_4, 4, 0]);

    // 8. Global interface variables
    emit_inst(&mut words, OP_VARIABLE, &[t_ptr_in_v3u32, v_gid, SC_INPUT]);
    emit_inst(
        &mut words,
        OP_VARIABLE,
        &[t_ptr_push_struct, v_push, SC_PUSH_CONSTANT],
    );

    // 9. Function body
    emit_inst(&mut words, OP_FUNCTION, &[t_void, main_id, 0, t_fn_void]);
    emit_inst(&mut words, OP_LABEL, &[lbl_entry]);

    let p_tid = id();
    let tid = id();
    emit_inst(
        &mut words,
        OP_ACCESS_CHAIN,
        &[t_ptr_in_u32, p_tid, v_gid, c_u32_0],
    );
    emit_inst(&mut words, OP_LOAD, &[t_u32, tid, p_tid]);

    let p_n = id();
    let n = id();
    emit_inst(
        &mut words,
        OP_ACCESS_CHAIN,
        &[t_ptr_push_u32, p_n, v_push, c_u32_6],
    );
    emit_inst(&mut words, OP_LOAD, &[t_u32, n, p_n]);

    let tid_u64 = id();
    let byte_off = id();
    let end_off = id();
    emit_inst(&mut words, OP_U_CONVERT, &[t_u64, tid_u64, tid]);
    emit_inst(&mut words, OP_I_MUL, &[t_u64, byte_off, tid_u64, c_u64_4]);
    emit_inst(&mut words, OP_I_ADD, &[t_u64, end_off, byte_off, c_u64_4]);

    let mut cond = id();
    emit_inst(&mut words, OP_U_LESS_THAN, &[t_bool, cond, tid, n]);
    if spec.require_bounds_check {
        let p_size_a = id();
        let size_a = id();
        let p_size_b = id();
        let size_b = id();
        let p_size_o = id();
        let size_o = id();
        emit_inst(
            &mut words,
            OP_ACCESS_CHAIN,
            &[t_ptr_push_u64, p_size_a, v_push, c_u32_1],
        );
        emit_inst(&mut words, OP_LOAD, &[t_u64, size_a, p_size_a]);
        emit_inst(
            &mut words,
            OP_ACCESS_CHAIN,
            &[t_ptr_push_u64, p_size_b, v_push, c_u32_3],
        );
        emit_inst(&mut words, OP_LOAD, &[t_u64, size_b, p_size_b]);
        emit_inst(
            &mut words,
            OP_ACCESS_CHAIN,
            &[t_ptr_push_u64, p_size_o, v_push, c_u32_5],
        );
        emit_inst(&mut words, OP_LOAD, &[t_u64, size_o, p_size_o]);

        let ok_a = id();
        let ok_b = id();
        let ok_o = id();
        let c1 = id();
        let c2 = id();
        let c3 = id();
        emit_inst(
            &mut words,
            OP_U_LESS_THAN_EQUAL,
            &[t_bool, ok_a, end_off, size_a],
        );
        emit_inst(
            &mut words,
            OP_U_LESS_THAN_EQUAL,
            &[t_bool, ok_b, end_off, size_b],
        );
        emit_inst(
            &mut words,
            OP_U_LESS_THAN_EQUAL,
            &[t_bool, ok_o, end_off, size_o],
        );
        emit_inst(&mut words, OP_LOGICAL_AND, &[t_bool, c1, cond, ok_a]);
        emit_inst(&mut words, OP_LOGICAL_AND, &[t_bool, c2, c1, ok_b]);
        emit_inst(&mut words, OP_LOGICAL_AND, &[t_bool, c3, c2, ok_o]);
        cond = c3;
    }

    emit_inst(&mut words, OP_SELECTION_MERGE, &[lbl_merge, 0]);
    emit_inst(
        &mut words,
        OP_BRANCH_CONDITIONAL,
        &[cond, lbl_then, lbl_merge],
    );

    emit_inst(&mut words, OP_LABEL, &[lbl_then]);
    let p_base_a = id();
    let base_a = id();
    let p_base_b = id();
    let base_b = id();
    let p_base_o = id();
    let base_o = id();
    emit_inst(
        &mut words,
        OP_ACCESS_CHAIN,
        &[t_ptr_push_u64, p_base_a, v_push, c_u32_0],
    );
    emit_inst(&mut words, OP_LOAD, &[t_u64, base_a, p_base_a]);
    emit_inst(
        &mut words,
        OP_ACCESS_CHAIN,
        &[t_ptr_push_u64, p_base_b, v_push, c_u32_2],
    );
    emit_inst(&mut words, OP_LOAD, &[t_u64, base_b, p_base_b]);
    emit_inst(
        &mut words,
        OP_ACCESS_CHAIN,
        &[t_ptr_push_u64, p_base_o, v_push, c_u32_4],
    );
    emit_inst(&mut words, OP_LOAD, &[t_u64, base_o, p_base_o]);

    let addr_a = id();
    let addr_b = id();
    let addr_o = id();
    emit_inst(&mut words, OP_I_ADD, &[t_u64, addr_a, base_a, byte_off]);
    emit_inst(&mut words, OP_I_ADD, &[t_u64, addr_b, base_b, byte_off]);
    emit_inst(&mut words, OP_I_ADD, &[t_u64, addr_o, base_o, byte_off]);

    let ptr_a = id();
    let ptr_b = id();
    let ptr_o = id();
    emit_inst(
        &mut words,
        OP_CONVERT_U_TO_PTR,
        &[t_ptr_psb_f32, ptr_a, addr_a],
    );
    emit_inst(
        &mut words,
        OP_CONVERT_U_TO_PTR,
        &[t_ptr_psb_f32, ptr_b, addr_b],
    );
    emit_inst(
        &mut words,
        OP_CONVERT_U_TO_PTR,
        &[t_ptr_psb_f32, ptr_o, addr_o],
    );

    let val_a = id();
    let val_b = id();
    let sum = id();
    emit_inst(
        &mut words,
        OP_LOAD,
        &[t_f32, val_a, ptr_a, MEM_ACCESS_ALIGNED, 4],
    );
    emit_inst(
        &mut words,
        OP_LOAD,
        &[t_f32, val_b, ptr_b, MEM_ACCESS_ALIGNED, 4],
    );
    emit_inst(&mut words, OP_F_ADD, &[t_f32, sum, val_a, val_b]);
    emit_inst(&mut words, OP_STORE, &[ptr_o, sum, MEM_ACCESS_ALIGNED, 4]);
    emit_inst(&mut words, OP_BRANCH, &[lbl_merge]);

    emit_inst(&mut words, OP_LABEL, &[lbl_merge]);
    emit_inst(&mut words, OP_RETURN, &[]);
    emit_inst(&mut words, OP_FUNCTION_END, &[]);

    words[3] = next_id;
    validate_spirv_words(&words)?;
    validate_structured_cfg(&words)?;
    Ok(words)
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

/// Compiles a named kernel entry from `module` into a SPIR-V 1.5 compute shader
/// using default conservative capabilities (no subgroup or cooperative-matrix extensions).
pub fn compile_entry(
    module: &PtxModule,
    entry_name: &str,
    opts: CompileOptions,
) -> Result<CompiledKernel, SpirvError> {
    compile_entry_with_caps(module, entry_name, opts, CompileCapabilities::default())
}

/// Compiles a named kernel entry using caller-negotiated [`CompileCapabilities`].
pub fn compile_entry_with_caps(
    module: &PtxModule,
    entry_name: &str,
    opts: CompileOptions,
    caps: CompileCapabilities,
) -> Result<CompiledKernel, SpirvError> {
    Ok(compile_entry_detailed(module, entry_name, opts, caps)?.kernel)
}

/// Compiles a named kernel entry and returns capability/lowering telemetry.
pub fn compile_entry_detailed(
    module: &PtxModule,
    entry_name: &str,
    opts: CompileOptions,
    caps: CompileCapabilities,
) -> Result<CompiledKernelDetails, SpirvError> {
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
    if prov.push_constant_size > MAX_PUSH_CONSTANT_BYTES {
        return Err(SpirvError::PushConstantOverflow(prov.push_constant_size));
    }

    let raw_shared = entry
        .static_shared_bytes
        .checked_add(opts.dynamic_shared_bytes)
        .ok_or_else(|| SpirvError::InvalidSpirv("shared memory overflow".to_owned()))?;
    let shared_memory_bytes = (raw_shared.saturating_add(3)) & !3;

    let mut builder = SpirvBuilder::new(entry, local_size, prov, shared_memory_bytes, caps);
    let kernel = builder.compile()?;
    validate_spirv_words(&kernel.spirv_words)?;
    validate_structured_cfg(&kernel.spirv_words)?;
    let max_cfg_depth =
        validate_structured_cfg_depth(&kernel.spirv_words, MAX_STRUCTURED_CFG_DEPTH)?;
    let spirv_version = kernel
        .spirv_words
        .get(1)
        .copied()
        .unwrap_or(SPIRV_VERSION_1_5);
    Ok(CompiledKernelDetails {
        kernel,
        uses_subgroup_shuffle: builder.uses_subgroup_shuffle,
        uses_subgroup_shuffle_relative: builder.uses_subgroup_shuffle_relative,
        uses_atomics: builder.uses_atomics,
        coop_matrix_lowering: builder.coop_matrix_lowering,
        uniform_barriers: builder.uniform_barriers,
        spirv_version,
        uses_bda: caps.buffer_device_address,
        uses_subgroup_ballot: builder.uses_subgroup_ballot,
        uses_subgroup_arithmetic: builder.uses_subgroup_arithmetic,
        max_cfg_depth,
    })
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
    caps: CompileCapabilities,
    uses_barriers: bool,
    uniform_barriers: bool,
    uses_glsl: bool,
    uses_f16: bool,
    uses_atomics: bool,
    uses_subgroup_shuffle: bool,
    uses_subgroup_shuffle_relative: bool,
    uses_subgroup_vote: bool,
    uses_subgroup_ballot: bool,
    uses_subgroup_arithmetic: bool,
    coop_matrix_lowering: Option<CoOpMatrixLowering>,

    // Pre-allocated type IDs.
    t_void: u32,
    t_bool: u32,
    t_u32: u32,
    t_i32: u32,
    t_f32: u32,
    t_v2f32: u32,
    t_v3u32: u32,
    t_v4u32: u32,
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
        prov: ProvenanceResult,
        shared_memory_bytes: u32,
        caps: CompileCapabilities,
    ) -> Self {
        let mut s = Self {
            entry,
            local_size,
            params: prov.param_bindings,
            reg_binding: prov.reg_binding,
            storage_binding_count: prov.storage_binding_count,
            push_constant_size: prov.push_constant_size,
            shared_memory_bytes,
            next_id: 1,
            caps,
            uses_barriers: false,
            uniform_barriers: true,
            uses_glsl: false,
            uses_f16: false,
            uses_atomics: false,
            uses_subgroup_shuffle: false,
            uses_subgroup_shuffle_relative: false,
            uses_subgroup_vote: false,
            uses_subgroup_ballot: false,
            uses_subgroup_arithmetic: false,
            coop_matrix_lowering: None,
            t_void: 0,
            t_bool: 0,
            t_u32: 0,
            t_i32: 0,
            t_f32: 0,
            t_v2f32: 0,
            t_v3u32: 0,
            t_v4u32: 0,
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
        s.t_v2f32 = s.fresh_id();
        s.t_v3u32 = s.fresh_id();
        s.t_v4u32 = s.fresh_id();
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

        // Assemble full SPIR-V 1.5/1.6 module in Section 2.4 Logical Layout order.
        let mut words = Vec::with_capacity(256 + self.fn_body.len());
        let spv_version = if self.caps.emit_spirv_1_6 {
            SPIRV_VERSION_1_6
        } else {
            SPIRV_VERSION_1_5
        };
        words.extend_from_slice(&[
            SPIRV_MAGIC,
            spv_version,
            SPIRV_GENERATOR_ELYSIA,
            0, // bound patched at end
            0,
        ]);

        // 1. Capabilities
        emit_inst(&mut words, OP_CAPABILITY, &[CAP_SHADER]);
        if self.uses_subgroup_vote {
            emit_inst(&mut words, OP_CAPABILITY, &[CAP_GROUP_NON_UNIFORM_VOTE]);
        }
        if self.uses_subgroup_ballot {
            emit_inst(&mut words, OP_CAPABILITY, &[CAP_GROUP_NON_UNIFORM_BALLOT]);
        }
        if self.uses_subgroup_arithmetic {
            emit_inst(
                &mut words,
                OP_CAPABILITY,
                &[CAP_GROUP_NON_UNIFORM_ARITHMETIC],
            );
        }
        if self.uses_subgroup_shuffle {
            emit_inst(&mut words, OP_CAPABILITY, &[CAP_GROUP_NON_UNIFORM_SHUFFLE]);
        }
        if self.uses_subgroup_shuffle_relative {
            emit_inst(
                &mut words,
                OP_CAPABILITY,
                &[CAP_GROUP_NON_UNIFORM_SHUFFLE_RELATIVE],
            );
        }
        if matches!(
            self.coop_matrix_lowering,
            Some(CoOpMatrixLowering::CooperativeMatrixKhr)
        ) {
            emit_inst(&mut words, OP_CAPABILITY, &[CAP_COOPERATIVE_MATRIX_KHR]);
            let mut ext_ops = Vec::new();
            push_spv_string(&mut ext_ops, "SPV_KHR_cooperative_matrix");
            emit_inst(&mut words, OP_EXTENSION, &ext_ops);
        }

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
        if self.uses_f16 {
            emit_inst(&mut words, OP_TYPE_VECTOR, &[self.t_v2f32, self.t_f32, 2]);
        }
        emit_inst(&mut words, OP_TYPE_VECTOR, &[self.t_v3u32, self.t_u32, 3]);
        if self.uses_subgroup_ballot {
            emit_inst(&mut words, OP_TYPE_VECTOR, &[self.t_v4u32, self.t_u32, 4]);
        }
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
                    if opcode == "bar" || opcode == "barrier" {
                        self.uniform_barriers = false;
                        return Err(SpirvError::Unsupported(
                            "non-uniform predicated bar.sync is forbidden".to_owned(),
                        ));
                    }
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

    fn emit_f16_to_f32(&mut self, half_bits_u32: u32) -> u32 {
        self.uses_glsl = true;
        self.uses_f16 = true;
        let vec2_id = self.fresh_id();
        emit_inst(
            &mut self.fn_body,
            OP_EXT_INST,
            &[
                self.t_v2f32,
                vec2_id,
                self.glsl_ext_id,
                GLSL_UNPACK_HALF_2X16,
                half_bits_u32,
            ],
        );
        let f_id = self.fresh_id();
        emit_inst(
            &mut self.fn_body,
            OP_COMPOSITE_EXTRACT,
            &[self.t_f32, f_id, vec2_id, 0],
        );
        f_id
    }

    fn emit_f32_to_f16(&mut self, val_f32: u32) -> u32 {
        self.uses_glsl = true;
        self.uses_f16 = true;
        let zero_f = self.const_f32(0.0);
        let vec2_id = self.fresh_id();
        emit_inst(
            &mut self.fn_body,
            OP_COMPOSITE_CONSTRUCT,
            &[self.t_v2f32, vec2_id, val_f32, zero_f],
        );
        let packed = self.fresh_id();
        emit_inst(
            &mut self.fn_body,
            OP_EXT_INST,
            &[
                self.t_u32,
                packed,
                self.glsl_ext_id,
                GLSL_PACK_HALF_2X16,
                vec2_id,
            ],
        );
        let mask = self.const_u32(0xFFFF);
        let low16 = self.fresh_id();
        emit_inst(
            &mut self.fn_body,
            OP_BITWISE_AND,
            &[self.t_u32, low16, packed, mask],
        );
        low16
    }

    fn emit_bf16_to_f32(&mut self, bf16_bits_u32: u32) -> u32 {
        let sh16 = self.const_u32(16);
        let widened = self.fresh_id();
        emit_inst(
            &mut self.fn_body,
            OP_SHIFT_LEFT_LOGICAL,
            &[self.t_u32, widened, bf16_bits_u32, sh16],
        );
        let f_id = self.fresh_id();
        emit_inst(&mut self.fn_body, OP_BITCAST, &[self.t_f32, f_id, widened]);
        f_id
    }

    fn emit_f32_to_bf16(&mut self, val_f32: u32) -> u32 {
        let bits = self.fresh_id();
        emit_inst(&mut self.fn_body, OP_BITCAST, &[self.t_u32, bits, val_f32]);
        let sh16 = self.const_u32(16);
        let c1 = self.const_u32(1);
        let c_bias_base = self.const_u32(0x7FFF);
        let c_qnan = self.const_u32(u32::from(crate::ptx::BF16_CANONICAL_QNAN));
        let shifted = self.fresh_id();
        emit_inst(
            &mut self.fn_body,
            OP_SHIFT_RIGHT_LOGICAL,
            &[self.t_u32, shifted, bits, sh16],
        );
        let lsb = self.fresh_id();
        emit_inst(
            &mut self.fn_body,
            OP_BITWISE_AND,
            &[self.t_u32, lsb, shifted, c1],
        );
        let bias = self.fresh_id();
        emit_inst(
            &mut self.fn_body,
            OP_I_ADD,
            &[self.t_u32, bias, lsb, c_bias_base],
        );
        let rounded = self.fresh_id();
        emit_inst(
            &mut self.fn_body,
            OP_I_ADD,
            &[self.t_u32, rounded, bits, bias],
        );
        let out_bits = self.fresh_id();
        emit_inst(
            &mut self.fn_body,
            OP_SHIFT_RIGHT_LOGICAL,
            &[self.t_u32, out_bits, rounded, sh16],
        );
        let is_ordered = self.fresh_id();
        emit_inst(
            &mut self.fn_body,
            OP_F_ORD_EQUAL,
            &[self.t_bool, is_ordered, val_f32, val_f32],
        );
        let res = self.fresh_id();
        emit_inst(
            &mut self.fn_body,
            OP_SELECT,
            &[self.t_u32, res, is_ordered, out_bits, c_qnan],
        );
        res
    }

    fn load_float_as_f32(&mut self, op: &Operand, ty: PtxType) -> Result<u32, SpirvError> {
        match ty {
            PtxType::F16 => {
                let raw = self.load_operand_u32(op)?;
                Ok(self.emit_f16_to_f32(raw))
            }
            PtxType::BF16 => {
                let raw = self.load_operand_u32(op)?;
                Ok(self.emit_bf16_to_f32(raw))
            }
            _ => self.load_operand_f32(op),
        }
    }

    fn store_f32_as_float(
        &mut self,
        dst: &Operand,
        val_f32: u32,
        ty: PtxType,
    ) -> Result<(), SpirvError> {
        match ty {
            PtxType::F16 => {
                let packed = self.emit_f32_to_f16(val_f32);
                self.store_reg_u32(dst, packed)
            }
            PtxType::BF16 => {
                let packed = self.emit_f32_to_bf16(val_f32);
                self.store_reg_u32(dst, packed)
            }
            _ => self.store_reg_f32(dst, val_f32),
        }
    }

    fn emit_glsl_unary(
        &mut self,
        glsl_op: u32,
        ty: PtxType,
        ops: &[Operand],
    ) -> Result<(), SpirvError> {
        if ops.len() < 2 {
            return Err(SpirvError::Unsupported(
                "unary math needs 2 operands".to_owned(),
            ));
        }
        self.uses_glsl = true;
        let a = self.load_float_as_f32(&ops[1], ty)?;
        let res = self.fresh_id();
        emit_inst(
            &mut self.fn_body,
            OP_EXT_INST,
            &[self.t_f32, res, self.glsl_ext_id, glsl_op, a],
        );
        self.store_f32_as_float(&ops[0], res, ty)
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
                if ty == PtxType::Pred {
                    let v = self.load_operand_bool(&ops[1])?;
                    self.store_reg_bool(&ops[0], v)?;
                } else if is_float {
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
            "add" => self.emit_binop_ty(ty, OP_F_ADD, OP_I_ADD, ops)?,
            "sub" => self.emit_binop_ty(ty, OP_F_SUB, OP_I_SUB, ops)?,
            "mul" => self.emit_binop_ty(ty, OP_F_MUL, OP_I_MUL, ops)?,
            "div" => {
                let iop = if is_signed { OP_S_DIV } else { OP_U_DIV };
                self.emit_binop_ty(ty, OP_F_DIV, iop, ops)?;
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
                    let a = self.load_float_as_f32(&ops[1], ty)?;
                    let res = self.fresh_id();
                    emit_inst(&mut self.fn_body, OP_F_NEGATE, &[self.t_f32, res, a]);
                    self.store_f32_as_float(&ops[0], res, ty)?;
                } else {
                    let a = self.load_operand_u32(&ops[1])?;
                    let res = self.fresh_id();
                    emit_inst(&mut self.fn_body, OP_S_NEGATE, &[self.t_u32, res, a]);
                    self.store_reg_u32(&ops[0], res)?;
                }
            }
            "sqrt" => self.emit_glsl_unary(GLSL_SQRT, ty, ops)?,
            "rsqrt" => self.emit_glsl_unary(GLSL_INVERSE_SQRT, ty, ops)?,
            "ex2" => self.emit_glsl_unary(GLSL_EXP2, ty, ops)?,
            "lg2" => self.emit_glsl_unary(GLSL_LOG2, ty, ops)?,
            "sin" => self.emit_glsl_unary(GLSL_SIN, ty, ops)?,
            "cos" => self.emit_glsl_unary(GLSL_COS, ty, ops)?,
            "abs" => {
                self.uses_glsl = true;
                if is_float {
                    let a = self.load_float_as_f32(&ops[1], ty)?;
                    let res = self.fresh_id();
                    emit_inst(
                        &mut self.fn_body,
                        OP_EXT_INST,
                        &[self.t_f32, res, self.glsl_ext_id, GLSL_FABS, a],
                    );
                    self.store_f32_as_float(&ops[0], res, ty)?;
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
                self.emit_glsl_binop_ty(ty, glsl, ops)?;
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
                self.emit_glsl_binop_ty(ty, glsl, ops)?;
            }
            "mad" | "fma" => {
                if ops.len() < 4 {
                    return Err(SpirvError::Unsupported(format!(
                        "{opcode} needs 4 operands"
                    )));
                }
                if is_float {
                    self.uses_glsl = true;
                    let a = self.load_float_as_f32(&ops[1], ty)?;
                    let b = self.load_float_as_f32(&ops[2], ty)?;
                    let c = self.load_float_as_f32(&ops[3], ty)?;
                    let res = self.fresh_id();
                    emit_inst(
                        &mut self.fn_body,
                        OP_EXT_INST,
                        &[self.t_f32, res, self.glsl_ext_id, GLSL_FMA, a, b, c],
                    );
                    self.store_f32_as_float(&ops[0], res, ty)?;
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
                        self.store_f32_as_float(&ops[0], res, dst_ty)?;
                    }
                    (false, true) => {
                        let a = self.load_float_as_f32(&ops[1], src_ty)?;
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
                        let a = self.load_float_as_f32(&ops[1], src_ty)?;
                        self.store_f32_as_float(&ops[0], a, dst_ty)?;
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
                // atom.{global,shared}.<op>.<type> %dst, [%addr], %val
                if ops.len() < 3 {
                    return Err(SpirvError::Unsupported("atom needs 3 operands".to_owned()));
                }
                self.uses_atomics = true;
                let space = mods.first().map(String::as_str).unwrap_or("global");
                let atom_op = mods.get(1).map(String::as_str).unwrap_or("add");
                let Operand::Mem {
                    base,
                    index_reg,
                    offset,
                } = &ops[1]
                else {
                    return Err(SpirvError::Unsupported(
                        "atom expects mem operand".to_owned(),
                    ));
                };
                let (ptr, scope_val) = match space {
                    "global" => (self.global_word_ptr(base, *offset)?, SCOPE_DEVICE),
                    "shared" => (
                        self.shared_word_ptr(base, index_reg.as_deref(), *offset)?,
                        SCOPE_WORKGROUP,
                    ),
                    other => return Err(SpirvError::Unsupported(format!("atom.{other}"))),
                };
                let scope = self.const_u32(scope_val);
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
            "shfl" => {
                // shfl.sync.{idx,bfly,down,up}.b32 %dst, %val, %lane_or_mask, %clamp, %membermask
                if !self.caps.subgroup_shuffle {
                    return Err(SpirvError::Unsupported(
                        "shfl.sync requires CompileCapabilities::subgroup_shuffle".to_owned(),
                    ));
                }
                if ops.len() < 3 {
                    return Err(SpirvError::Unsupported(
                        "shfl needs at least 3 operands".to_owned(),
                    ));
                }
                let mode = mods
                    .iter()
                    .find(|m| matches!(m.as_str(), "idx" | "bfly" | "down" | "up"))
                    .map(String::as_str)
                    .ok_or_else(|| {
                        SpirvError::Unsupported("shfl missing mode (idx/bfly/down/up)".to_owned())
                    })?;
                let spv_op = match mode {
                    "idx" => {
                        self.uses_subgroup_shuffle = true;
                        OP_GROUP_NON_UNIFORM_SHUFFLE
                    }
                    "bfly" => {
                        self.uses_subgroup_shuffle = true;
                        OP_GROUP_NON_UNIFORM_SHUFFLE_XOR
                    }
                    "up" => {
                        self.uses_subgroup_shuffle_relative = true;
                        OP_GROUP_NON_UNIFORM_SHUFFLE_UP
                    }
                    "down" => {
                        self.uses_subgroup_shuffle_relative = true;
                        OP_GROUP_NON_UNIFORM_SHUFFLE_DOWN
                    }
                    _ => unreachable!(),
                };
                let val = self.load_operand_u32(&ops[1])?;
                let selector = self.load_operand_u32(&ops[2])?;
                let scope = self.const_u32(SCOPE_SUBGROUP);
                let res = self.fresh_id();
                emit_inst(
                    &mut self.fn_body,
                    spv_op,
                    &[self.t_u32, res, scope, val, selector],
                );
                self.store_reg_u32(&ops[0], res)?;
            }
            "vote" => {
                // vote.sync.{all,any,uni,ballot}.{pred,b32} %dst, %pred, %membermask
                if !self.caps.subgroup_ballot {
                    return Err(SpirvError::Unsupported(
                        "vote.sync requires CompileCapabilities::subgroup_ballot".to_owned(),
                    ));
                }
                if ops.len() < 2 {
                    return Err(SpirvError::Unsupported(
                        "vote needs at least 2 operands".to_owned(),
                    ));
                }
                let mode = mods
                    .iter()
                    .find(|m| matches!(m.as_str(), "all" | "any" | "uni" | "ballot"))
                    .map(String::as_str)
                    .ok_or_else(|| {
                        SpirvError::Unsupported("vote missing mode (all/any/uni/ballot)".to_owned())
                    })?;
                let pred_id = self.load_operand_bool(&ops[1])?;
                let scope = self.const_u32(SCOPE_SUBGROUP);
                if mode == "ballot" {
                    self.uses_subgroup_ballot = true;
                    let vec_res = self.fresh_id();
                    emit_inst(
                        &mut self.fn_body,
                        OP_GROUP_NON_UNIFORM_BALLOT,
                        &[self.t_v4u32, vec_res, scope, pred_id],
                    );
                    let word0 = self.fresh_id();
                    emit_inst(
                        &mut self.fn_body,
                        OP_COMPOSITE_EXTRACT,
                        &[self.t_u32, word0, vec_res, 0],
                    );
                    self.store_reg_u32(&ops[0], word0)?;
                } else {
                    self.uses_subgroup_vote = true;
                    let spv_op = match mode {
                        "all" => OP_GROUP_NON_UNIFORM_ALL,
                        "any" => OP_GROUP_NON_UNIFORM_ANY,
                        "uni" => OP_GROUP_NON_UNIFORM_ALL_EQUAL,
                        _ => unreachable!(),
                    };
                    let res = self.fresh_id();
                    emit_inst(
                        &mut self.fn_body,
                        spv_op,
                        &[self.t_bool, res, scope, pred_id],
                    );
                    self.store_reg_bool(&ops[0], res)?;
                }
            }
            "redux" => {
                // redux.sync.{add,min,max,and,or,xor}.{s32,u32,b32,f32} %dst, %src, %membermask
                if !self.caps.subgroup_arithmetic {
                    return Err(SpirvError::Unsupported(
                        "redux.sync requires CompileCapabilities::subgroup_arithmetic".to_owned(),
                    ));
                }
                if ops.len() < 2 {
                    return Err(SpirvError::Unsupported(
                        "redux needs at least 2 operands".to_owned(),
                    ));
                }
                let red_op = mods
                    .iter()
                    .find(|m| matches!(m.as_str(), "add" | "min" | "max" | "and" | "or" | "xor"))
                    .map(String::as_str)
                    .ok_or_else(|| {
                        SpirvError::Unsupported(
                            "redux missing op (add/min/max/and/or/xor)".to_owned(),
                        )
                    })?;
                let is_signed = mods.iter().any(|m| m == "s32");
                let is_f32 = mods.iter().any(|m| m == "f32");
                self.uses_subgroup_arithmetic = true;
                let scope = self.const_u32(SCOPE_SUBGROUP);
                if is_f32 {
                    let spv_op = match red_op {
                        "add" => OP_GROUP_NON_UNIFORM_F_ADD,
                        "min" => OP_GROUP_NON_UNIFORM_F_MIN,
                        "max" => OP_GROUP_NON_UNIFORM_F_MAX,
                        _ => return Err(SpirvError::Unsupported(format!("redux.{red_op}.f32"))),
                    };
                    let src = self.load_operand_f32(&ops[1])?;
                    let res = self.fresh_id();
                    emit_inst(
                        &mut self.fn_body,
                        spv_op,
                        &[self.t_f32, res, scope, GROUP_OP_REDUCE, src],
                    );
                    self.store_reg_f32(&ops[0], res)?;
                } else {
                    let spv_op = match (red_op, is_signed) {
                        ("add", _) => OP_GROUP_NON_UNIFORM_I_ADD,
                        ("min", true) => OP_GROUP_NON_UNIFORM_S_MIN,
                        ("min", false) => OP_GROUP_NON_UNIFORM_U_MIN,
                        ("max", true) => OP_GROUP_NON_UNIFORM_S_MAX,
                        ("max", false) => OP_GROUP_NON_UNIFORM_U_MAX,
                        ("and", _) => OP_GROUP_NON_UNIFORM_BITWISE_AND,
                        ("or", _) => OP_GROUP_NON_UNIFORM_BITWISE_OR,
                        ("xor", _) => OP_GROUP_NON_UNIFORM_BITWISE_XOR,
                        _ => return Err(SpirvError::Unsupported(format!("redux.{red_op}"))),
                    };
                    let src = self.load_operand_u32(&ops[1])?;
                    let res = self.fresh_id();
                    emit_inst(
                        &mut self.fn_body,
                        spv_op,
                        &[self.t_u32, res, scope, GROUP_OP_REDUCE, src],
                    );
                    self.store_reg_u32(&ops[0], res)?;
                }
            }
            "mma" | "wmma" | "cutile" => {
                // Cooperative-matrix lowering hook:
                // selects VK_KHR_cooperative_matrix capability when negotiated
                // and tile shape is valid, otherwise uses portable scalar/shared
                // FMA accumulation fallback.
                if ops.len() < 4 {
                    return Err(SpirvError::Unsupported(format!(
                        "{opcode} needs 4 operands (d, a, b, c)"
                    )));
                }
                let elem = mods
                    .iter()
                    .find_map(|m| match m.as_str() {
                        "f16" => Some(PtxType::F16),
                        "bf16" => Some(PtxType::BF16),
                        "f32" => Some(PtxType::F32),
                        _ => None,
                    })
                    .unwrap_or(PtxType::F16);
                let (m, n, k) = if mods.iter().any(|x| x == "m16n16k16") {
                    (16, 16, 16)
                } else if mods.iter().any(|x| x == "m8n16k16") {
                    (8, 16, 16)
                } else if mods.iter().any(|x| x == "m8n8k4") {
                    (8, 8, 4)
                } else {
                    (16, 8, 16)
                };
                let spec = CoOpMatrixTileSpec { m, n, k, elem };
                let lowering = select_mma_lowering(spec, self.caps.cooperative_matrix_khr);
                self.coop_matrix_lowering = Some(lowering);

                // Emit valid scalar-equivalent FMA accumulation so SPIR-V 1.5
                // remains executable across Lavapipe and all compute backends
                // until OpTypeCooperativeMatrixKHR typed descriptors land.
                self.uses_glsl = true;
                let a = self.load_float_as_f32(&ops[1], elem)?;
                let b = self.load_float_as_f32(&ops[2], elem)?;
                let c = self.load_operand_f32(&ops[3])?;
                let res = self.fresh_id();
                emit_inst(
                    &mut self.fn_body,
                    OP_EXT_INST,
                    &[self.t_f32, res, self.glsl_ext_id, GLSL_FMA, a, b, c],
                );
                self.store_reg_f32(&ops[0], res)?;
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

    fn emit_binop_ty(
        &mut self,
        ty: PtxType,
        fop: u16,
        iop: u16,
        ops: &[Operand],
    ) -> Result<(), SpirvError> {
        if ops.len() < 3 {
            return Err(SpirvError::Unsupported("binop needs 3 operands".to_owned()));
        }
        if ty.is_float() {
            let a = self.load_float_as_f32(&ops[1], ty)?;
            let b = self.load_float_as_f32(&ops[2], ty)?;
            let res = self.fresh_id();
            emit_inst(&mut self.fn_body, fop, &[self.t_f32, res, a, b]);
            self.store_f32_as_float(&ops[0], res, ty)?;
        } else {
            let a = self.load_operand_u32(&ops[1])?;
            let b = self.load_operand_u32(&ops[2])?;
            let res = self.fresh_id();
            emit_inst(&mut self.fn_body, iop, &[self.t_u32, res, a, b]);
            self.store_reg_u32(&ops[0], res)?;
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
        let ty = if is_float { PtxType::F32 } else { PtxType::U32 };
        self.emit_binop_ty(ty, fop, iop, ops)
    }

    fn emit_glsl_binop_ty(
        &mut self,
        ty: PtxType,
        glsl_op: u32,
        ops: &[Operand],
    ) -> Result<(), SpirvError> {
        if ops.len() < 3 {
            return Err(SpirvError::Unsupported(
                "glsl binop needs 3 operands".to_owned(),
            ));
        }
        if ty.is_float() {
            let a = self.load_float_as_f32(&ops[1], ty)?;
            let b = self.load_float_as_f32(&ops[2], ty)?;
            let res = self.fresh_id();
            emit_inst(
                &mut self.fn_body,
                OP_EXT_INST,
                &[self.t_f32, res, self.glsl_ext_id, glsl_op, a, b],
            );
            self.store_f32_as_float(&ops[0], res, ty)?;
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

    fn collect_opcodes(words: &[u32]) -> Vec<u16> {
        let mut ops = Vec::new();
        let mut idx = 5usize;
        while idx < words.len() {
            let wc = (words[idx] >> 16) as usize;
            assert!(wc >= 1 && idx + wc <= words.len());
            ops.push((words[idx] & 0xFFFF) as u16);
            idx += wc;
        }
        ops
    }

    #[test]
    fn glsl_extended_math_fp16_bf16_and_shared_atomics() {
        let ptx = r#"
.version 8.0
.target sm_89
.address_size 64
.visible .entry math_fp16_bf16_atom(
    .param .u64 out_ptr,
    .param .f32 x
) {
    .shared .align 4 .u32 s_acc[4];
    .reg .f32 %f<10>;
    .reg .b16 %h<4>;
    .reg .b32 %r<6>;
    .reg .u64 %rd<2>;
    ld.param.u64 %rd0, [out_ptr];
    ld.param.f32 %f0, [x];
    sqrt.approx.f32 %f1, %f0;
    rsqrt.approx.f32 %f2, %f1;
    ex2.approx.f32 %f3, %f2;
    lg2.approx.f32 %f4, %f3;
    sin.approx.f32 %f5, %f4;
    cos.approx.f32 %f6, %f5;
    cvt.rn.f16.f32 %h0, %f6;
    cvt.f32.f16 %f7, %h0;
    cvt.rn.bf16.f32 %h1, %f7;
    cvt.f32.bf16 %f8, %h1;
    fma.rn.f16 %h2, %h0, %h0, %h0;
    cvt.f32.f16 %f9, %h2;
    mov.u32 %r0, 1;
    atom.shared.add.u32 %r1, [s_acc], %r0;
    atom.shared.add.s32 %r2, [s_acc+4], %r1;
    atom.shared.add.f32 %f9, [s_acc+8], %f9;
    atom.global.add.f32 %f8, [%rd0], %f9;
    st.global.f32 [%rd0], %f8;
    ret;
}
"#;
        let module = parse_ptx(ptx).expect("parse math_fp16_bf16_atom");
        let details = compile_entry_detailed(
            &module,
            "math_fp16_bf16_atom",
            CompileOptions::default(),
            CompileCapabilities::default(),
        )
        .expect("compile math_fp16_bf16_atom");
        assert!(details.uses_atomics);
        assert!(details.uniform_barriers);
        assert!(details.kernel.uses_shared_memory);
        assert!(validate_structured_cfg(&details.kernel.spirv_words).is_ok());

        let ops = collect_opcodes(&details.kernel.spirv_words);
        assert!(ops.contains(&OP_EXT_INST));
        assert!(ops.contains(&OP_COMPOSITE_CONSTRUCT));
        assert!(ops.contains(&OP_COMPOSITE_EXTRACT));
        assert!(ops.contains(&OP_ATOMIC_I_ADD));
        assert!(ops.contains(&OP_ATOMIC_COMPARE_EXCHANGE));
        assert!(ops.contains(&OP_LOOP_MERGE));
    }

    #[test]
    fn warp_shuffle_capability_gate_and_mma_lowering_hook() {
        let shfl_ptx = r#"
.version 8.0
.target sm_89
.address_size 64
.visible .entry shfl_kernel(.param .u64 out_ptr, .param .u32 v) {
    .reg .b32 %r<6>;
    .reg .u64 %rd<2>;
    ld.param.u64 %rd0, [out_ptr];
    ld.param.u32 %r0, [v];
    shfl.sync.idx.b32 %r1, %r0, 0, 31, 0xffffffff;
    shfl.sync.bfly.b32 %r2, %r1, 1, 31, 0xffffffff;
    shfl.sync.up.b32 %r3, %r2, 1, 0, 0xffffffff;
    shfl.sync.down.b32 %r4, %r3, 1, 31, 0xffffffff;
    st.global.u32 [%rd0], %r4;
    ret;
}
"#;
        let shfl_mod = parse_ptx(shfl_ptx).expect("parse shfl_kernel");
        // Fail closed when subgroup shuffle capability is not enabled.
        assert!(compile_entry(&shfl_mod, "shfl_kernel", CompileOptions::default()).is_err());

        let caps = CompileCapabilities {
            subgroup_shuffle: true,
            cooperative_matrix_khr: false,
            ..CompileCapabilities::default()
        };
        let det = compile_entry_detailed(&shfl_mod, "shfl_kernel", CompileOptions::default(), caps)
            .expect("compile shfl_kernel with caps");
        assert!(det.uses_subgroup_shuffle);
        assert!(det.uses_subgroup_shuffle_relative);
        let ops = collect_opcodes(&det.kernel.spirv_words);
        assert!(ops.contains(&OP_GROUP_NON_UNIFORM_SHUFFLE));
        assert!(ops.contains(&OP_GROUP_NON_UNIFORM_SHUFFLE_XOR));
        assert!(ops.contains(&OP_GROUP_NON_UNIFORM_SHUFFLE_UP));
        assert!(ops.contains(&OP_GROUP_NON_UNIFORM_SHUFFLE_DOWN));

        let mma_ptx = r#"
.version 8.0
.target sm_89
.address_size 64
.visible .entry mma_kernel(.param .u64 out_ptr, .param .f32 c_in) {
    .reg .b16 %h<2>;
    .reg .f32 %f<3>;
    .reg .u64 %rd<2>;
    ld.param.u64 %rd0, [out_ptr];
    ld.param.f32 %f0, [c_in];
    cvt.rn.f16.f32 %h0, %f0;
    mma.sync.aligned.m16n8k16.row.col.f32.f16.f16.f32 %f1, %h0, %h0, %f0;
    st.global.f32 [%rd0], %f1;
    ret;
}
"#;
        let mma_mod = parse_ptx(mma_ptx).expect("parse mma_kernel");
        let fb = compile_entry_detailed(
            &mma_mod,
            "mma_kernel",
            CompileOptions::default(),
            CompileCapabilities::default(),
        )
        .expect("compile mma fallback");
        assert_eq!(
            fb.coop_matrix_lowering,
            Some(CoOpMatrixLowering::ScalarSharedFallback)
        );
        assert!(!collect_opcodes(&fb.kernel.spirv_words).contains(&OP_EXTENSION));

        let hw = compile_entry_detailed(
            &mma_mod,
            "mma_kernel",
            CompileOptions::default(),
            CompileCapabilities {
                subgroup_shuffle: false,
                cooperative_matrix_khr: true,
                ..CompileCapabilities::default()
            },
        )
        .expect("compile mma khr hook");
        assert_eq!(
            hw.coop_matrix_lowering,
            Some(CoOpMatrixLowering::CooperativeMatrixKhr)
        );
        assert!(collect_opcodes(&hw.kernel.spirv_words).contains(&OP_EXTENSION));
    }

    #[test]
    fn structured_cfg_validator_and_non_uniform_barrier_rejections() {
        // Non-uniform predicated bar.sync must fail closed.
        let bad_bar = r#"
.version 8.0
.target sm_89
.address_size 64
.visible .entry bad_barrier() {
    .reg .pred %p<1>;
    setp.eq.u32 %p0, %tid.x, 0;
    @%p0 bar.sync 0;
    ret;
}
"#;
        let bad_mod = parse_ptx(bad_bar).expect("parse bad_barrier");
        assert!(compile_entry(&bad_mod, "bad_barrier", CompileOptions::default()).is_err());

        // Valid OpSelectionMerge followed immediately by OpBranchConditional.
        let mut good_sel = vec![
            SPIRV_MAGIC,
            SPIRV_VERSION_1_5,
            SPIRV_GENERATOR_ELYSIA,
            10,
            0,
        ];
        emit_inst(&mut good_sel, OP_FUNCTION, &[1, 2, 0, 3]);
        emit_inst(&mut good_sel, OP_LABEL, &[4]);
        emit_inst(&mut good_sel, OP_SELECTION_MERGE, &[6, 0]);
        emit_inst(&mut good_sel, OP_BRANCH_CONDITIONAL, &[7, 5, 6]);
        emit_inst(&mut good_sel, OP_LABEL, &[5]);
        emit_inst(&mut good_sel, OP_BRANCH, &[6]);
        emit_inst(&mut good_sel, OP_LABEL, &[6]);
        emit_inst(&mut good_sel, OP_RETURN, &[]);
        emit_inst(&mut good_sel, OP_FUNCTION_END, &[]);
        assert_eq!(validate_structured_cfg(&good_sel), Ok(()));

        // Negative: OpSelectionMerge not followed by conditional branch / switch.
        let mut bad_sel = vec![
            SPIRV_MAGIC,
            SPIRV_VERSION_1_5,
            SPIRV_GENERATOR_ELYSIA,
            10,
            0,
        ];
        emit_inst(&mut bad_sel, OP_FUNCTION, &[1, 2, 0, 3]);
        emit_inst(&mut bad_sel, OP_LABEL, &[4]);
        emit_inst(&mut bad_sel, OP_SELECTION_MERGE, &[6, 0]);
        emit_inst(&mut bad_sel, OP_BRANCH, &[6]);
        emit_inst(&mut bad_sel, OP_LABEL, &[6]);
        emit_inst(&mut bad_sel, OP_RETURN, &[]);
        emit_inst(&mut bad_sel, OP_FUNCTION_END, &[]);
        assert!(validate_structured_cfg(&bad_sel).is_err());

        // Negative: undefined merge target label.
        let mut undef_lbl = vec![
            SPIRV_MAGIC,
            SPIRV_VERSION_1_5,
            SPIRV_GENERATOR_ELYSIA,
            10,
            0,
        ];
        emit_inst(&mut undef_lbl, OP_FUNCTION, &[1, 2, 0, 3]);
        emit_inst(&mut undef_lbl, OP_LABEL, &[4]);
        emit_inst(&mut undef_lbl, OP_SELECTION_MERGE, &[9, 0]);
        emit_inst(&mut undef_lbl, OP_BRANCH_CONDITIONAL, &[7, 5, 9]);
        emit_inst(&mut undef_lbl, OP_LABEL, &[5]);
        emit_inst(&mut undef_lbl, OP_RETURN, &[]);
        emit_inst(&mut undef_lbl, OP_FUNCTION_END, &[]);
        assert!(validate_structured_cfg(&undef_lbl).is_err());
    }

    #[test]
    fn spirv16_bda_subgroup_vote_redux_and_cfg_depth() {
        let bda_words =
            emit_bda_vector_add_spirv16(BdaVectorAddSpec::default()).expect("emit BDA SPIR-V 1.6");
        assert_eq!(bda_words[0], SPIRV_MAGIC);
        assert_eq!(bda_words[1], SPIRV_VERSION_1_6);
        assert!(validate_structured_cfg(&bda_words).is_ok());
        assert_eq!(
            validate_structured_cfg_depth(&bda_words, MAX_STRUCTURED_CFG_DEPTH).expect("depth"),
            1
        );
        // Must reject artificially tiny depth cap.
        assert!(validate_structured_cfg_depth(&bda_words, 0).is_err());

        // Compile PTX using vote.sync + redux.sync + shfl.sync + wmma -> SPIR-V 1.6.
        let ptx = r#"
.version 8.0
.target sm_90
.visible .entry vk13_ops(.param .u64 out_ptr) {
    .reg .pred %p<3>;
    .reg .u32 %r<6>;
    .reg .u64 %rd<2>;
    .reg .f32 %f<4>;
    ld.param.u64 %rd0, [out_ptr];
    mov.pred %p0, 1;
    vote.sync.all.pred %p1, %p0, 0xffffffff;
    vote.sync.ballot.b32 %r0, %p1, 0xffffffff;
    mov.u32 %r1, 7;
    redux.sync.add.u32 %r2, %r1, 0xffffffff;
    redux.sync.max.s32 %r3, %r2, 0xffffffff;
    shfl.sync.bfly.b32 %r4, %r3, 1, 31, 0xffffffff;
    mov.f32 %f0, 1.0;
    mov.f32 %f1, 2.0;
    mov.f32 %f2, 3.0;
    wmma.mma.sync.aligned.m16n16k16.f32 %f3, %f0, %f1, %f2;
    st.global.u32 [%rd0], %r4;
    ret;
}
"#;
        let module = crate::ptx::parse_ptx(ptx).expect("parse vk13 ptx");
        let caps = CompileCapabilities {
            cooperative_matrix_khr: true,
            ..CompileCapabilities::vulkan_1_3_default()
        };
        let details = compile_entry_detailed(&module, "vk13_ops", CompileOptions::default(), caps)
            .expect("compile vk13_ops");
        assert_eq!(details.spirv_version, SPIRV_VERSION_1_6);
        assert!(details.uses_subgroup_ballot);
        assert!(details.uses_subgroup_arithmetic);
        assert!(details.uses_subgroup_shuffle);
        assert_eq!(
            details.coop_matrix_lowering,
            Some(CoOpMatrixLowering::CooperativeMatrixKhr)
        );
        // Fail closed when ballot/arithmetic caps are absent.
        assert!(
            compile_entry_detailed(
                &module,
                "vk13_ops",
                CompileOptions::default(),
                CompileCapabilities::default()
            )
            .is_err()
        );
    }

    #[test]
    fn spirv_val_vulkan_1_3_validates_spirv16_outputs() {
        let Some(spirv_val) = std::env::var_os("PATH").and_then(|paths| {
            std::env::split_paths(&paths)
                .map(|d| d.join("spirv-val"))
                .find(|p| p.is_file())
        }) else {
            eprintln!("spirv-val not on PATH; skipping external Vulkan 1.3 check");
            return;
        };

        let tmp_base = std::env::var_os("TMPDIR")
            .map(std::path::PathBuf::from)
            .unwrap_or_else(std::env::temp_dir);

        let validate = |name: &str, words: &[u32]| {
            let spv_path = tmp_base.join(format!("elysian_87b_{}_{name}.spv", std::process::id()));
            let mut bytes = Vec::with_capacity(words.len() * 4);
            for &w in words {
                bytes.extend_from_slice(&w.to_le_bytes());
            }
            std::fs::write(&spv_path, &bytes).expect("write spv");
            let out = std::process::Command::new(&spirv_val)
                .args(["--target-env", "vulkan1.3"])
                .arg(&spv_path)
                .output()
                .expect("run spirv-val");
            let _ = std::fs::remove_file(&spv_path);
            assert!(
                out.status.success(),
                "spirv-val --target-env vulkan1.3 failed for {name}: {}",
                String::from_utf8_lossy(&out.stderr)
            );
        };

        // 1. Standalone PhysicalStorageBuffer64 BDA vector add (checked & unchecked).
        let bda_checked =
            emit_bda_vector_add_spirv16(BdaVectorAddSpec::default()).expect("bda checked");
        validate("bda_checked", &bda_checked);

        let bda_unchecked = emit_bda_vector_add_spirv16(BdaVectorAddSpec {
            local_size_x: 32,
            require_bounds_check: false,
        })
        .expect("bda unchecked");
        validate("bda_unchecked", &bda_unchecked);

        // 2. Compiled vector_add PTX -> SPIR-V 1.6.
        let ptx_vec = r#"
.version 8.0
.target sm_89
.visible .entry vec_add(.param .u64 a, .param .u64 b, .param .u64 c, .param .u32 n) {
    .reg .pred %p<2>;
    .reg .u32 %r<6>;
    .reg .u64 %rd<8>;
    .reg .f32 %f<4>;
    mov.u32 %r0, %ctaid.x;
    mov.u32 %r1, %ntid.x;
    mov.u32 %r2, %tid.x;
    mad.lo.u32 %r3, %r0, %r1, %r2;
    ld.param.u32 %r4, [n];
    setp.ge.u32 %p1, %r3, %r4;
    @%p1 bra DONE;
    mul.wide.u32 %rd0, %r3, 4;
    ld.param.u64 %rd1, [a];
    add.u64 %rd2, %rd1, %rd0;
    ld.global.f32 %f1, [%rd2];
    ld.param.u64 %rd3, [b];
    add.u64 %rd4, %rd3, %rd0;
    ld.global.f32 %f2, [%rd4];
    add.f32 %f3, %f1, %f2;
    ld.param.u64 %rd5, [c];
    add.u64 %rd6, %rd5, %rd0;
    st.global.f32 [%rd6], %f3;
DONE:
    ret;
}
"#;
        let m_vec = crate::ptx::parse_ptx(ptx_vec).expect("parse vec_add");
        let k_vec = compile_entry_with_caps(
            &m_vec,
            "vec_add",
            CompileOptions::default(),
            CompileCapabilities::vulkan_1_3_default(),
        )
        .expect("compile vec_add");
        validate("vec_add_spv16", &k_vec.spirv_words);

        // 3. Subgroup shuffle + vote + ballot + arithmetic redux -> SPIR-V 1.6.
        let ptx_sg = r#"
.version 8.0
.target sm_90
.visible .entry sg_ops(.param .u64 out_ptr) {
    .reg .pred %p<3>;
    .reg .u32 %r<6>;
    .reg .u64 %rd<2>;
    ld.param.u64 %rd0, [out_ptr];
    mov.pred %p0, 1;
    vote.sync.all.pred %p1, %p0, 0xffffffff;
    vote.sync.ballot.b32 %r0, %p1, 0xffffffff;
    mov.u32 %r1, 7;
    redux.sync.add.u32 %r2, %r1, 0xffffffff;
    redux.sync.max.s32 %r3, %r2, 0xffffffff;
    shfl.sync.bfly.b32 %r4, %r3, 1, 31, 0xffffffff;
    st.global.u32 [%rd0], %r4;
    ret;
}
"#;
        let m_sg = crate::ptx::parse_ptx(ptx_sg).expect("parse sg_ops");
        let k_sg = compile_entry_with_caps(
            &m_sg,
            "sg_ops",
            CompileOptions::default(),
            CompileCapabilities::vulkan_1_3_default(),
        )
        .expect("compile sg_ops");
        validate("sg_ops_spv16", &k_sg.spirv_words);
    }
}
