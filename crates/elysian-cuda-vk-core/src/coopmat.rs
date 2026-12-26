//! Pure-safe SPIR-V `SPV_KHR_cooperative_matrix` type and instruction emitter
//! for `mma` / `cutile` cooperative-matrix lowering (`DAB-803`).

/// SPIR-V `OpExtension` opcode.
pub const SPV_OP_EXTENSION: u16 = 10;
/// SPIR-V `OpCapability` opcode.
pub const SPV_OP_CAPABILITY: u16 = 17;
/// SPIR-V `CooperativeMatrixKHR` capability ID.
pub const SPV_CAP_COOPERATIVE_MATRIX_KHR: u32 = 6022;
/// SPIR-V extension string required for cooperative-matrix instructions.
pub const SPV_EXT_COOPERATIVE_MATRIX_KHR: &str = "SPV_KHR_cooperative_matrix";

/// SPIR-V `OpTypeCooperativeMatrixKHR` opcode (`4456`).
pub const OP_TYPE_COOPERATIVE_MATRIX_KHR: u16 = 4456;
/// SPIR-V `OpCooperativeMatrixLoadKHR` opcode (`4457`).
pub const OP_COOPERATIVE_MATRIX_LOAD_KHR: u16 = 4457;
/// SPIR-V `OpCooperativeMatrixStoreKHR` opcode (`4458`).
pub const OP_COOPERATIVE_MATRIX_STORE_KHR: u16 = 4458;
/// SPIR-V `OpCooperativeMatrixMulAddKHR` opcode (`4459`).
pub const OP_COOPERATIVE_MATRIX_MUL_ADD_KHR: u16 = 4459;

/// SPIR-V execution scope: workgroup (`2`).
pub const COOP_SCOPE_WORKGROUP: u32 = 2;
/// SPIR-V execution scope: subgroup (`3`).
pub const COOP_SCOPE_SUBGROUP: u32 = 3;

/// Cooperative matrix use: multiplicand A (`0`).
pub const COOP_USE_MATRIX_A: u32 = 0;
/// Cooperative matrix use: multiplicand B (`1`).
pub const COOP_USE_MATRIX_B: u32 = 1;
/// Cooperative matrix use: accumulator / result (`2`).
pub const COOP_USE_MATRIX_ACC: u32 = 2;

/// Valid mask of `CooperativeMatrixOperandsKHR` bits for `MulAddKHR` (`0x1f`).
pub const COOP_MUL_ADD_OPERANDS_MASK: u32 = 0x1f;

/// Maximum supported tile dimension (`M`, `N`, or `K`).
pub const MAX_COOP_TILE_DIM: u32 = 256;

/// Element scalar type for cooperative-matrix operands and accumulators.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CoopMatElem {
    /// IEEE 754 binary16 (`f16`).
    F16,
    /// Brain floating-point 16 (`bf16`).
    BF16,
    /// IEEE 754 binary32 (`f32`).
    F32,
    /// Signed 8-bit integer (`i8`).
    I8,
    /// Unsigned 8-bit integer (`u8`).
    U8,
    /// Signed 32-bit integer (`i32`).
    I32,
}

/// Complete cooperative-matrix multiply-accumulate shape descriptor.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CoopMatShape {
    /// Tile row dimension `M`.
    pub m: u32,
    /// Tile column dimension `N`.
    pub n: u32,
    /// Inner contraction dimension `K`.
    pub k: u32,
    /// Element type of matrix `A` (`M x K`).
    pub a_elem: CoopMatElem,
    /// Element type of matrix `B` (`K x N`).
    pub b_elem: CoopMatElem,
    /// Element type of accumulator `C` (`M x N`).
    pub c_elem: CoopMatElem,
    /// Element type of output `D` (`M x N`).
    pub result_elem: CoopMatElem,
    /// SPIR-V scope (`COOP_SCOPE_WORKGROUP` or `COOP_SCOPE_SUBGROUP`).
    pub scope: u32,
}

/// Fail-closed validation error returned by cooperative-matrix emission helpers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CoopMatError {
    /// Tile dimension `M`, `N`, or `K` is zero or exceeds [`MAX_COOP_TILE_DIM`].
    InvalidTileDimension,
    /// Scope is neither workgroup (`2`) nor subgroup (`3`).
    InvalidScope,
    /// Operand/accumulator element types are incompatible.
    IncompatibleElementTypes,
    /// Cooperative matrix use operand is outside `0..=2`.
    InvalidMatrixUse,
    /// One or more SPIR-V result/operand IDs was zero.
    ZeroSpirvId,
    /// `MulAddKHR` operand mask contained unknown bits outside `0x1f`.
    InvalidOperandMask,
}

/// Summary of SPIR-V words emitted by [`emit_coop_mat_kernel_fragment`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CoopMatFragmentSummary {
    /// Number of `OpTypeCooperativeMatrixKHR` instructions emitted.
    pub type_count: usize,
    /// Number of `OpCooperativeMatrixMulAddKHR` instructions emitted.
    pub mul_add_count: usize,
    /// Total SPIR-V 32-bit words appended to the output buffer.
    pub words_emitted: usize,
}

/// Validate cooperative-matrix tile dimensions, execution scope, and operand
/// element compatibility.
pub const fn validate_coop_mat_shape(shape: &CoopMatShape) -> Result<(), CoopMatError> {
    if shape.m == 0
        || shape.n == 0
        || shape.k == 0
        || shape.m > MAX_COOP_TILE_DIM
        || shape.n > MAX_COOP_TILE_DIM
        || shape.k > MAX_COOP_TILE_DIM
    {
        return Err(CoopMatError::InvalidTileDimension);
    }
    if shape.scope != COOP_SCOPE_SUBGROUP && shape.scope != COOP_SCOPE_WORKGROUP {
        return Err(CoopMatError::InvalidScope);
    }
    let valid_types = matches!(
        (shape.a_elem, shape.b_elem, shape.c_elem, shape.result_elem),
        (
            CoopMatElem::F16,
            CoopMatElem::F16,
            CoopMatElem::F32,
            CoopMatElem::F32
        ) | (
            CoopMatElem::F16,
            CoopMatElem::F16,
            CoopMatElem::F16,
            CoopMatElem::F16
        ) | (
            CoopMatElem::BF16,
            CoopMatElem::BF16,
            CoopMatElem::F32,
            CoopMatElem::F32
        ) | (
            CoopMatElem::BF16,
            CoopMatElem::BF16,
            CoopMatElem::BF16,
            CoopMatElem::BF16
        ) | (
            CoopMatElem::F32,
            CoopMatElem::F32,
            CoopMatElem::F32,
            CoopMatElem::F32
        ) | (
            CoopMatElem::I8,
            CoopMatElem::I8,
            CoopMatElem::I32,
            CoopMatElem::I32
        ) | (
            CoopMatElem::U8,
            CoopMatElem::U8,
            CoopMatElem::I32,
            CoopMatElem::I32
        ) | (
            CoopMatElem::I8,
            CoopMatElem::U8,
            CoopMatElem::I32,
            CoopMatElem::I32
        ) | (
            CoopMatElem::U8,
            CoopMatElem::I8,
            CoopMatElem::I32,
            CoopMatElem::I32
        )
    );
    if !valid_types {
        return Err(CoopMatError::IncompatibleElementTypes);
    }
    Ok(())
}

/// Encode the SPIR-V header word `(word_count << 16) | opcode`.
#[inline]
#[must_use]
pub const fn spv_header_word(word_count: u16, opcode: u16) -> u32 {
    ((word_count as u32) << 16) | (opcode as u32)
}

/// Emit one 7-word `OpTypeCooperativeMatrixKHR` instruction (`opcode 4456`).
#[allow(clippy::too_many_arguments)]
pub fn emit_op_type_cooperative_matrix_khr(
    out: &mut Vec<u32>,
    result_id: u32,
    component_type_id: u32,
    scope_id: u32,
    rows_id: u32,
    cols_id: u32,
    use_id: u32,
    use_kind: u32,
) -> Result<(), CoopMatError> {
    if result_id == 0
        || component_type_id == 0
        || scope_id == 0
        || rows_id == 0
        || cols_id == 0
        || use_id == 0
    {
        return Err(CoopMatError::ZeroSpirvId);
    }
    if use_kind > COOP_USE_MATRIX_ACC {
        return Err(CoopMatError::InvalidMatrixUse);
    }
    out.push(spv_header_word(7, OP_TYPE_COOPERATIVE_MATRIX_KHR));
    out.push(result_id);
    out.push(component_type_id);
    out.push(scope_id);
    out.push(rows_id);
    out.push(cols_id);
    out.push(use_id);
    Ok(())
}

/// Emit one `OpCooperativeMatrixMulAddKHR` instruction (`opcode 4459`).
///
/// Emits 6 words when `operands_mask == 0`, or 7 words when explicit
/// `CooperativeMatrixOperandsKHR` bits are set.
pub fn emit_op_cooperative_matrix_mul_add_khr(
    out: &mut Vec<u32>,
    result_type_id: u32,
    result_id: u32,
    a_id: u32,
    b_id: u32,
    c_id: u32,
    operands_mask: u32,
) -> Result<(), CoopMatError> {
    if result_type_id == 0 || result_id == 0 || a_id == 0 || b_id == 0 || c_id == 0 {
        return Err(CoopMatError::ZeroSpirvId);
    }
    if (operands_mask & !COOP_MUL_ADD_OPERANDS_MASK) != 0 {
        return Err(CoopMatError::InvalidOperandMask);
    }
    if operands_mask == 0 {
        out.push(spv_header_word(6, OP_COOPERATIVE_MATRIX_MUL_ADD_KHR));
        out.push(result_type_id);
        out.push(result_id);
        out.push(a_id);
        out.push(b_id);
        out.push(c_id);
    } else {
        out.push(spv_header_word(7, OP_COOPERATIVE_MATRIX_MUL_ADD_KHR));
        out.push(result_type_id);
        out.push(result_id);
        out.push(a_id);
        out.push(b_id);
        out.push(c_id);
        out.push(operands_mask);
    }
    Ok(())
}

/// SPIR-V ID bundle used to emit a typed `A`, `B`, `C`, `D` cooperative-matrix
/// `MulAddKHR` sequence.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CoopMatIds {
    /// Result type ID for matrix A.
    pub type_a: u32,
    /// Result type ID for matrix B.
    pub type_b: u32,
    /// Result type ID for accumulator/result C/D.
    pub type_acc: u32,
    /// Component scalar type ID for A.
    pub elem_a: u32,
    /// Component scalar type ID for B.
    pub elem_b: u32,
    /// Component scalar type ID for C/D.
    pub elem_acc: u32,
    /// Constant scope ID (`Subgroup` or `Workgroup`).
    pub scope_id: u32,
    /// Constant `M` rows ID.
    pub m_id: u32,
    /// Constant `N` cols ID.
    pub n_id: u32,
    /// Constant `K` inner dim ID.
    pub k_id: u32,
    /// Constant use A ID (`0`).
    pub use_a_id: u32,
    /// Constant use B ID (`1`).
    pub use_b_id: u32,
    /// Constant use Accumulator ID (`2`).
    pub use_acc_id: u32,
    /// Value ID of matrix A.
    pub val_a: u32,
    /// Value ID of matrix B.
    pub val_b: u32,
    /// Value ID of accumulator C.
    pub val_c: u32,
    /// Result value ID of `D = A * B + C`.
    pub val_d: u32,
}

/// Validate `shape`, all SPIR-V IDs, and `operands_mask` atomically before
/// appending 3 `OpTypeCooperativeMatrixKHR` declarations plus 1
/// `OpCooperativeMatrixMulAddKHR` instruction into `out`.
///
/// On error, `out` is left completely unmodified.
pub fn emit_coop_mat_kernel_fragment(
    out: &mut Vec<u32>,
    shape: &CoopMatShape,
    ids: CoopMatIds,
    operands_mask: u32,
) -> Result<CoopMatFragmentSummary, CoopMatError> {
    validate_coop_mat_shape(shape)?;
    if ids.type_a == 0
        || ids.type_b == 0
        || ids.type_acc == 0
        || ids.elem_a == 0
        || ids.elem_b == 0
        || ids.elem_acc == 0
        || ids.scope_id == 0
        || ids.m_id == 0
        || ids.n_id == 0
        || ids.k_id == 0
        || ids.use_a_id == 0
        || ids.use_b_id == 0
        || ids.use_acc_id == 0
        || ids.val_a == 0
        || ids.val_b == 0
        || ids.val_c == 0
        || ids.val_d == 0
    {
        return Err(CoopMatError::ZeroSpirvId);
    }
    if (operands_mask & !COOP_MUL_ADD_OPERANDS_MASK) != 0 {
        return Err(CoopMatError::InvalidOperandMask);
    }
    let start = out.len();
    emit_op_type_cooperative_matrix_khr(
        out,
        ids.type_a,
        ids.elem_a,
        ids.scope_id,
        ids.m_id,
        ids.k_id,
        ids.use_a_id,
        COOP_USE_MATRIX_A,
    )?;
    emit_op_type_cooperative_matrix_khr(
        out,
        ids.type_b,
        ids.elem_b,
        ids.scope_id,
        ids.k_id,
        ids.n_id,
        ids.use_b_id,
        COOP_USE_MATRIX_B,
    )?;
    emit_op_type_cooperative_matrix_khr(
        out,
        ids.type_acc,
        ids.elem_acc,
        ids.scope_id,
        ids.m_id,
        ids.n_id,
        ids.use_acc_id,
        COOP_USE_MATRIX_ACC,
    )?;
    emit_op_cooperative_matrix_mul_add_khr(
        out,
        ids.type_acc,
        ids.val_d,
        ids.val_a,
        ids.val_b,
        ids.val_c,
        operands_mask,
    )?;
    Ok(CoopMatFragmentSummary {
        type_count: 3,
        mul_add_count: 1,
        words_emitted: out.len() - start,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_ids() -> CoopMatIds {
        CoopMatIds {
            type_a: 10,
            type_b: 11,
            type_acc: 12,
            elem_a: 1,
            elem_b: 1,
            elem_acc: 2,
            scope_id: 3,
            m_id: 4,
            n_id: 5,
            k_id: 6,
            use_a_id: 7,
            use_b_id: 8,
            use_acc_id: 9,
            val_a: 20,
            val_b: 21,
            val_c: 22,
            val_d: 23,
        }
    }

    #[test]
    fn emits_exact_spirv_coopmat_words() {
        let shape = CoopMatShape {
            m: 16,
            n: 16,
            k: 16,
            a_elem: CoopMatElem::F16,
            b_elem: CoopMatElem::F16,
            c_elem: CoopMatElem::F32,
            result_elem: CoopMatElem::F32,
            scope: COOP_SCOPE_SUBGROUP,
        };
        let mut words = Vec::new();
        let summary =
            emit_coop_mat_kernel_fragment(&mut words, &shape, sample_ids(), 0).expect("emit ok");
        assert_eq!(summary.type_count, 3);
        assert_eq!(summary.mul_add_count, 1);
        assert_eq!(summary.words_emitted, 7 + 7 + 7 + 6);
        assert_eq!(words[0], spv_header_word(7, OP_TYPE_COOPERATIVE_MATRIX_KHR));
        assert_eq!(words[7], spv_header_word(7, OP_TYPE_COOPERATIVE_MATRIX_KHR));
        assert_eq!(
            words[14],
            spv_header_word(7, OP_TYPE_COOPERATIVE_MATRIX_KHR)
        );
        assert_eq!(
            words[21],
            spv_header_word(6, OP_COOPERATIVE_MATRIX_MUL_ADD_KHR)
        );
        assert_eq!(words[22], 12); // result_type
        assert_eq!(words[23], 23); // result_id
    }

    #[test]
    fn rejects_invalid_coopmat_inputs() {
        let mut words = Vec::new();
        let bad_shape = CoopMatShape {
            m: 0,
            n: 16,
            k: 16,
            a_elem: CoopMatElem::F16,
            b_elem: CoopMatElem::F16,
            c_elem: CoopMatElem::F32,
            result_elem: CoopMatElem::F32,
            scope: COOP_SCOPE_SUBGROUP,
        };
        assert_eq!(
            validate_coop_mat_shape(&bad_shape),
            Err(CoopMatError::InvalidTileDimension)
        );
        assert_eq!(
            emit_op_cooperative_matrix_mul_add_khr(&mut words, 1, 2, 3, 4, 5, 0x20),
            Err(CoopMatError::InvalidOperandMask)
        );
        assert_eq!(
            emit_op_type_cooperative_matrix_khr(&mut words, 0, 1, 2, 3, 4, 5, COOP_USE_MATRIX_A),
            Err(CoopMatError::ZeroSpirvId)
        );
        assert_eq!(
            emit_op_type_cooperative_matrix_khr(&mut words, 1, 2, 3, 4, 5, 6, 3),
            Err(CoopMatError::InvalidMatrixUse)
        );
        // Atomic rollback / pre-validation: invalid MulAddKHR ID or mask leaves `out` untouched.
        let good_shape = CoopMatShape {
            m: 16,
            n: 16,
            k: 16,
            a_elem: CoopMatElem::F16,
            b_elem: CoopMatElem::F16,
            c_elem: CoopMatElem::F32,
            result_elem: CoopMatElem::F32,
            scope: COOP_SCOPE_SUBGROUP,
        };
        let mut pre = vec![0xdead_beef];
        let mut zero_val_d = sample_ids();
        zero_val_d.val_d = 0;
        assert_eq!(
            emit_coop_mat_kernel_fragment(&mut pre, &good_shape, zero_val_d, 0),
            Err(CoopMatError::ZeroSpirvId)
        );
        assert_eq!(pre, vec![0xdead_beef]);
        assert_eq!(
            emit_coop_mat_kernel_fragment(&mut pre, &good_shape, sample_ids(), 0x20),
            Err(CoopMatError::InvalidOperandMask)
        );
        assert_eq!(pre, vec![0xdead_beef]);
    }
}

/// Matrix memory layout order for `OpCooperativeMatrixLoadKHR` / `StoreKHR`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CoopMatLayoutKind {
    /// Row-major layout (`0`).
    RowMajor = 0,
    /// Column-major layout (`1`).
    ColMajor = 1,
}

/// Validates a cooperative-matrix memory stride against tile dimensions and layout.
pub const fn validate_coop_mat_stride(
    rows: u32,
    cols: u32,
    stride: u32,
    layout: CoopMatLayoutKind,
) -> Result<(), CoopMatError> {
    if rows == 0 || cols == 0 || rows > MAX_COOP_TILE_DIM || cols > MAX_COOP_TILE_DIM {
        return Err(CoopMatError::InvalidTileDimension);
    }
    let min_stride = match layout {
        CoopMatLayoutKind::RowMajor => cols,
        CoopMatLayoutKind::ColMajor => rows,
    };
    if stride < min_stride {
        return Err(CoopMatError::InvalidTileDimension);
    }
    Ok(())
}

/// Resolved lowering plan for PTX `mma.sync` / `wmma` operations.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CoopMatMmaLoweringPlan {
    /// True when emitting native `SPV_KHR_cooperative_matrix` instructions.
    pub use_hardware_khr: bool,
    /// Validated tile shape metadata.
    pub shape: CoopMatShape,
}

/// Plans `mma.sync` / `wmma` lowering, selecting native `VK_KHR_cooperative_matrix`
/// only when negotiated **and** the tile shape passes validation.
#[must_use]
pub const fn plan_mma_sync_lowering(
    shape: CoopMatShape,
    khr_negotiated: bool,
) -> CoopMatMmaLoweringPlan {
    let use_hardware_khr = khr_negotiated && validate_coop_mat_shape(&shape).is_ok();
    CoopMatMmaLoweringPlan {
        use_hardware_khr,
        shape,
    }
}

/// Emits `OpCapability CooperativeMatrixKHR` and
/// `OpExtension "SPV_KHR_cooperative_matrix"` into `out`.
pub fn emit_coop_mat_capability_and_ext(out: &mut Vec<u32>) {
    out.push(spv_header_word(2, SPV_OP_CAPABILITY));
    out.push(SPV_CAP_COOPERATIVE_MATRIX_KHR);
    // "SPV_KHR_cooperative_matrix\0" = 27 bytes -> 7 u32 words.
    let mut bytes = [0u8; 28];
    let src = SPV_EXT_COOPERATIVE_MATRIX_KHR.as_bytes();
    let mut i = 0usize;
    while i < src.len() {
        bytes[i] = src[i];
        i += 1;
    }
    out.push(spv_header_word(8, SPV_OP_EXTENSION));
    for chunk in bytes.as_chunks::<4>().0 {
        out.push(u32::from_le_bytes(*chunk));
    }
}

#[cfg(kani)]
mod coopmat_kani_proofs {
    use super::*;

    #[kani::proof]
    fn kani_spv_header_word_roundtrips_opcode_and_count() {
        let count: u16 = kani::any();
        let opcode: u16 = kani::any();
        let w = spv_header_word(count, opcode);
        assert_eq!((w >> 16) as u16, count);
        assert_eq!((w & 0xffff) as u16, opcode);
    }

    #[kani::proof]
    fn kani_coop_mat_shape_validation_bounds() {
        let m: u32 = kani::any();
        let n: u32 = kani::any();
        let k: u32 = kani::any();
        let scope: u32 = kani::any();
        let shape = CoopMatShape {
            m,
            n,
            k,
            a_elem: CoopMatElem::F16,
            b_elem: CoopMatElem::F16,
            c_elem: CoopMatElem::F32,
            result_elem: CoopMatElem::F32,
            scope,
        };
        if validate_coop_mat_shape(&shape).is_ok() {
            assert!(m > 0 && m <= MAX_COOP_TILE_DIM);
            assert!(n > 0 && n <= MAX_COOP_TILE_DIM);
            assert!(k > 0 && k <= MAX_COOP_TILE_DIM);
            assert!(scope == COOP_SCOPE_SUBGROUP || scope == COOP_SCOPE_WORKGROUP);
        }
    }

    #[kani::proof]
    fn kani_coop_mat_stride_bounds() {
        let rows: u32 = kani::any();
        let cols: u32 = kani::any();
        let stride: u32 = kani::any();
        let is_col: bool = kani::any();
        let layout = if is_col {
            CoopMatLayoutKind::ColMajor
        } else {
            CoopMatLayoutKind::RowMajor
        };
        if validate_coop_mat_stride(rows, cols, stride, layout).is_ok() {
            assert!(rows > 0 && rows <= MAX_COOP_TILE_DIM);
            assert!(cols > 0 && cols <= MAX_COOP_TILE_DIM);
            match layout {
                CoopMatLayoutKind::RowMajor => assert!(stride >= cols),
                CoopMatLayoutKind::ColMajor => assert!(stride >= rows),
            }
        }
    }
}
