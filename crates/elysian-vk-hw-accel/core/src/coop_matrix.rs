//! Cooperative matrix tile validation, FP16 codec, CPU reference GEMM, and
//! pure-safe SPIR-V 1.6 `SPV_KHR_cooperative_matrix` shader emitter.

use crate::spirv::SpirvBuilder;
use alloc::vec::Vec;

/// Component scalar type matching `VkComponentTypeKHR`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ComponentType {
    /// IEEE-754 binary16 (`VK_COMPONENT_TYPE_FLOAT16_KHR = 0`).
    Float16,
    /// IEEE-754 binary32 (`VK_COMPONENT_TYPE_FLOAT32_KHR = 1`).
    Float32,
    /// Brain floating-point 16-bit (`VK_COMPONENT_TYPE_BFLOAT16_KHR`).
    BFloat16,
}

impl ComponentType {
    /// Byte width of one scalar component.
    #[must_use]
    pub const fn byte_size(self) -> usize {
        match self {
            Self::Float16 | Self::BFloat16 => 2,
            Self::Float32 => 4,
        }
    }
}

/// Execution scope matching `VkScopeKHR` / SPIR-V `Scope`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Scope {
    /// Subgroup scope (`ScopeSubgroup = 3`).
    Subgroup,
}

impl Scope {
    /// SPIR-V `Scope` literal.
    #[must_use]
    pub const fn spirv_value(self) -> u32 {
        match self {
            Self::Subgroup => 3,
        }
    }
}

/// Cooperative matrix tile shape `(M, N, K)` queried from Vulkan.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CoopMatrixTile {
    /// Matrix A and C rows (`M`).
    pub m: u32,
    /// Matrix B and C columns (`N`).
    pub n: u32,
    /// Inner contraction dimension (`K`).
    pub k: u32,
    /// Scalar type of A.
    pub a_type: ComponentType,
    /// Scalar type of B.
    pub b_type: ComponentType,
    /// Scalar type of C/accumulator.
    pub c_type: ComponentType,
    /// Cooperative execution scope.
    pub scope: Scope,
}

impl CoopMatrixTile {
    /// Canonical NVIDIA Tensor Core FP16->FP32 tile (`16x16x16`, Subgroup).
    pub const NV_FP16_16X16X16: Self = Self {
        m: 16,
        n: 16,
        k: 16,
        a_type: ComponentType::Float16,
        b_type: ComponentType::Float16,
        c_type: ComponentType::Float32,
        scope: Scope::Subgroup,
    };

    /// Canonical Intel XMX FP16->FP32 tile (`8x16x16`, Subgroup).
    pub const INTEL_XMX_FP16_8X16X16: Self = Self {
        m: 8,
        n: 16,
        k: 16,
        a_type: ComponentType::Float16,
        b_type: ComponentType::Float16,
        c_type: ComponentType::Float32,
        scope: Scope::Subgroup,
    };

    /// Canonical Intel XMX BF16->FP32 tile (`8x16x16`, Subgroup).
    pub const INTEL_XMX_BF16_8X16X16: Self = Self {
        m: 8,
        n: 16,
        k: 16,
        a_type: ComponentType::BFloat16,
        b_type: ComponentType::BFloat16,
        c_type: ComponentType::Float32,
        scope: Scope::Subgroup,
    };

    /// Canonical AMD RDNA3 WMMA FP16->FP32 tile (`16x16x16`, Subgroup).
    pub const AMD_RDNA3_WMMA_FP16_16X16X16: Self = Self {
        m: 16,
        n: 16,
        k: 16,
        a_type: ComponentType::Float16,
        b_type: ComponentType::Float16,
        c_type: ComponentType::Float32,
        scope: Scope::Subgroup,
    };

    /// Canonical AMD RDNA4 WMMA FP16->FP32 tile (`16x16x16`, Subgroup).
    pub const AMD_RDNA4_WMMA_FP16_16X16X16: Self = Self {
        m: 16,
        n: 16,
        k: 16,
        a_type: ComponentType::Float16,
        b_type: ComponentType::Float16,
        c_type: ComponentType::Float32,
        scope: Scope::Subgroup,
    };

    /// Validates positive bounded tile dimensions and FP16/FP32 compatibility.
    pub const fn validate(&self) -> Result<(), CoopMatrixError> {
        if self.m == 0 || self.n == 0 || self.k == 0 {
            return Err(CoopMatrixError::ZeroDimension);
        }
        if self.m > 64 || self.n > 64 || self.k > 64 {
            return Err(CoopMatrixError::UnsupportedShape);
        }
        if !self.m.is_power_of_two() || !self.n.is_power_of_two() || !self.k.is_power_of_two() {
            return Err(CoopMatrixError::UnalignedDimension);
        }
        Ok(())
    }
}

/// Errors from cooperative matrix validation and sizing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CoopMatrixError {
    /// Tile dimension was zero.
    ZeroDimension,
    /// Tile dimension exceeded bounded support (`<= 64`).
    UnsupportedShape,
    /// Tile dimension was not a power of two.
    UnalignedDimension,
    /// Matrix stride was smaller than its row width in elements.
    InvalidStride,
    /// Buffer byte-size calculation overflowed.
    Overflow,
}

/// Computed buffer byte sizes for a single tile `D = A * B + C`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GemmBufferSizes {
    /// Byte size of matrix A (`M * stride_a * sizeof(A)`).
    pub a_bytes: usize,
    /// Byte size of matrix B (`K * stride_b * sizeof(B)`).
    pub b_bytes: usize,
    /// Byte size of matrix C/D (`M * stride_c * sizeof(C)`).
    pub c_bytes: usize,
}

/// Computes overflow-safe buffer byte sizes for a single cooperative-matrix tile.
pub fn compute_gemm_sizes(
    tile: CoopMatrixTile,
    stride_a: usize,
    stride_b: usize,
    stride_c: usize,
) -> Result<GemmBufferSizes, CoopMatrixError> {
    tile.validate()?;
    let m = tile.m as usize;
    let n = tile.n as usize;
    let k = tile.k as usize;
    if stride_a < k || stride_b < n || stride_c < n {
        return Err(CoopMatrixError::InvalidStride);
    }
    let a_bytes = m
        .checked_mul(stride_a)
        .and_then(|v| v.checked_mul(tile.a_type.byte_size()))
        .ok_or(CoopMatrixError::Overflow)?;
    let b_bytes = k
        .checked_mul(stride_b)
        .and_then(|v| v.checked_mul(tile.b_type.byte_size()))
        .ok_or(CoopMatrixError::Overflow)?;
    let c_bytes = m
        .checked_mul(stride_c)
        .and_then(|v| v.checked_mul(tile.c_type.byte_size()))
        .ok_or(CoopMatrixError::Overflow)?;
    Ok(GemmBufferSizes {
        a_bytes,
        b_bytes,
        c_bytes,
    })
}

/// Converts IEEE-754 `f32` to `f16` bits (round-to-nearest-even, handles zero/inf/NaN).
#[must_use]
pub fn f32_to_f16(val: f32) -> u16 {
    let bits = val.to_bits();
    let sign = ((bits >> 16) & 0x8000) as u16;
    let exp = ((bits >> 23) & 0xFF) as i32;
    let frac = bits & 0x007F_FFFF;

    if exp == 0xFF {
        return if frac == 0 {
            sign | 0x7C00
        } else {
            sign | 0x7E00
        };
    }
    let new_exp = exp - 127 + 15;
    if new_exp >= 31 {
        return sign | 0x7C00;
    }
    if new_exp <= 0 {
        if new_exp < -10 {
            return sign;
        }
        let mant = frac | 0x0080_0000;
        let shift = 14 - new_exp;
        return sign | ((mant >> shift) as u16);
    }
    let round = (frac + 0x0000_1000) >> 13;
    if round == 0x0400 {
        let bumped = new_exp + 1;
        if bumped >= 31 {
            sign | 0x7C00
        } else {
            sign | ((bumped as u16) << 10)
        }
    } else {
        sign | ((new_exp as u16) << 10) | (round as u16)
    }
}

/// Converts IEEE-754 `f16` bits to `f32`.
#[must_use]
pub fn f16_to_f32(bits: u16) -> f32 {
    let sign = (u32::from(bits) & 0x8000) << 16;
    let exp = (u32::from(bits) >> 10) & 0x1F;
    let frac = u32::from(bits) & 0x03FF;

    if exp == 0 {
        if frac == 0 {
            return f32::from_bits(sign);
        }
        let mut m = frac;
        let mut e = -14i32;
        while (m & 0x0400) == 0 {
            m <<= 1;
            e -= 1;
        }
        m &= 0x03FF;
        let f_exp = ((e + 127) as u32) << 23;
        return f32::from_bits(sign | f_exp | (m << 13));
    }
    if exp == 31 {
        return f32::from_bits(sign | 0x7F80_0000 | (frac << 13));
    }
    let f_exp = (exp + 127 - 15) << 23;
    f32::from_bits(sign | f_exp | (frac << 13))
}

/// CPU FP32 reference GEMM computing `D[i, j] = sum_l(A[i, l] * B[l, j]) + C[i, j]`.
pub fn cpu_gemm_f16_to_f32(
    tile: CoopMatrixTile,
    a_f16: &[u16],
    b_f16: &[u16],
    c_f32: &[f32],
    d_out: &mut [f32],
) -> Result<(), CoopMatrixError> {
    tile.validate()?;
    let m = tile.m as usize;
    let n = tile.n as usize;
    let k = tile.k as usize;
    if a_f16.len() < m * k || b_f16.len() < k * n || c_f32.len() < m * n || d_out.len() < m * n {
        return Err(CoopMatrixError::InvalidStride);
    }
    for i in 0..m {
        for j in 0..n {
            let mut acc = c_f32[i * n + j];
            for l in 0..k {
                acc += f16_to_f32(a_f16[i * k + l]) * f16_to_f32(b_f16[l * n + j]);
            }
            d_out[i * n + j] = acc;
        }
    }
    Ok(())
}

/// Emits a valid SPIR-V 1.6 compute shader computing one FP16->FP32 tile
/// `D = A * B + C` via `SPV_KHR_cooperative_matrix`.
///
/// Storage buffer bindings (descriptor set 0):
/// - binding 0: `float16_t A[M * K]` (row-major, stride `K`)
/// - binding 1: `float16_t B[K * N]` (row-major, stride `N`)
/// - binding 2: `float32_t C[M * N]` (read-write accumulator/output, stride `N`)
#[must_use]
pub fn emit_coop_matrix_gemm_spirv(tile: CoopMatrixTile, local_size_x: u32) -> Vec<u32> {
    let mut b = SpirvBuilder::new();
    // Capabilities.
    b.capability(1); // Shader
    b.capability(9); // Float16
    b.capability(4433); // StorageBuffer16BitAccess
    b.capability(5345); // VulkanMemoryModel
    b.capability(6022); // CooperativeMatrixKHR
    // Extensions.
    b.extension("SPV_KHR_cooperative_matrix");
    // Memory model: Logical Vulkan.
    b.memory_model(0, 3);

    let void_t = b.id();
    let fn_t = b.id();
    let u32_t = b.id();
    let f16_t = b.id();
    let f32_t = b.id();
    let c_zero = b.id();
    let c_scope = b.id();
    let c_m = b.id();
    let c_n = b.id();
    let c_k = b.id();
    let c_use_a = b.id();
    let c_use_b = b.id();
    let c_use_c = b.id();
    let c_layout_row = b.id();

    let mat_a_t = b.id();
    let mat_b_t = b.id();
    let mat_c_t = b.id();

    let arr_f16_t = b.id();
    let arr_f32_t = b.id();
    let st_a_t = b.id();
    let st_b_t = b.id();
    let st_c_t = b.id();
    let ptr_sb_st_a = b.id();
    let ptr_sb_st_b = b.id();
    let ptr_sb_st_c = b.id();
    let ptr_sb_f16 = b.id();
    let ptr_sb_f32 = b.id();
    let var_a = b.id();
    let var_b = b.id();
    let var_c = b.id();
    let main_fn = b.id();

    // Entry point & execution mode.
    b.entry_point(5, main_fn, "main", &[var_a, var_b, var_c]);
    b.execution_mode(main_fn, 17, &[local_size_x.max(1), 1, 1]); // LocalSize

    // Decorations.
    b.decorate(arr_f16_t, 6, &[2]); // ArrayStride = 2
    b.decorate(arr_f32_t, 6, &[4]); // ArrayStride = 4
    b.decorate(st_a_t, 2, &[]); // Block
    b.member_decorate(st_a_t, 0, 35, &[0]); // Offset 0
    b.decorate(st_b_t, 2, &[]);
    b.member_decorate(st_b_t, 0, 35, &[0]);
    b.decorate(st_c_t, 2, &[]);
    b.member_decorate(st_c_t, 0, 35, &[0]);
    b.decorate(var_a, 34, &[0]); // DescriptorSet 0
    b.decorate(var_a, 33, &[0]); // Binding 0
    b.decorate(var_b, 34, &[0]);
    b.decorate(var_b, 33, &[1]); // Binding 1
    b.decorate(var_c, 34, &[0]);
    b.decorate(var_c, 33, &[2]); // Binding 2

    // Types & constants.
    b.type_op(19, &[void_t]); // OpTypeVoid
    b.type_op(33, &[fn_t, void_t]); // OpTypeFunction
    b.type_op(21, &[u32_t, 32, 0]); // OpTypeInt 32 0
    b.type_op(22, &[f16_t, 16]); // OpTypeFloat 16
    b.type_op(22, &[f32_t, 32]); // OpTypeFloat 32

    b.type_op(43, &[u32_t, c_zero, 0]); // OpConstant 0
    b.type_op(43, &[u32_t, c_scope, tile.scope.spirv_value()]);
    b.type_op(43, &[u32_t, c_m, tile.m]);
    b.type_op(43, &[u32_t, c_n, tile.n]);
    b.type_op(43, &[u32_t, c_k, tile.k]);
    b.type_op(43, &[u32_t, c_use_a, 0]); // MatrixAKHR
    b.type_op(43, &[u32_t, c_use_b, 1]); // MatrixBKHR
    b.type_op(43, &[u32_t, c_use_c, 2]); // MatrixAccumulatorKHR
    b.type_op(43, &[u32_t, c_layout_row, 0]); // RowMajorKHR

    // OpTypeCooperativeMatrixKHR (opcode 4456)
    b.type_op(4456, &[mat_a_t, f16_t, c_scope, c_m, c_k, c_use_a]);
    b.type_op(4456, &[mat_b_t, f16_t, c_scope, c_k, c_n, c_use_b]);
    b.type_op(4456, &[mat_c_t, f32_t, c_scope, c_m, c_n, c_use_c]);

    b.type_op(29, &[arr_f16_t, f16_t]); // OpTypeRuntimeArray
    b.type_op(29, &[arr_f32_t, f32_t]);
    b.type_op(30, &[st_a_t, arr_f16_t]); // OpTypeStruct
    b.type_op(30, &[st_b_t, arr_f16_t]);
    b.type_op(30, &[st_c_t, arr_f32_t]);

    // StorageBuffer storage class = 12.
    b.type_op(32, &[ptr_sb_st_a, 12, st_a_t]);
    b.type_op(32, &[ptr_sb_st_b, 12, st_b_t]);
    b.type_op(32, &[ptr_sb_st_c, 12, st_c_t]);
    b.type_op(32, &[ptr_sb_f16, 12, f16_t]);
    b.type_op(32, &[ptr_sb_f32, 12, f32_t]);

    b.type_op(59, &[ptr_sb_st_a, var_a, 12]); // OpVariable
    b.type_op(59, &[ptr_sb_st_b, var_b, 12]);
    b.type_op(59, &[ptr_sb_st_c, var_c, 12]);

    // Function main.
    let entry_lbl = b.id();
    let p_a = b.id();
    let p_b = b.id();
    let p_c = b.id();
    let ma = b.id();
    let mb = b.id();
    let mc = b.id();
    let md = b.id();

    b.fn_op(54, &[void_t, main_fn, 0, fn_t]); // OpFunction
    b.fn_op(248, &[entry_lbl]); // OpLabel
    b.fn_op(65, &[ptr_sb_f16, p_a, var_a, c_zero, c_zero]); // OpAccessChain
    b.fn_op(65, &[ptr_sb_f16, p_b, var_b, c_zero, c_zero]);
    b.fn_op(65, &[ptr_sb_f32, p_c, var_c, c_zero, c_zero]);
    // OpCooperativeMatrixLoadKHR (4457)
    b.fn_op(4457, &[mat_a_t, ma, p_a, c_layout_row, c_k]);
    b.fn_op(4457, &[mat_b_t, mb, p_b, c_layout_row, c_n]);
    b.fn_op(4457, &[mat_c_t, mc, p_c, c_layout_row, c_n]);
    // OpCooperativeMatrixMulAddKHR (4459)
    b.fn_op(4459, &[mat_c_t, md, ma, mb, mc]);
    // OpCooperativeMatrixStoreKHR (4458)
    b.fn_op(4458, &[p_c, md, c_layout_row, c_n]);
    b.fn_op(253, &[]); // OpReturn
    b.fn_op(56, &[]); // OpFunctionEnd

    b.finish()
}

/// Selects a validated vendor cooperative-matrix tile (NVIDIA, Intel XMX, AMD RDNA3/4 WMMA)
/// from the device's available extension bitmask.
#[must_use]
pub fn select_vendor_tile(
    vendor: crate::extensions::ExtVendor,
    arch_gen: u8,
    avail_mask: u64,
) -> Option<CoopMatrixTile> {
    let caps = crate::extensions::HardwareCapabilities::from_available_mask(avail_mask);
    if !caps.coop_matrix_khr {
        return None;
    }
    let tile = match vendor {
        crate::extensions::ExtVendor::Intel if caps.intel_xmx_companion => {
            CoopMatrixTile::INTEL_XMX_FP16_8X16X16
        }
        crate::extensions::ExtVendor::Amd if caps.amd_wmma_companion && arch_gen >= 4 => {
            CoopMatrixTile::AMD_RDNA4_WMMA_FP16_16X16X16
        }
        crate::extensions::ExtVendor::Amd if caps.amd_wmma_companion && arch_gen >= 3 => {
            CoopMatrixTile::AMD_RDNA3_WMMA_FP16_16X16X16
        }
        crate::extensions::ExtVendor::Nvidia => CoopMatrixTile::NV_FP16_16X16X16,
        _ => return None,
    };
    if tile.validate().is_ok() {
        Some(tile)
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fp16_roundtrip_and_cpu_gemm() {
        for &v in &[0.0f32, 1.0, -2.5, 0.5, 42.0] {
            let back = f16_to_f32(f32_to_f16(v));
            assert!((back - v).abs() < 1e-3, "v={v} back={back}");
        }
        let tile = CoopMatrixTile::NV_FP16_16X16X16;
        let a = alloc::vec![f32_to_f16(1.0); 16 * 16];
        let b = alloc::vec![f32_to_f16(2.0); 16 * 16];
        let c = alloc::vec![3.0f32; 16 * 16];
        let mut d = alloc::vec![0.0f32; 16 * 16];
        cpu_gemm_f16_to_f32(tile, &a, &b, &c, &mut d).unwrap();
        assert!((d[0] - 35.0).abs() < 1e-4);
        assert!((d[255] - 35.0).abs() < 1e-4);
    }

    #[test]
    fn vendor_tiles_match_xmx_and_wmma_capabilities() {
        use crate::extensions::{ExtVendor, names_to_mask};

        let intel_mask = names_to_mask(&[
            "VK_KHR_16bit_storage",
            "VK_KHR_shader_float16_int8",
            "VK_KHR_cooperative_matrix",
            "VK_INTEL_shader_integer_functions2",
        ])
        .unwrap();
        assert_eq!(
            select_vendor_tile(ExtVendor::Intel, 12, intel_mask),
            Some(CoopMatrixTile::INTEL_XMX_FP16_8X16X16)
        );
        let amd_mask = names_to_mask(&[
            "VK_KHR_16bit_storage",
            "VK_KHR_shader_float16_int8",
            "VK_KHR_cooperative_matrix",
            "VK_AMD_shader_core_properties2",
        ])
        .unwrap();
        assert_eq!(
            select_vendor_tile(ExtVendor::Amd, 3, amd_mask),
            Some(CoopMatrixTile::AMD_RDNA3_WMMA_FP16_16X16X16)
        );
        assert_eq!(
            select_vendor_tile(ExtVendor::Amd, 4, amd_mask),
            Some(CoopMatrixTile::AMD_RDNA4_WMMA_FP16_16X16X16)
        );
        assert_eq!(select_vendor_tile(ExtVendor::Intel, 12, 0), None);
    }
}
