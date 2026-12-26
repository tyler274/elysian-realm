//! Clean-room `libcublas` / `libcublasLt` GEMM contracts, cooperative-matrix
//! pipeline selection, and pure-safe CPU reference evaluators.

use elysian_cuda_vk_core::coopmat::{
    COOP_SCOPE_SUBGROUP, CoopMatElem, CoopMatShape, validate_coop_mat_shape,
};

use crate::MlLibError;
use crate::vk_shaders::{
    VulkanMlDispatchPlan, VulkanMlKernelKind, div_ceil_workgroups, emit_ml_shader,
    select_dispatch_target,
};

/// Maximum GEMM dimension accepted by validation helpers (`16384`).
pub const MAX_GEMM_DIM: u32 = 16384;

/// Matrix transpose selector.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MatOp {
    /// Non-transposed matrix operand.
    NoTrans,
    /// Transposed matrix operand.
    Trans,
}

/// Supported GEMM element data types.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GemmDtype {
    /// IEEE 754 binary32 (`f32`).
    F32,
    /// IEEE 754 binary16 (`f16`, encoded as `u16`).
    F16,
    /// Brain floating-point 16 (`bf16`, encoded as `u16`).
    Bf16,
    /// 8-bit floating-point E4M3 (`u8`, 1 sign, 4 exp bias 7, 3 mant).
    Fp8E4m3,
    /// 8-bit floating-point E5M2 (`u8`, 1 sign, 5 exp bias 15, 2 mant).
    Fp8E5m2,
    /// Signed 8-bit integer (`i8`) with `i32` accumulation.
    I8,
}

/// Descriptor for a dense (optionally strided batched) GEMM operation
/// `D = alpha * op(A) * op(B) + beta * C`.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct GemmDesc {
    /// Output rows `M`.
    pub m: u32,
    /// Output columns `N`.
    pub n: u32,
    /// Inner contraction dimension `K`.
    pub k: u32,
    /// Transpose mode for `A`.
    pub trans_a: MatOp,
    /// Transpose mode for `B`.
    pub trans_b: MatOp,
    /// Element storage type for `A` and `B`.
    pub dtype: GemmDtype,
    /// Number of batches (`>= 1`).
    pub batch_count: u32,
    /// Scalar multiplier for `op(A) * op(B)`.
    pub alpha: f32,
    /// Scalar multiplier for `C`.
    pub beta: f32,
}

/// Device cooperative-matrix capability flags used for pipeline selection.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CoopMatSupport {
    /// True when `VK_KHR_cooperative_matrix` is supported for `f16` -> `f32`.
    pub f16_f32_16x16x16: bool,
    /// True when `VK_KHR_cooperative_matrix` is supported for `bf16` -> `f32`.
    pub bf16_f32_16x16x16: bool,
    /// True when `VK_KHR_cooperative_matrix` is supported for `i8` -> `i32`.
    pub i8_i32_16x16x32: bool,
}

/// Selected execution pipeline for a validated [`GemmDesc`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GemmPipeline {
    /// Lowered to `SPV_KHR_cooperative_matrix` with the validated tile shape.
    CooperativeMatrix(CoopMatShape),
    /// Lowered to a portable Vulkan compute tiled GEMM shader.
    VulkanComputeTiled,
}

/// Builds a validated Vulkan 1.3 SPIR-V dispatch plan for a dense/batched GEMM descriptor
/// (`F32`, `F16`, `BF16`, `I8`, `FP8 E4M3`, `FP8 E5M2`), selecting `VK_KHR_cooperative_matrix`
/// when supported or gracefully falling back to portable tiled compute / CPU evaluation.
pub fn plan_gemm_vk_dispatch(
    desc: &GemmDesc,
    support: CoopMatSupport,
    vulkan_available: bool,
) -> Result<VulkanMlDispatchPlan, MlLibError> {
    let pipeline = select_gemm_pipeline(desc, support)?;
    let (kind, coop_ok) = match pipeline {
        GemmPipeline::CooperativeMatrix(_) if desc.dtype == GemmDtype::F16 => {
            (VulkanMlKernelKind::GemmCoopMatF16F32, true)
        }
        _ => (VulkanMlKernelKind::GemmTiledF32, false),
    };
    let module = emit_ml_shader(kind)?;
    let target = select_dispatch_target(kind, vulkan_available, coop_ok);
    let gx = div_ceil_workgroups(desc.n, module.local_size[0]);
    let gy = div_ceil_workgroups(desc.m, module.local_size[1]);
    let gz = desc.batch_count.max(1);
    Ok(VulkanMlDispatchPlan {
        module,
        target,
        workgroups: [gx, gy, gz],
        stages: 1,
    })
}

/// Validates dimensions, batch count, and finite scalars for a [`GemmDesc`].
pub const fn validate_gemm_desc(desc: &GemmDesc) -> Result<(), MlLibError> {
    if desc.m == 0 || desc.n == 0 || desc.k == 0 {
        return Err(MlLibError::InvalidDimension {
            reason: "GEMM dimensions M, N, K must be non-zero",
        });
    }
    if desc.m > MAX_GEMM_DIM || desc.n > MAX_GEMM_DIM || desc.k > MAX_GEMM_DIM {
        return Err(MlLibError::InvalidDimension {
            reason: "GEMM dimension exceeds MAX_GEMM_DIM",
        });
    }
    if desc.batch_count == 0 {
        return Err(MlLibError::InvalidDimension {
            reason: "batch_count must be at least 1",
        });
    }
    if !desc.alpha.is_finite() || !desc.beta.is_finite() {
        return Err(MlLibError::NumericalFailure {
            reason: "GEMM alpha/beta must be finite",
        });
    }
    Ok(())
}

/// Selects cooperative-matrix execution when supported and aligned, otherwise
/// falls back cleanly to the portable Vulkan compute tiled pipeline.
pub fn select_gemm_pipeline(
    desc: &GemmDesc,
    support: CoopMatSupport,
) -> Result<GemmPipeline, MlLibError> {
    validate_gemm_desc(desc)?;
    let candidate = match desc.dtype {
        GemmDtype::F16
            if support.f16_f32_16x16x16 && desc.m >= 16 && desc.n >= 16 && desc.k >= 16 =>
        {
            Some(CoopMatShape {
                m: 16,
                n: 16,
                k: 16,
                a_elem: CoopMatElem::F16,
                b_elem: CoopMatElem::F16,
                c_elem: CoopMatElem::F32,
                result_elem: CoopMatElem::F32,
                scope: COOP_SCOPE_SUBGROUP,
            })
        }
        GemmDtype::Bf16
            if support.bf16_f32_16x16x16 && desc.m >= 16 && desc.n >= 16 && desc.k >= 16 =>
        {
            Some(CoopMatShape {
                m: 16,
                n: 16,
                k: 16,
                a_elem: CoopMatElem::BF16,
                b_elem: CoopMatElem::BF16,
                c_elem: CoopMatElem::F32,
                result_elem: CoopMatElem::F32,
                scope: COOP_SCOPE_SUBGROUP,
            })
        }
        GemmDtype::I8
            if support.i8_i32_16x16x32 && desc.m >= 16 && desc.n >= 16 && desc.k >= 32 =>
        {
            Some(CoopMatShape {
                m: 16,
                n: 16,
                k: 32,
                a_elem: CoopMatElem::I8,
                b_elem: CoopMatElem::I8,
                c_elem: CoopMatElem::I32,
                result_elem: CoopMatElem::I32,
                scope: COOP_SCOPE_SUBGROUP,
            })
        }
        _ => None,
    };

    if let Some(shape) = candidate
        && validate_coop_mat_shape(&shape).is_ok()
    {
        return Ok(GemmPipeline::CooperativeMatrix(shape));
    }
    Ok(GemmPipeline::VulkanComputeTiled)
}

/// Converts IEEE 754 binary16 bits (`u16`) to `f32`.
#[must_use]
pub fn f16_bits_to_f32(bits: u16) -> f32 {
    let sign = ((bits >> 15) as u32) << 31;
    let exp = (bits >> 10) & 0x1F;
    let frac = bits & 0x03FF;
    let out_bits = if exp == 0 {
        if frac == 0 {
            sign
        } else {
            let mut m = frac as u32;
            let mut e = 127i32 - 14;
            while (m & 0x0400) == 0 {
                m <<= 1;
                e -= 1;
            }
            m &= 0x03FF;
            sign | ((e as u32) << 23) | (m << 13)
        }
    } else if exp == 31 {
        sign | (0xFF << 23) | ((frac as u32) << 13)
    } else {
        let e = (exp as i32) - 15 + 127;
        sign | ((e as u32) << 23) | ((frac as u32) << 13)
    };
    f32::from_bits(out_bits)
}

/// Converts `f32` to IEEE 754 binary16 bits (`u16`) using round-half-away-from-zero
/// and flushing subnormal outputs to signed zero.
#[must_use]
pub fn f32_to_f16_bits(val: f32) -> u16 {
    let bits = val.to_bits();
    let sign = ((bits >> 31) as u16) << 15;
    let exp = ((bits >> 23) & 0xFF) as i32;
    let frac = bits & 0x007F_FFFF;
    if exp == 255 {
        return sign | 0x7C00 | if frac != 0 { 0x0200 } else { 0 };
    }
    let new_exp = exp - 127 + 15;
    if new_exp >= 31 {
        return sign | 0x7C00;
    }
    if new_exp <= 0 {
        return sign;
    }
    let rounded = frac + 0x1000;
    if rounded >= 0x0080_0000 {
        let bumped = new_exp + 1;
        if bumped >= 31 {
            sign | 0x7C00
        } else {
            sign | ((bumped as u16) << 10)
        }
    } else {
        sign | ((new_exp as u16) << 10) | ((rounded >> 13) as u16)
    }
}

/// Converts `bf16` bits (`u16`) to `f32`.
#[must_use]
pub const fn bf16_bits_to_f32(bits: u16) -> f32 {
    f32::from_bits((bits as u32) << 16)
}

/// Converts `f32` to `bf16` bits (`u16`) via truncation with rounding bias.
#[must_use]
pub const fn f32_to_bf16_bits(val: f32) -> u16 {
    let bits = val.to_bits();
    if val.is_nan() {
        return ((bits >> 16) as u16) | 0x0040;
    }
    (bits.wrapping_add(0x7FFF + ((bits >> 16) & 1)) >> 16) as u16
}

#[inline]
const fn pow2_f32(exp: i32) -> f32 {
    f32::from_bits(((127 + exp) as u32) << 23)
}

/// Converts FP8 E4M3 bits (`u8`) to `f32` (bias 7, 3 mantissa bits).
#[must_use]
pub fn fp8_e4m3_to_f32(bits: u8) -> f32 {
    let sign = if (bits & 0x80) != 0 { -1.0f32 } else { 1.0f32 };
    let exp = (bits >> 3) & 0x0F;
    let mant = bits & 0x07;
    if exp == 0 {
        sign * (mant as f32) * pow2_f32(-9)
    } else if exp == 15 && mant == 7 {
        f32::NAN
    } else {
        sign * (1.0 + (mant as f32) / 8.0) * pow2_f32((exp as i32) - 7)
    }
}

/// Converts FP8 E5M2 bits (`u8`) to `f32` (bias 15, 2 mantissa bits).
#[must_use]
pub fn fp8_e5m2_to_f32(bits: u8) -> f32 {
    let sign = if (bits & 0x80) != 0 { -1.0f32 } else { 1.0f32 };
    let exp = (bits >> 2) & 0x1F;
    let mant = bits & 0x03;
    if exp == 0 {
        sign * (mant as f32) * pow2_f32(-16)
    } else if exp == 31 {
        if mant == 0 {
            sign * f32::INFINITY
        } else {
            f32::NAN
        }
    } else {
        sign * (1.0 + (mant as f32) / 4.0) * pow2_f32((exp as i32) - 15)
    }
}

fn check_len(actual: usize, expected: usize) -> Result<(), MlLibError> {
    if actual < expected {
        Err(MlLibError::BufferLengthMismatch { actual, expected })
    } else {
        Ok(())
    }
}

fn checked_mul2(a: usize, b: usize) -> Result<usize, MlLibError> {
    a.checked_mul(b).ok_or(MlLibError::Overflow {
        reason: "matrix element count overflow",
    })
}

fn row_major_gemm_f32_core(
    desc: &GemmDesc,
    a: &[f32],
    b: &[f32],
    c: &mut [f32],
) -> Result<(), MlLibError> {
    let m = desc.m as usize;
    let n = desc.n as usize;
    let k = desc.k as usize;
    let a_len = checked_mul2(m, k)?;
    let b_len = checked_mul2(k, n)?;
    let c_len = checked_mul2(m, n)?;
    check_len(a.len(), a_len)?;
    check_len(b.len(), b_len)?;
    check_len(c.len(), c_len)?;

    for i in 0..m {
        for j in 0..n {
            let mut acc = 0.0f64;
            for p in 0..k {
                let av = match desc.trans_a {
                    MatOp::NoTrans => a[i * k + p],
                    MatOp::Trans => a[p * m + i],
                };
                let bv = match desc.trans_b {
                    MatOp::NoTrans => b[p * n + j],
                    MatOp::Trans => b[j * k + p],
                };
                acc += f64::from(av) * f64::from(bv);
            }
            let idx = i * n + j;
            c[idx] =
                (f64::from(desc.alpha) * acc + f64::from(desc.beta) * f64::from(c[idx])) as f32;
        }
    }
    Ok(())
}

/// CPU reference evaluator for row-major SGEMM (`C = alpha * op(A) * op(B) + beta * C`).
pub fn sgemm_ref(desc: &GemmDesc, a: &[f32], b: &[f32], c: &mut [f32]) -> Result<(), MlLibError> {
    validate_gemm_desc(desc)?;
    row_major_gemm_f32_core(desc, a, b, c)
}

/// CPU reference evaluator for strided batched SGEMM.
pub fn gemm_strided_batched_ref(
    desc: &GemmDesc,
    a: &[f32],
    stride_a: usize,
    b: &[f32],
    stride_b: usize,
    c: &mut [f32],
    stride_c: usize,
) -> Result<(), MlLibError> {
    validate_gemm_desc(desc)?;
    let m = desc.m as usize;
    let n = desc.n as usize;
    let k = desc.k as usize;
    let batches = desc.batch_count as usize;
    let a_mat = checked_mul2(m, k)?;
    let b_mat = checked_mul2(k, n)?;
    let c_mat = checked_mul2(m, n)?;
    for batch in 0..batches {
        let a_off = batch.checked_mul(stride_a).ok_or(MlLibError::Overflow {
            reason: "stride_a overflow",
        })?;
        let b_off = batch.checked_mul(stride_b).ok_or(MlLibError::Overflow {
            reason: "stride_b overflow",
        })?;
        let c_off = batch.checked_mul(stride_c).ok_or(MlLibError::Overflow {
            reason: "stride_c overflow",
        })?;
        let a_end = a_off.checked_add(a_mat).ok_or(MlLibError::Overflow {
            reason: "batch A slice overflow",
        })?;
        let b_end = b_off.checked_add(b_mat).ok_or(MlLibError::Overflow {
            reason: "batch B slice overflow",
        })?;
        let c_end = c_off.checked_add(c_mat).ok_or(MlLibError::Overflow {
            reason: "batch C slice overflow",
        })?;
        check_len(a.len(), a_end)?;
        check_len(b.len(), b_end)?;
        check_len(c.len(), c_end)?;
        row_major_gemm_f32_core(
            desc,
            &a[a_off..a_end],
            &b[b_off..b_end],
            &mut c[c_off..c_end],
        )?;
    }
    Ok(())
}

/// CPU reference evaluator for HGEMM (`f16` inputs, `f32` accumulation/output).
pub fn hgemm_ref(
    desc: &GemmDesc,
    a_f16: &[u16],
    b_f16: &[u16],
    c_f32: &mut [f32],
) -> Result<(), MlLibError> {
    validate_gemm_desc(desc)?;
    let a: Vec<f32> = a_f16.iter().copied().map(f16_bits_to_f32).collect();
    let b: Vec<f32> = b_f16.iter().copied().map(f16_bits_to_f32).collect();
    sgemm_ref(desc, &a, &b, c_f32)
}

/// CPU reference evaluator for BF16 GEMM (`bf16` inputs, `f32` accumulation/output).
pub fn bf16_gemm_ref(
    desc: &GemmDesc,
    a_bf16: &[u16],
    b_bf16: &[u16],
    c_f32: &mut [f32],
) -> Result<(), MlLibError> {
    validate_gemm_desc(desc)?;
    let a: Vec<f32> = a_bf16.iter().copied().map(bf16_bits_to_f32).collect();
    let b: Vec<f32> = b_bf16.iter().copied().map(bf16_bits_to_f32).collect();
    sgemm_ref(desc, &a, &b, c_f32)
}

/// CPU reference evaluator for FP8 GEMM (`E4M3` or `E5M2` inputs, `f32` accumulation/output).
pub fn fp8_gemm_ref(
    desc: &GemmDesc,
    a_fp8: &[u8],
    b_fp8: &[u8],
    c_f32: &mut [f32],
) -> Result<(), MlLibError> {
    validate_gemm_desc(desc)?;
    let conv: fn(u8) -> f32 = match desc.dtype {
        GemmDtype::Fp8E4m3 => fp8_e4m3_to_f32,
        GemmDtype::Fp8E5m2 => fp8_e5m2_to_f32,
        _ => {
            return Err(MlLibError::Unsupported {
                reason: "fp8_gemm_ref requires Fp8E4m3 or Fp8E5m2 dtype",
            });
        }
    };
    let a: Vec<f32> = a_fp8.iter().copied().map(conv).collect();
    let b: Vec<f32> = b_fp8.iter().copied().map(conv).collect();
    sgemm_ref(desc, &a, &b, c_f32)
}

/// CPU reference evaluator for INT8 GEMM (`i8` inputs, exact `i32` accumulation).
pub fn i8_gemm_ref(
    m: usize,
    n: usize,
    k: usize,
    a: &[i8],
    b: &[i8],
    c: &mut [i32],
) -> Result<(), MlLibError> {
    if m == 0 || n == 0 || k == 0 {
        return Err(MlLibError::InvalidDimension {
            reason: "INT8 GEMM dimensions must be non-zero",
        });
    }
    check_len(a.len(), checked_mul2(m, k)?)?;
    check_len(b.len(), checked_mul2(k, n)?)?;
    check_len(c.len(), checked_mul2(m, n)?)?;
    for i in 0..m {
        for j in 0..n {
            let mut acc = 0i32;
            for p in 0..k {
                acc = acc
                    .checked_add(i32::from(a[i * k + p]) * i32::from(b[p * n + j]))
                    .ok_or(MlLibError::Overflow {
                        reason: "INT8 GEMM accumulator overflow",
                    })?;
            }
            c[i * n + j] = acc;
        }
    }
    Ok(())
}

#[cfg(all(test, not(loom)))]
mod tests {
    use super::*;

    #[test]
    fn coopmat_selection_and_fallback() {
        let desc = GemmDesc {
            m: 16,
            n: 16,
            k: 16,
            trans_a: MatOp::NoTrans,
            trans_b: MatOp::NoTrans,
            dtype: GemmDtype::F16,
            batch_count: 1,
            alpha: 1.0,
            beta: 0.0,
        };
        let supported = CoopMatSupport {
            f16_f32_16x16x16: true,
            ..CoopMatSupport::default()
        };
        assert!(matches!(
            select_gemm_pipeline(&desc, supported).unwrap(),
            GemmPipeline::CooperativeMatrix(_)
        ));
        assert_eq!(
            select_gemm_pipeline(&desc, CoopMatSupport::default()).unwrap(),
            GemmPipeline::VulkanComputeTiled
        );
    }

    #[test]
    fn sgemm_hgemm_bf16_fp8_i8_and_batched_match_expected() {
        let desc = GemmDesc {
            m: 2,
            n: 2,
            k: 2,
            trans_a: MatOp::NoTrans,
            trans_b: MatOp::NoTrans,
            dtype: GemmDtype::F32,
            batch_count: 1,
            alpha: 1.0,
            beta: 0.0,
        };
        let a = [1.0f32, 2.0, 3.0, 4.0];
        let b = [5.0f32, 6.0, 7.0, 8.0];
        let mut c = [0.0f32; 4];
        sgemm_ref(&desc, &a, &b, &mut c).unwrap();
        assert_eq!(c, [19.0, 22.0, 43.0, 50.0]);

        let a_h: Vec<u16> = a.iter().copied().map(f32_to_f16_bits).collect();
        let b_h: Vec<u16> = b.iter().copied().map(f32_to_f16_bits).collect();
        let mut c_h = [0.0f32; 4];
        hgemm_ref(&desc, &a_h, &b_h, &mut c_h).unwrap();
        assert_eq!(c_h, [19.0, 22.0, 43.0, 50.0]);

        let a_bf: Vec<u16> = a.iter().copied().map(f32_to_bf16_bits).collect();
        let b_bf: Vec<u16> = b.iter().copied().map(f32_to_bf16_bits).collect();
        let mut c_bf = [0.0f32; 4];
        bf16_gemm_ref(&desc, &a_bf, &b_bf, &mut c_bf).unwrap();
        assert_eq!(c_bf, [19.0, 22.0, 43.0, 50.0]);

        // FP8 E4M3 0x38 == 1.0, 0x40 == 2.0
        let fp8_desc = GemmDesc {
            dtype: GemmDtype::Fp8E4m3,
            ..desc
        };
        let mut c_fp8 = [0.0f32; 4];
        fp8_gemm_ref(
            &fp8_desc,
            &[0x38, 0x40, 0x38, 0x40],
            &[0x38, 0x38, 0x40, 0x40],
            &mut c_fp8,
        )
        .unwrap();
        assert_eq!(c_fp8, [5.0, 5.0, 5.0, 5.0]);

        let mut c_i8 = [0i32; 4];
        i8_gemm_ref(2, 2, 2, &[1, 2, 3, 4], &[5, 6, 7, 8], &mut c_i8).unwrap();
        assert_eq!(c_i8, [19, 22, 43, 50]);

        let bdesc = GemmDesc {
            batch_count: 2,
            ..desc
        };
        let a2 = [1.0, 0.0, 0.0, 1.0, 2.0, 0.0, 0.0, 2.0];
        let b2 = [3.0, 4.0, 5.0, 6.0, 3.0, 4.0, 5.0, 6.0];
        let mut c2 = [0.0f32; 8];
        gemm_strided_batched_ref(&bdesc, &a2, 4, &b2, 4, &mut c2, 4).unwrap();
        assert_eq!(c2, [3.0, 4.0, 5.0, 6.0, 6.0, 8.0, 10.0, 12.0]);
    }

    #[test]
    fn gemm_vk_dispatch_selects_coopmat_or_fallback() {
        let desc = GemmDesc {
            m: 32,
            n: 32,
            k: 32,
            trans_a: MatOp::NoTrans,
            trans_b: MatOp::NoTrans,
            dtype: GemmDtype::F16,
            batch_count: 1,
            alpha: 1.0,
            beta: 0.0,
        };
        let mut sup = CoopMatSupport::default();
        let fallback = plan_gemm_vk_dispatch(&desc, sup, false).unwrap();
        assert_eq!(fallback.module.kind, VulkanMlKernelKind::GemmTiledF32);
        assert!(matches!(
            fallback.target,
            crate::vk_shaders::ExecutionTarget::CpuFallback { .. }
        ));

        sup.f16_f32_16x16x16 = true;
        let coop = plan_gemm_vk_dispatch(&desc, sup, true).unwrap();
        assert_eq!(coop.module.kind, VulkanMlKernelKind::GemmCoopMatF16F32);
        assert_eq!(coop.target, crate::vk_shaders::ExecutionTarget::VulkanSpirv);

        let fp8_desc = GemmDesc {
            dtype: GemmDtype::Fp8E4m3,
            ..desc
        };
        let fp8_plan = plan_gemm_vk_dispatch(&fp8_desc, sup, true).unwrap();
        assert_eq!(fp8_plan.module.kind, VulkanMlKernelKind::GemmTiledF32);
    }
}
