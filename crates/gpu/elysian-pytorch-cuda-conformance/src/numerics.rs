//! PyTorch `test_nn`, `test_linalg`, and `test_ops` numerical conformance
//! checks executing real `elysian-cuda-ml-libs` reference evaluators and
//! validating outputs with `elysian-cuda-ecosystem::tolerance`.

use elysian_cuda_ecosystem::tolerance::{ToleranceSpec, compare_f32_slice, compare_f64_slice};
use elysian_cuda_ml_libs::{
    ActivationKind, Complex64, Conv2dDesc, CoopMatSupport, CsrMatrix, GemmDesc, GemmDtype,
    GemmPipeline, MatOp, Philox4x32, XorwowState, activation_ref, avg_pool2d_ref, bf16_gemm_ref,
    blas::{f32_to_bf16_bits, f32_to_f16_bits},
    cholesky_factor_solve_ref, conv2d_nchw_ref, csr_spmv_ref, fft_1d_c2r, fft_1d_c64, fft_1d_r2c,
    fp8_gemm_ref, gemm_strided_batched_ref, hgemm_ref, i8_gemm_ref, layernorm_ref,
    lu_factor_solve_ref, max_pool2d_ref, qr_householder_ref, rmsnorm_ref, sdpa_ref,
    select_gemm_pipeline, sgemm_ref, softmax_ref, svd_jacobi_ref,
};

use crate::ConformanceError;

/// PyTorch-aligned conformance suite categories.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SuiteCategory {
    /// Allocator, stream, event, and CUDA Graph runtime checks (`test_cuda`).
    TestCuda,
    /// Neural-network operator checks (`test_nn`).
    TestNn,
    /// Linear algebra, GEMM, sparse, and solver checks (`test_linalg`).
    TestLinalg,
    /// FFT, PRNG, and tolerance guard checks (`test_ops`).
    TestOps,
    /// Triton and cuTile PTX-to-SPIR-V 1.5 lowering checks.
    TritonCutile,
}

impl SuiteCategory {
    /// Stable lowercase JSON identifier for this suite category.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::TestCuda => "test_cuda",
            Self::TestNn => "test_nn",
            Self::TestLinalg => "test_linalg",
            Self::TestOps => "test_ops",
            Self::TritonCutile => "triton_cutile",
        }
    }
}

/// Recorded result of one conformance check.
#[derive(Clone, Debug, PartialEq)]
pub struct CaseOutcome {
    /// Unique stable test case identifier.
    pub name: &'static str,
    /// Suite category owning this test case.
    pub category: SuiteCategory,
    /// True iff all assertions and numerical bounds passed.
    pub passed: bool,
    /// Maximum finite absolute error observed (`0.0` for non-numeric checks).
    pub max_abs_err: f64,
    /// Maximum finite relative error observed (`0.0` for non-numeric checks).
    pub max_rel_err: f64,
    /// Absolute tolerance bound used for verification.
    pub tolerance_atol: f64,
    /// Relative tolerance bound used for verification.
    pub tolerance_rtol: f64,
    /// Short deterministic diagnostic string.
    pub detail: &'static str,
}

fn check_f32(
    name: &'static str,
    category: SuiteCategory,
    actual: &[f32],
    expected: &[f32],
    spec: ToleranceSpec,
    detail: &'static str,
) -> Result<CaseOutcome, ConformanceError> {
    let report = compare_f32_slice(actual, expected, spec).map_err(|e| {
        ConformanceError::ToleranceFailure {
            case_name: name,
            detail: e.to_string(),
        }
    })?;
    Ok(CaseOutcome {
        name,
        category,
        passed: report.is_pass(),
        max_abs_err: report.max_abs_err,
        max_rel_err: report.max_rel_err,
        tolerance_atol: spec.atol,
        tolerance_rtol: spec.rtol,
        detail,
    })
}

fn check_f64(
    name: &'static str,
    category: SuiteCategory,
    actual: &[f64],
    expected: &[f64],
    spec: ToleranceSpec,
    detail: &'static str,
) -> Result<CaseOutcome, ConformanceError> {
    let report = compare_f64_slice(actual, expected, spec).map_err(|e| {
        ConformanceError::ToleranceFailure {
            case_name: name,
            detail: e.to_string(),
        }
    })?;
    Ok(CaseOutcome {
        name,
        category,
        passed: report.is_pass(),
        max_abs_err: report.max_abs_err,
        max_rel_err: report.max_rel_err,
        tolerance_atol: spec.atol,
        tolerance_rtol: spec.rtol,
        detail,
    })
}

fn map_ml_err(err: elysian_cuda_ml_libs::MlLibError) -> ConformanceError {
    ConformanceError::MlLibraryFailure {
        detail: err.to_string(),
    }
}

/// Runs PyTorch `test_nn` operator conformance checks against `elysian-cuda-ml-libs::dnn`.
pub fn run_test_nn_suite() -> Result<Vec<CaseOutcome>, ConformanceError> {
    let strict = ToleranceSpec::fp32_strict();
    let relaxed = ToleranceSpec::fp32_relaxed();
    let mut out = Vec::new();

    // 1. NCHW Conv2D (1x1x3x3 input with 2x2 sum kernel + bias).
    let desc = Conv2dDesc {
        n: 1,
        c_in: 1,
        h: 3,
        w: 3,
        c_out: 1,
        k_h: 2,
        k_w: 2,
        stride_h: 1,
        stride_w: 1,
        pad_h: 0,
        pad_w: 0,
    };
    let input = [1.0f32, 2.0, 3.0, 4.0, 5.0, 6.0, 7.0, 8.0, 9.0];
    let weight = [1.0f32, 1.0, 1.0, 1.0];
    let bias = [0.5f32];
    let conv = conv2d_nchw_ref(&desc, &input, &weight, Some(&bias)).map_err(map_ml_err)?;
    out.push(check_f32(
        "nn_conv2d_nchw_3x3",
        SuiteCategory::TestNn,
        &conv,
        &[12.5, 16.5, 24.5, 28.5],
        strict,
        "conv2d NCHW sum kernel with bias",
    )?);

    // 2. Softmax probability conservation + NaN rejection.
    let sm = softmax_ref(&[1.0, 2.0, 3.0, 4.0]).map_err(map_ml_err)?;
    let sm_sum: f64 = sm.iter().map(|&v| f64::from(v)).sum();
    let sm_nan_rejected = softmax_ref(&[1.0, f32::NAN]).is_err();
    out.push(CaseOutcome {
        name: "nn_softmax_conservation_and_nan_reject",
        category: SuiteCategory::TestNn,
        passed: (sm_sum - 1.0).abs() <= strict.atol && sm_nan_rejected,
        max_abs_err: (sm_sum - 1.0).abs(),
        max_rel_err: (sm_sum - 1.0).abs(),
        tolerance_atol: strict.atol,
        tolerance_rtol: strict.rtol,
        detail: "softmax sum == 1.0 and rejects NaN",
    });

    // 3. LayerNorm zero mean / unit variance.
    let ln = layernorm_ref(
        &[1.0, 2.0, 3.0, 4.0],
        &[1.0, 1.0, 1.0, 1.0],
        &[0.0, 0.0, 0.0, 0.0],
        1e-5,
    )
    .map_err(map_ml_err)?;
    let mean: f64 = ln.iter().map(|&v| f64::from(v)).sum::<f64>() / ln.len() as f64;
    let var: f64 = ln
        .iter()
        .map(|&v| {
            let d = f64::from(v) - mean;
            d * d
        })
        .sum::<f64>()
        / ln.len() as f64;
    out.push(CaseOutcome {
        name: "nn_layernorm_moments",
        category: SuiteCategory::TestNn,
        passed: mean.abs() <= relaxed.atol && (var - 1.0).abs() <= relaxed.atol,
        max_abs_err: mean.abs().max((var - 1.0).abs()),
        max_rel_err: (var - 1.0).abs(),
        tolerance_atol: relaxed.atol,
        tolerance_rtol: relaxed.rtol,
        detail: "layernorm output mean ~ 0, var ~ 1",
    });

    // 4. RMSNorm unit-RMS scaling.
    let rms = rmsnorm_ref(&[3.0, 4.0], &[1.0, 1.0], 0.0).map_err(map_ml_err)?;
    let rms_val = ((rms[0] * rms[0] + rms[1] * rms[1]) * 0.5).sqrt();
    out.push(check_f32(
        "nn_rmsnorm_unit_rms",
        SuiteCategory::TestNn,
        &[rms_val],
        &[1.0],
        strict,
        "rmsnorm normalizes RMS magnitude to 1.0",
    )?);

    // 5. Causal SDPA respects future-token masking.
    let q = [1.0f32, 0.0, 0.0, 1.0];
    let k = [1.0f32, 0.0, 0.0, 1.0];
    let v = [10.0f32, 20.0, 30.0, 40.0];
    let sdpa = sdpa_ref(2, 2, &q, &k, &v, true).map_err(map_ml_err)?;
    out.push(check_f32(
        "nn_sdpa_causal_mask",
        SuiteCategory::TestNn,
        &sdpa[..2],
        &[10.0, 20.0],
        strict,
        "causal SDPA row 0 sees only token 0",
    )?);

    // 6. Max/Avg pooling on 2x2 plane.
    let maxp = max_pool2d_ref(2, 2, 2, 2, 2, &[1.0, 5.0, 3.0, 2.0]).map_err(map_ml_err)?;
    let avgp = avg_pool2d_ref(2, 2, 2, 2, 2, &[1.0, 5.0, 3.0, 2.0]).map_err(map_ml_err)?;
    out.push(check_f32(
        "nn_pool2d_max_avg",
        SuiteCategory::TestNn,
        &[maxp[0], avgp[0]],
        &[5.0, 2.75],
        strict,
        "max_pool2d and avg_pool2d agree with exact values",
    )?);

    // 7. Activations (ReLU, GELU, SiLU, Sigmoid, Tanh) finite & anchored at 0.
    let zero_checks = [
        activation_ref(ActivationKind::Relu, &[-2.0, 0.0, 3.0])[0],
        activation_ref(ActivationKind::Relu, &[-2.0, 0.0, 3.0])[2],
        activation_ref(ActivationKind::Gelu, &[0.0])[0],
        activation_ref(ActivationKind::Silu, &[0.0])[0],
        activation_ref(ActivationKind::Sigmoid, &[0.0])[0],
        activation_ref(ActivationKind::Tanh, &[0.0])[0],
    ];
    out.push(check_f32(
        "nn_activations_anchors",
        SuiteCategory::TestNn,
        &zero_checks,
        &[0.0, 3.0, 0.0, 0.0, 0.5, 0.0],
        strict,
        "ReLU/GELU/SiLU/Sigmoid/Tanh anchor checks",
    )?);

    Ok(out)
}

/// Runs PyTorch `test_linalg` conformance checks against `elysian-cuda-ml-libs::{blas, sparse_solver}`.
pub fn run_test_linalg_suite() -> Result<Vec<CaseOutcome>, ConformanceError> {
    let strict = ToleranceSpec::fp32_strict();
    let fp16_tol = ToleranceSpec::fp16_default();
    let f64_tol =
        ToleranceSpec::new(1e-9, 1e-9).map_err(|e| ConformanceError::ToleranceFailure {
            case_name: "linalg_init",
            detail: e.to_string(),
        })?;
    let mut out = Vec::new();

    // 1. Cooperative-matrix vs portable tiled fallback selection.
    let desc16 = GemmDesc {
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
    let coop_pipe = select_gemm_pipeline(
        &desc16,
        CoopMatSupport {
            f16_f32_16x16x16: true,
            ..CoopMatSupport::default()
        },
    )
    .map_err(map_ml_err)?;
    let fb_pipe = select_gemm_pipeline(&desc16, CoopMatSupport::default()).map_err(map_ml_err)?;
    out.push(CaseOutcome {
        name: "linalg_coopmat_pipeline_selection",
        category: SuiteCategory::TestLinalg,
        passed: matches!(coop_pipe, GemmPipeline::CooperativeMatrix(_))
            && matches!(fb_pipe, GemmPipeline::VulkanComputeTiled),
        max_abs_err: 0.0,
        max_rel_err: 0.0,
        tolerance_atol: 0.0,
        tolerance_rtol: 0.0,
        detail: "coopmat selected when supported, tiled fallback otherwise",
    });

    // 2. SGEMM 2x2.
    let gdesc = GemmDesc {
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
    sgemm_ref(&gdesc, &a, &b, &mut c).map_err(map_ml_err)?;
    out.push(check_f32(
        "linalg_sgemm_2x2",
        SuiteCategory::TestLinalg,
        &c,
        &[19.0, 22.0, 43.0, 50.0],
        strict,
        "SGEMM 2x2 matches analytical product",
    )?);

    // 3. Strided batched GEMM (batch_count = 2).
    let bdesc = GemmDesc {
        batch_count: 2,
        ..gdesc
    };
    let ba = [1.0f32, 0.0, 0.0, 1.0, 2.0, 0.0, 0.0, 2.0];
    let bb = [3.0f32, 4.0, 5.0, 6.0, 3.0, 4.0, 5.0, 6.0];
    let mut bc = [0.0f32; 8];
    gemm_strided_batched_ref(&bdesc, &ba, 4, &bb, 4, &mut bc, 4).map_err(map_ml_err)?;
    out.push(check_f32(
        "linalg_batched_sgemm",
        SuiteCategory::TestLinalg,
        &bc,
        &[3.0, 4.0, 5.0, 6.0, 6.0, 8.0, 10.0, 12.0],
        strict,
        "strided batched GEMM matches per-batch identity/scale",
    )?);

    // 4. HGEMM & BF16 GEMM round-trip.
    let a_f16: Vec<u16> = a.iter().copied().map(f32_to_f16_bits).collect();
    let b_f16: Vec<u16> = b.iter().copied().map(f32_to_f16_bits).collect();
    let mut c_f16 = [0.0f32; 4];
    hgemm_ref(
        &GemmDesc {
            dtype: GemmDtype::F16,
            ..gdesc
        },
        &a_f16,
        &b_f16,
        &mut c_f16,
    )
    .map_err(map_ml_err)?;
    out.push(check_f32(
        "linalg_hgemm_2x2",
        SuiteCategory::TestLinalg,
        &c_f16,
        &[19.0, 22.0, 43.0, 50.0],
        fp16_tol,
        "HGEMM 2x2 matches within FP16 tolerance",
    )?);

    let a_bf16: Vec<u16> = a.iter().copied().map(f32_to_bf16_bits).collect();
    let b_bf16: Vec<u16> = b.iter().copied().map(f32_to_bf16_bits).collect();
    let mut c_bf16 = [0.0f32; 4];
    bf16_gemm_ref(
        &GemmDesc {
            dtype: GemmDtype::Bf16,
            ..gdesc
        },
        &a_bf16,
        &b_bf16,
        &mut c_bf16,
    )
    .map_err(map_ml_err)?;
    out.push(check_f32(
        "linalg_bf16_gemm_2x2",
        SuiteCategory::TestLinalg,
        &c_bf16,
        &[19.0, 22.0, 43.0, 50.0],
        fp16_tol,
        "BF16 GEMM 2x2 matches within tolerance",
    )?);

    // 5. FP8 E4M3 (1.0 = 0x38, 2.0 = 0x40) & INT8 GEMM.
    let mut c_fp8 = [0.0f32; 4];
    fp8_gemm_ref(
        &GemmDesc {
            dtype: GemmDtype::Fp8E4m3,
            ..gdesc
        },
        &[0x38, 0x38, 0x40, 0x38],
        &[0x38, 0x00, 0x00, 0x38],
        &mut c_fp8,
    )
    .map_err(map_ml_err)?;
    out.push(check_f32(
        "linalg_fp8_e4m3_gemm",
        SuiteCategory::TestLinalg,
        &c_fp8,
        &[1.0, 1.0, 2.0, 1.0],
        fp16_tol,
        "FP8 E4M3 identity GEMM matches",
    )?);

    let mut c_i8 = [0i32; 4];
    i8_gemm_ref(2, 2, 2, &[1, 2, 3, 4], &[1, 0, 0, 1], &mut c_i8).map_err(map_ml_err)?;
    out.push(CaseOutcome {
        name: "linalg_i8_gemm_exact",
        category: SuiteCategory::TestLinalg,
        passed: c_i8 == [1, 2, 3, 4],
        max_abs_err: 0.0,
        max_rel_err: 0.0,
        tolerance_atol: 0.0,
        tolerance_rtol: 0.0,
        detail: "INT8 identity GEMM exact",
    });

    // 6. LU & Cholesky solves on symmetric positive-definite 2x2.
    let spd = [4.0f64, 1.0, 1.0, 3.0];
    let rhs = [1.0f64, 2.0];
    let x_lu = lu_factor_solve_ref(2, &spd, &rhs).map_err(map_ml_err)?;
    let x_ch = cholesky_factor_solve_ref(2, &spd, &rhs).map_err(map_ml_err)?;
    out.push(check_f64(
        "linalg_lu_vs_cholesky",
        SuiteCategory::TestLinalg,
        &x_lu,
        &x_ch,
        f64_tol,
        "LU and Cholesky SPD solves agree",
    )?);

    // 7. QR factorization orthogonality & reconstruction.
    let mat = [1.0f64, 1.0, 0.0, 1.0];
    let (q, r) = qr_householder_ref(2, 2, &mat).map_err(map_ml_err)?;
    let recon = [
        q[0] * r[0] + q[1] * r[2],
        q[0] * r[1] + q[1] * r[3],
        q[2] * r[0] + q[3] * r[2],
        q[2] * r[1] + q[3] * r[3],
    ];
    out.push(check_f64(
        "linalg_qr_reconstruction",
        SuiteCategory::TestLinalg,
        &recon,
        &mat,
        f64_tol,
        "QR reconstruction matches input matrix",
    )?);

    // 8. SVD singular values on diagonal matrix (Jacobi output order is unspecified).
    let (_u, mut s, _vt) = svd_jacobi_ref(2, 2, &[3.0, 0.0, 0.0, 5.0]).map_err(map_ml_err)?;
    s.sort_by(|a, b| b.total_cmp(a));
    out.push(check_f64(
        "linalg_svd_diagonal",
        SuiteCategory::TestLinalg,
        &s,
        &[5.0, 3.0],
        f64_tol,
        "SVD singular values (sorted descending) match [5.0, 3.0]",
    )?);

    // 9. CSR SpMV.
    let csr = CsrMatrix {
        rows: 2,
        cols: 2,
        row_ptr: vec![0, 1, 2],
        col_idx: vec![0, 1],
        values: vec![2.0, 3.0],
    };
    let mut y = [0.0f64; 2];
    csr_spmv_ref(&csr, 1.0, &[4.0, 5.0], 0.0, &mut y).map_err(map_ml_err)?;
    out.push(check_f64(
        "linalg_csr_spmv",
        SuiteCategory::TestLinalg,
        &y,
        &[8.0, 15.0],
        f64_tol,
        "CSR SpMV diagonal product exact",
    )?);

    Ok(out)
}

/// Runs PyTorch `test_ops` conformance checks against FFT, PRNG, and tolerance guards.
pub fn run_test_ops_suite() -> Result<Vec<CaseOutcome>, ConformanceError> {
    let f64_tol =
        ToleranceSpec::new(1e-9, 1e-9).map_err(|e| ConformanceError::ToleranceFailure {
            case_name: "ops_init",
            detail: e.to_string(),
        })?;
    let mut out = Vec::new();

    // 1. Complex 1D FFT forward + inverse round-trip.
    let signal = [
        Complex64 { re: 1.0, im: 0.0 },
        Complex64 { re: 2.0, im: -1.0 },
        Complex64 { re: 0.0, im: 3.0 },
        Complex64 { re: -1.0, im: 2.0 },
    ];
    let freq = fft_1d_c64(&signal, false).map_err(map_ml_err)?;
    let back = fft_1d_c64(&freq, true).map_err(map_ml_err)?;
    let back_vals: Vec<f64> = back.iter().flat_map(|c| [c.re, c.im]).collect();
    let orig_vals: Vec<f64> = signal.iter().flat_map(|c| [c.re, c.im]).collect();
    out.push(check_f64(
        "ops_fft_1d_c64_roundtrip",
        SuiteCategory::TestOps,
        &back_vals,
        &orig_vals,
        f64_tol,
        "FFT 1D complex forward+inverse round-trip",
    )?);

    // 2. Real-to-complex + complex-to-real round-trip.
    let real = [0.5f64, 1.5, -0.5, 2.5];
    let half = fft_1d_r2c(&real).map_err(map_ml_err)?;
    let recon = fft_1d_c2r(&half, real.len()).map_err(map_ml_err)?;
    out.push(check_f64(
        "ops_fft_1d_r2c_c2r_roundtrip",
        SuiteCategory::TestOps,
        &recon,
        &real,
        f64_tol,
        "FFT 1D r2c+c2r round-trip",
    )?);

    // 3. Philox4x32 determinism & counter independence + XORWOW progression.
    let p_a = Philox4x32::new(42).uniform_f64([0, 0, 0, 1]);
    let p_b = Philox4x32::new(42).uniform_f64([0, 0, 0, 1]);
    let p_c = Philox4x32::new(42).uniform_f64([0, 0, 0, 2]);
    let mut xorwow = XorwowState::new(7);
    let x1 = xorwow.next_u32();
    let x2 = xorwow.next_u32();
    let rng_ok =
        p_a == p_b && p_a != p_c && p_a.iter().all(|&v| (0.0..1.0).contains(&v)) && x1 != x2;
    out.push(CaseOutcome {
        name: "ops_prng_philox_xorwow",
        category: SuiteCategory::TestOps,
        passed: rng_ok,
        max_abs_err: 0.0,
        max_rel_err: 0.0,
        tolerance_atol: 0.0,
        tolerance_rtol: 0.0,
        detail: "Philox4x32 deterministic in [0,1), counter-independent, XORWOW advances",
    });

    // 4. ToleranceSpec rejects negative/NaN/Inf fail-closed.
    let tol_ok = ToleranceSpec::new(-1.0, 0.0).is_err()
        && ToleranceSpec::new(f64::NAN, 0.0).is_err()
        && ToleranceSpec::new(0.0, f64::INFINITY).is_err();
    out.push(CaseOutcome {
        name: "ops_tolerance_fail_closed",
        category: SuiteCategory::TestOps,
        passed: tol_ok,
        max_abs_err: 0.0,
        max_rel_err: 0.0,
        tolerance_atol: 0.0,
        tolerance_rtol: 0.0,
        detail: "ToleranceSpec rejects negative, NaN, and Inf bounds",
    });

    Ok(out)
}
