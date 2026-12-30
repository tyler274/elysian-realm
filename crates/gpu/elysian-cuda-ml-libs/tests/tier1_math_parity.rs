//! Tier-1 numeric parity tests across all CUDA math/ML library families
//! (`cuBLAS`/`cuBLASLt`, `cuDNN`, `cuFFT`, `cuSPARSE`, `cuSOLVER`, `cuRAND`,
//! and `NCCL`) versus deterministic CPU reference evaluators (`DAB-1607`).

use elysian_cuda_ml_libs::nccl::{
    NCCL_API_VERSION, NCCL_EXPORTS, NCCL_MAX_RANKS, NCCL_SONAME, NcclCollectiveKind, NcclCommDesc,
    NcclDataType, NcclReduceOp, nccl_allgather_f32_ref, nccl_allreduce_f32_ref,
    nccl_broadcast_f32_ref, nccl_reduce_f32_ref, nccl_reduce_scatter_f32_ref,
    plan_nccl_vk_dispatch, validate_nccl_desc,
};
use elysian_cuda_ml_libs::{
    ActivationKind, Complex64, Conv2dDesc, CoopMatSupport, CsrMatrix, ExecutionTarget, GemmDesc,
    GemmDtype, GemmPipeline, MatOp, MlLibError, MlLibraryKind, Philox4x32, XorwowState,
    activation_ref, cholesky_factor_solve_ref, conv2d_nchw_ref, csr_spmv_ref,
    default_library_catalog, fft_1d_c2r, fft_1d_c64, fft_1d_r2c, fft_1d_radix2_staged_ref,
    flash_attention_tiled_ref, layernorm_ref, lu_factor_solve_ref, plan_gemm_vk_dispatch,
    rmsnorm_ref, sdpa_ref, select_gemm_pipeline, sgemm_ref, softmax_ref,
};

fn approx_eq(a: f32, b: f32, tol: f32) -> bool {
    (a - b).abs() <= tol
}

#[test]
fn cublas_coopmat_selection_and_sgemm_parity() {
    let cat = default_library_catalog();
    assert_eq!(cat.len(), 8);
    assert_eq!(cat[0].kind, MlLibraryKind::Cublas);
    assert!(cat[0].uses_coop_matrix);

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
    let support = CoopMatSupport {
        f16_f32_16x16x16: true,
        bf16_f32_16x16x16: false,
        i8_i32_16x16x32: false,
    };
    let pipe = select_gemm_pipeline(&desc, support).expect("select coopmat pipeline");
    assert!(matches!(pipe, GemmPipeline::CooperativeMatrix(_)));

    let plan = plan_gemm_vk_dispatch(&desc, support, false).expect("plan gemm");
    assert!(matches!(plan.target, ExecutionTarget::CpuFallback { .. }));

    // 2x2 SGEMM parity: [[1,2],[3,4]] * [[5,6],[7,8]] = [[19,22],[43,50]]
    let sgemm_desc = GemmDesc {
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
    let mut c = [0.0f32; 4];
    sgemm_ref(
        &sgemm_desc,
        &[1.0, 2.0, 3.0, 4.0],
        &[5.0, 6.0, 7.0, 8.0],
        &mut c,
    )
    .expect("sgemm");
    for (got, exp) in c.iter().zip([19.0f32, 22.0, 43.0, 50.0]) {
        assert!(approx_eq(*got, exp, 1e-5));
    }
}

#[test]
fn cudnn_conv_attention_norm_and_activation_parity() {
    let conv_desc = Conv2dDesc {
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
    let weight = [1.0f32, 0.0, 0.0, 1.0];
    let out = conv2d_nchw_ref(&conv_desc, &input, &weight, None).expect("conv2d");
    assert_eq!(out, vec![6.0, 8.0, 12.0, 14.0]);

    // Tiled FlashAttention must match naive SDPA numerically.
    let q = [0.5f32, -0.25, 0.1, 0.8, 0.3, -0.4, 0.6, 0.2];
    let k = [0.2f32, 0.7, -0.1, 0.4, 0.5, 0.2, -0.3, 0.9];
    let v = [1.0f32, 0.0, 0.0, 1.0, 0.5, -0.5, 0.25, 0.75];
    let naive = sdpa_ref(2, 4, &q, &k, &v, false).expect("sdpa");
    let tiled = flash_attention_tiled_ref(2, 4, 1, &q, &k, &v, false).expect("flash");
    for (a, b) in naive.iter().zip(tiled.iter()) {
        assert!(approx_eq(*a, *b, 1e-5));
    }

    let sm = softmax_ref(&[1.0f32, 2.0, 3.0]).expect("softmax");
    let sum: f32 = sm.iter().sum();
    assert!(approx_eq(sum, 1.0, 1e-5));

    let gamma = [1.0f32; 4];
    let beta = [0.0f32; 4];
    let ln = layernorm_ref(&[1.0f32, 2.0, 3.0, 4.0], &gamma, &beta, 1e-5).expect("layernorm");
    let mean: f32 = ln.iter().sum::<f32>() / (ln.len() as f32);
    assert!(approx_eq(mean, 0.0, 1e-4));

    let rn = rmsnorm_ref(&[3.0f32, 4.0], &[1.0f32, 1.0f32], 0.0).expect("rmsnorm");
    let rms = (rn.iter().map(|x| x * x).sum::<f32>() / 2.0).sqrt();
    assert!(approx_eq(rms, 1.0, 1e-4));

    let act = activation_ref(ActivationKind::Relu, &[-2.0f32, 0.0, 3.0]);
    assert_eq!(act, vec![0.0, 0.0, 3.0]);
}

#[test]
fn cufft_cusparse_cusolver_and_curand_parity() {
    let signal = [1.0f64, 2.0, -1.0, 0.5, 3.0, -2.5, 0.25, 4.0];
    let spec = fft_1d_r2c(&signal).expect("r2c");
    let recovered = fft_1d_c2r(&spec, signal.len()).expect("c2r");
    for (a, b) in signal.iter().zip(recovered.iter()) {
        assert!((*a - *b).abs() < 1e-9);
    }

    let c_in: Vec<Complex64> = signal.iter().map(|&re| Complex64 { re, im: 0.0 }).collect();
    let direct = fft_1d_c64(&c_in, false).expect("fft_1d_c64");
    let staged = fft_1d_radix2_staged_ref(&c_in, false).expect("staged");
    for (a, b) in direct.iter().zip(staged.iter()) {
        assert!((a.re - b.re).abs() < 1e-9 && (a.im - b.im).abs() < 1e-9);
    }

    // CSR SpMV: [[2,0],[0,5]] * [3,4] = [6,20]
    let csr = CsrMatrix {
        rows: 2,
        cols: 2,
        row_ptr: vec![0, 1, 2],
        col_idx: vec![0, 1],
        values: vec![2.0, 5.0],
    };
    let mut y = [0.0f64; 2];
    csr_spmv_ref(&csr, 1.0, &[3.0, 4.0], 0.0, &mut y).expect("spmv");
    assert_eq!(y, [6.0, 20.0]);

    // SPD solve: [[4,1],[1,3]] * x = [1,2] -> x = [1/11, 7/11]
    let a = [4.0f64, 1.0, 1.0, 3.0];
    let b = [1.0f64, 2.0];
    let x_lu = lu_factor_solve_ref(2, &a, &b).expect("lu");
    let x_ch = cholesky_factor_solve_ref(2, &a, &b).expect("chol");
    for (u, c) in x_lu.iter().zip(x_ch.iter()) {
        assert!((*u - *c).abs() < 1e-9);
    }

    // RNG determinism
    let p1 = Philox4x32::new(42);
    let p2 = Philox4x32::new(42);
    assert_eq!(p1.generate([0, 1, 2, 3]), p2.generate([0, 1, 2, 3]));
    let mut x1 = XorwowState::new(7);
    let mut x2 = XorwowState::new(7);
    assert_eq!(x1.next_u32(), x2.next_u32());
}

#[test]
fn nccl_collectives_and_bounds_validation() {
    assert_eq!(NCCL_SONAME, "libnccl.so.2");
    assert_eq!(NCCL_API_VERSION, 22105);
    assert!(NCCL_EXPORTS.contains(&"ncclAllReduce"));

    let r0 = [1.0f32, 2.0, 3.0, 4.0];
    let r1 = [5.0f32, 6.0, 7.0, 8.0];
    let ranks: [&[f32]; 2] = [&r0, &r1];

    assert_eq!(
        nccl_allreduce_f32_ref(&ranks, NcclReduceOp::Sum).unwrap(),
        vec![6.0, 8.0, 10.0, 12.0]
    );
    assert_eq!(
        nccl_allreduce_f32_ref(&ranks, NcclReduceOp::Prod).unwrap(),
        vec![5.0, 12.0, 21.0, 32.0]
    );
    assert_eq!(
        nccl_allreduce_f32_ref(&ranks, NcclReduceOp::Min).unwrap(),
        vec![1.0, 2.0, 3.0, 4.0]
    );
    assert_eq!(
        nccl_allreduce_f32_ref(&ranks, NcclReduceOp::Max).unwrap(),
        vec![5.0, 6.0, 7.0, 8.0]
    );
    assert_eq!(
        nccl_allreduce_f32_ref(&ranks, NcclReduceOp::Avg).unwrap(),
        vec![3.0, 4.0, 5.0, 6.0]
    );
    assert_eq!(
        nccl_allgather_f32_ref(&ranks).unwrap(),
        vec![1.0, 2.0, 3.0, 4.0, 5.0, 6.0, 7.0, 8.0]
    );
    assert_eq!(nccl_broadcast_f32_ref(&ranks, 1).unwrap(), r1.to_vec());
    assert_eq!(
        nccl_reduce_f32_ref(&ranks, 0, NcclReduceOp::Sum).unwrap(),
        vec![6.0, 8.0, 10.0, 12.0]
    );
    assert_eq!(
        nccl_reduce_scatter_f32_ref(&ranks, NcclReduceOp::Sum).unwrap(),
        vec![6.0, 8.0, 10.0, 12.0]
    );

    let desc = NcclCommDesc {
        num_ranks: 2,
        count: 4,
        root: 0,
        dtype: NcclDataType::Float32,
        op: NcclReduceOp::Sum,
        kind: NcclCollectiveKind::AllReduce,
    };
    validate_nccl_desc(&desc).expect("valid desc");
    let plan = plan_nccl_vk_dispatch(&desc, false).expect("plan");
    assert_eq!(plan.stages, 2);
    assert!(matches!(plan.target, ExecutionTarget::CpuFallback { .. }));

    // Out-of-bounds ranks must fail closed.
    let bad = NcclCommDesc {
        num_ranks: NCCL_MAX_RANKS + 1,
        ..desc
    };
    assert!(matches!(
        validate_nccl_desc(&bad),
        Err(MlLibError::InvalidDimension { .. })
    ));

    // Uneven ReduceScatter count must fail closed.
    let uneven = NcclCommDesc {
        kind: NcclCollectiveKind::ReduceScatter,
        count: 3,
        ..desc
    };
    assert!(matches!(
        validate_nccl_desc(&uneven),
        Err(MlLibError::InvalidDimension { .. })
    ));
}
