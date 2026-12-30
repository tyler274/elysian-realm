//! Zero-`kani::assume` bounded model-checking proofs for `elysian-cuda-ml-libs`.

use crate::abi::{
    LEDGER_COUNTER_MAX, LEDGER_FINALIZED_SHIFT, ML_LIBRARY_COUNT, default_library_catalog,
    ml_ledger_step, pack_ml_ledger, unpack_ml_ledger,
};
use crate::blas::{
    CoopMatSupport, GemmDesc, GemmDtype, MAX_GEMM_DIM, MatOp, select_gemm_pipeline,
    validate_gemm_desc,
};
use crate::nvrtc::{MAX_NVRTC_SOURCE_BYTES, NvrtcCompileOptions, validate_nvrtc_options};
use crate::rng::Philox4x32;
use crate::sparse_solver::{CsrMatrix, validate_csr};

#[kani::proof]
fn prove_library_catalog_complete_and_unique() {
    let catalog = default_library_catalog();
    assert_eq!(catalog.len(), ML_LIBRARY_COUNT);
    let mut seen: u8 = 0;
    for contract in catalog {
        let idx = contract.kind.index();
        assert!(idx < ML_LIBRARY_COUNT);
        let bit = 1u8 << idx;
        assert_eq!(seen & bit, 0);
        seen |= bit;
        assert!(!contract.name.is_empty());
        assert!(!contract.soname_cuda12.is_empty());
        assert!(!contract.soname_cuda13.is_empty());
        assert!(!contract.entry_points.is_empty());
    }
    assert_eq!(seen, 0xFF);
}

#[kani::proof]
fn prove_gemm_desc_and_pipeline_bounds() {
    let m: u32 = kani::any();
    let n: u32 = kani::any();
    let k: u32 = kani::any();
    let batch: u32 = kani::any();
    let dtype = match kani::any::<u8>() & 3 {
        0 => GemmDtype::F32,
        1 => GemmDtype::F16,
        2 => GemmDtype::Bf16,
        _ => GemmDtype::I8,
    };
    let desc = GemmDesc {
        m,
        n,
        k,
        trans_a: MatOp::NoTrans,
        trans_b: MatOp::NoTrans,
        dtype,
        batch_count: batch,
        alpha: 1.0,
        beta: 0.0,
    };
    let ok_expected = m > 0
        && n > 0
        && k > 0
        && m <= MAX_GEMM_DIM
        && n <= MAX_GEMM_DIM
        && k <= MAX_GEMM_DIM
        && batch > 0;
    assert_eq!(validate_gemm_desc(&desc).is_ok(), ok_expected);

    if ok_expected {
        let no_coop = select_gemm_pipeline(&desc, CoopMatSupport::default()).unwrap();
        assert_eq!(no_coop, crate::blas::GemmPipeline::VulkanComputeTiled);
    }
}

#[kani::proof]
fn prove_csr_validation_rejects_bad_structure() {
    let rows = (kani::any::<u8>() & 3) as usize;
    let cols = (kani::any::<u8>() & 3) as usize;
    let r0 = (kani::any::<u8>() & 3) as usize;
    let r1 = (kani::any::<u8>() & 3) as usize;
    let c0 = (kani::any::<u8>() & 3) as usize;
    let mat = CsrMatrix {
        rows,
        cols,
        row_ptr: vec![r0, r1],
        col_idx: vec![c0],
        values: vec![1.0],
    };
    if validate_csr(&mat).is_ok() {
        assert_eq!(rows, 1);
        assert!(cols > 0);
        assert_eq!(r0, 0);
        assert_eq!(r1, 1);
        assert!(c0 < cols);
    }
}

#[kani::proof]
fn prove_dispatch_ledger_pack_unpack_and_step() {
    let coop = (kani::any::<u32>() as u64) & LEDGER_COUNTER_MAX;
    let fallback = (kani::any::<u32>() as u64) & LEDGER_COUNTER_MAX;
    let errors = (kani::any::<u32>() as u64) & LEDGER_COUNTER_MAX;
    let finalized: bool = kani::any();

    let packed = pack_ml_ledger(coop, fallback, errors, finalized);
    let snap = unpack_ml_ledger(packed);
    assert_eq!(snap.coop_mat_dispatches, coop);
    assert_eq!(snap.fallback_dispatches, fallback);
    assert_eq!(snap.errors, errors);
    assert_eq!(snap.finalized, finalized);

    let lane = kani::any::<u8>() & 3;
    let fbit = 1u64 << LEDGER_FINALIZED_SHIFT;
    match ml_ledger_step(packed, lane) {
        None => {
            let full = match lane {
                0 => coop >= LEDGER_COUNTER_MAX,
                1 => fallback >= LEDGER_COUNTER_MAX,
                2 => errors >= LEDGER_COUNTER_MAX,
                _ => true,
            };
            assert!(finalized || lane > 2 || full);
        }
        Some(next) => {
            assert_eq!(packed & fbit, 0);
            assert_eq!(next & fbit, 0);
            let after = unpack_ml_ledger(next);
            assert_eq!(after.total(), snap.total() + 1);
        }
    }
}

#[kani::proof]
fn prove_nvrtc_options_validation() {
    let src_len: usize = kani::any();
    let major: u8 = kani::any();
    let minor: u8 = kani::any();
    let opts = NvrtcCompileOptions {
        spirv_version: (major, minor),
        allow_coop_matrix: kani::any(),
        strict_compat: kani::any(),
    };
    let expected_ok =
        src_len > 0 && src_len <= MAX_NVRTC_SOURCE_BYTES && major == 1 && (3..=6).contains(&minor);
    assert_eq!(validate_nvrtc_options(src_len, &opts).is_ok(), expected_ok);
}

#[kani::proof]
fn prove_rng_seed_invariants() {
    let seed: u64 = kani::any();
    let mut x1 = crate::rng::XorwowState::new(seed);
    let mut x2 = crate::rng::XorwowState::new(seed);
    assert_eq!(x1, x2);
    assert_eq!(x1.next_u32(), x2.next_u32());

    let p = Philox4x32::new(42);
    assert_eq!(p.generate([0, 0, 0, 1]), p.generate([0, 0, 0, 1]));
    assert_ne!(p.generate([0, 0, 0, 1]), p.generate([0, 0, 0, 2]));
}

#[kani::proof]
fn prove_spirv_header_validation_rejects_bad_magic_and_len() {
    let w0: u32 = kani::any();
    let w1: u32 = kani::any();
    let w3: u32 = kani::any();
    let words = [w0, w1, 0u32, w3, 0u32];
    let ok = crate::vk_shaders::validate_spirv_words(&words).is_ok();
    if ok {
        assert_eq!(w0, crate::vk_shaders::SPV_MAGIC);
        assert!(w1 >= 0x0001_0000 && w1 <= crate::vk_shaders::SPV_VERSION_1_6);
        assert!(w3 > 0);
    }
}

#[kani::proof]
fn prove_ml_shader_catalog_valid_and_unique() {
    let mut seen: u8 = 0;
    for kind in crate::vk_shaders::VulkanMlKernelKind::ALL {
        let idx = kind.index();
        assert!(idx < crate::vk_shaders::ML_SHADER_COUNT);
        let bit = 1u8 << idx;
        assert_eq!(seen & bit, 0);
        seen |= bit;
        assert!(kind.storage_bindings() > 0);
        assert!(kind.push_constant_words() > 0);
    }
    assert_eq!(seen, (1u8 << crate::vk_shaders::ML_SHADER_COUNT) - 1);
}

#[kani::proof]
fn prove_fft_stage_count_exact() {
    let shift: u8 = kani::any();
    let rank: u8 = kani::any();
    if shift <= 12 && rank >= 1 && rank <= 3 {
        let n = 1usize << shift;
        let stages = crate::fft::fft_stage_count(n, rank).unwrap();
        assert_eq!(stages, (shift as u32) * (rank as u32));
    }
}
