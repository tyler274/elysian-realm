//! Zero-`kani::assume` formal verification proofs for Track `27D` (`DAB-548` / `DAB-549`).

use crate::cuda_conformance::{
    CUDA_ALLOC_ALIGN, Dim3, GpuDeviceSpec, LaunchConfig, align_up_256, checked_thread_count,
    validate_launch,
};
use crate::diff_oracle::{
    BPS_SCALE, OracleVerdict, RegressionBudget, combine_verdicts, evaluate_latency,
    evaluate_throughput, percentile_index_bps,
};
use crate::p2p_dmabuf::{P2P_PAGE_SIZE, is_strict_zero_copy, range_valid_page_aligned};
use crate::tts_audio::{MAX_TTS_SAMPLES, compute_canonical_header, is_supported_sample_rate};

#[kani::proof]
fn proof_cuda_launch_bounds_checked() {
    let spec = GpuDeviceSpec::rtx_5090_sm120();
    let cfg = LaunchConfig {
        grid: Dim3 {
            x: kani::any(),
            y: kani::any(),
            z: kani::any(),
        },
        block: Dim3 {
            x: kani::any(),
            y: kani::any(),
            z: kani::any(),
        },
        shared_mem_bytes: kani::any(),
        stream_id: kani::any(),
    };
    if let Ok(threads) = validate_launch(&spec, &cfg) {
        assert!(threads > 0 && threads <= spec.max_threads_per_block);
        assert_eq!(checked_thread_count(cfg.block), Some(threads));
        assert!(cfg.shared_mem_bytes <= spec.max_shared_mem_per_block);
        assert!(cfg.stream_id < crate::cuda_conformance::MAX_CUDA_STREAMS);
    }
}

#[kani::proof]
fn proof_cuda_align_up_256_sound() {
    let sz: u64 = kani::any();
    if let Some(aligned) = align_up_256(sz) {
        assert!(aligned >= sz);
        assert_eq!(aligned % CUDA_ALLOC_ALIGN, 0);
        assert!(aligned - sz < CUDA_ALLOC_ALIGN);
    } else {
        assert!(sz > u64::MAX - (CUDA_ALLOC_ALIGN - 1));
    }
}

#[kani::proof]
fn proof_dmabuf_range_and_zero_copy_gate() {
    let offset: u64 = kani::any();
    let len: u64 = kani::any();
    let total: u64 = kani::any();
    if range_valid_page_aligned(offset, len, total) {
        assert!(len > 0);
        assert_eq!(offset % P2P_PAGE_SIZE, 0);
        assert_eq!(len % P2P_PAGE_SIZE, 0);
        let end = offset.checked_add(len).unwrap();
        assert!(end <= total);
    }

    let uses_bounce: bool = kani::any();
    let peer_bar: bool = kani::any();
    assert_eq!(
        is_strict_zero_copy(uses_bounce, peer_bar),
        !uses_bounce && peer_bar
    );
}

#[kani::proof]
fn proof_wav_header_checked_arithmetic() {
    let rate: u32 = kani::any();
    let channels: u16 = kani::any();
    let samples: usize = kani::any();
    if let Ok(hdr) = compute_canonical_header(rate, channels, samples) {
        assert!(is_supported_sample_rate(rate));
        assert_eq!(channels, 1);
        assert!(samples > 0 && samples <= MAX_TTS_SAMPLES);
        assert_eq!(hdr.audio_format, 1);
        assert_eq!(hdr.bits_per_sample, 16);
        assert_eq!(hdr.block_align, 2);
        assert_eq!(hdr.byte_rate, rate * 2);
        assert_eq!(hdr.data_bytes as usize, samples * 2);
        assert_eq!(hdr.riff_size, 36 + hdr.data_bytes);
    }
}

#[kani::proof]
fn proof_diff_oracle_verdicts_and_percentiles() {
    let len = kani::any::<u16>() as usize;
    let q = kani::any::<u16>() as u64;
    if let Some(idx) = percentile_index_bps(len, q) {
        assert!(len > 0);
        assert!(q > 0 && q <= BPS_SCALE);
        assert!(idx < len);
    }

    let budget = RegressionBudget {
        warn_regression_bps: 500,
        fail_regression_bps: 1_000,
    };
    let cand_val: u64 = kani::any();
    // Exact zero-reference and zero-candidate paths always return Incomplete.
    assert_eq!(
        evaluate_latency(0, cand_val, budget),
        OracleVerdict::Incomplete
    );
    assert_eq!(
        evaluate_latency(cand_val, 0, budget),
        OracleVerdict::Incomplete
    );
    assert_eq!(
        evaluate_throughput(0, cand_val, budget),
        OracleVerdict::Incomplete
    );
    assert_eq!(
        evaluate_throughput(cand_val, 0, budget),
        OracleVerdict::Incomplete
    );

    // Concrete boundary checks against non-power-of-two reference 100 and overflow edge.
    const MAX_PASS_CAND: u64 = (i64::MAX as u64) / 100 + 100;
    assert_eq!(evaluate_latency(100, 99, budget), OracleVerdict::Pass);
    assert_eq!(evaluate_latency(100, 105, budget), OracleVerdict::Pass);
    assert_eq!(evaluate_latency(100, 106, budget), OracleVerdict::Warn);
    assert_eq!(evaluate_latency(100, 110, budget), OracleVerdict::Warn);
    assert_eq!(evaluate_latency(100, 111, budget), OracleVerdict::Fail);
    assert_eq!(evaluate_latency(100, u64::MAX, budget), OracleVerdict::Fail);
    assert_eq!(evaluate_throughput(100, 89, budget), OracleVerdict::Fail);
    assert_eq!(evaluate_throughput(100, 90, budget), OracleVerdict::Warn);
    assert_eq!(evaluate_throughput(100, 94, budget), OracleVerdict::Warn);
    assert_eq!(evaluate_throughput(100, 95, budget), OracleVerdict::Pass);
    assert_eq!(
        evaluate_throughput(100, MAX_PASS_CAND, budget),
        OracleVerdict::Pass
    );
    assert_eq!(
        evaluate_throughput(100, MAX_PASS_CAND + 1, budget),
        OracleVerdict::Fail
    );
    assert_eq!(
        evaluate_throughput(100, u64::MAX, budget),
        OracleVerdict::Fail
    );

    // Exhaustive inverted-budget fail-closed check.
    let bad_budget = RegressionBudget {
        warn_regression_bps: 1_001,
        fail_regression_bps: 1_000,
    };
    let nonzero = kani::any::<u16>().saturating_add(1) as u64;
    assert_eq!(
        evaluate_latency(100, nonzero, bad_budget),
        OracleVerdict::Fail
    );
    assert_eq!(
        evaluate_throughput(100, nonzero, bad_budget),
        OracleVerdict::Fail
    );

    // Exhaustive lattice monotonicity over all 16 (OracleVerdict, OracleVerdict) pairs.
    let a_sel: u8 = kani::any();
    let b_sel: u8 = kani::any();
    let map_v = |s: u8| match s & 3 {
        0 => OracleVerdict::Pass,
        1 => OracleVerdict::Warn,
        2 => OracleVerdict::Incomplete,
        _ => OracleVerdict::Fail,
    };
    let va = map_v(a_sel);
    let vb = map_v(b_sel);
    let vc = combine_verdicts(va, vb);
    if va == OracleVerdict::Fail || vb == OracleVerdict::Fail {
        assert_eq!(vc, OracleVerdict::Fail);
    }
    if va == OracleVerdict::Pass && vb == OracleVerdict::Pass {
        assert_eq!(vc, OracleVerdict::Pass);
    }
}
