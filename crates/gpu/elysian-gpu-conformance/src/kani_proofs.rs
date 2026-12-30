//! Zero-`kani::assume` bounded model-checking proofs for `elysian-gpu-conformance`.

use crate::bench_schema::{BenchVerdict, DmabufNvmeSample, evaluate_bench_gate};
use crate::cuda_sdk::{MAX_STATIC_SMEM_BYTES, MAX_THREADS_PER_BLOCK, validate_launch_config};
use crate::igt_kms::{ContentType, HdcpProp, HdcpVector, eval_hdcp_vector};
use crate::spirv_val::validate_spirv_module;
use crate::vk_cts::{MAX_WORKGROUP_INVOCATIONS, validate_timeline_signal, validate_workgroup_size};

#[kani::proof]
#[kani::unwind(10)]
fn kani_spirv_val_never_panics_on_bounded_words() {
    let words: [u32; 8] = kani::any();
    let _ = validate_spirv_module(&words);
}

#[kani::proof]
fn kani_vk_cts_and_cuda_bounds_sound() {
    let x: u32 = kani::any();
    let y: u32 = kani::any();
    let z: u32 = kani::any();
    let smem: u32 = kani::any();
    let cur: u64 = kani::any();
    let next: u64 = kani::any();

    if let Ok(inv) = validate_workgroup_size(x, y, z) {
        assert!(inv > 0 && inv <= MAX_WORKGROUP_INVOCATIONS);
    }
    if let Ok(threads) = validate_launch_config([1, 1, 1], [x, y, z], smem) {
        assert!(threads > 0 && threads <= MAX_THREADS_PER_BLOCK);
        assert!(smem <= MAX_STATIC_SMEM_BYTES);
    }
    if let Ok(v) = validate_timeline_signal(cur, next) {
        assert!(v == next && next > cur);
    }
}

#[kani::proof]
fn kani_igt_hdcp_fail_closed() {
    let version: u8 = kani::any();
    let is_type1: bool = kani::any();
    let srm_revoked: bool = kani::any();
    let cp_irq: bool = kani::any();
    let vec = HdcpVector {
        version,
        content_type: if is_type1 {
            ContentType::Type1
        } else {
            ContentType::Type0
        },
        srm_revoked,
        cp_irq,
        expected: HdcpProp::Desired,
    };
    let got = eval_hdcp_vector(&vec);
    if srm_revoked || cp_irq || (is_type1 && version != 22 && version != 23) {
        assert_eq!(got, HdcpProp::Desired);
    }
}

#[kani::proof]
fn kani_bench_gate_sound() {
    let bytes: u8 = kani::any();
    let p2p: u8 = kani::any();
    let bounce: u8 = kani::any();
    let min_sp: u16 = kani::any();
    let sample = DmabufNvmeSample {
        bytes: u64::from(bytes),
        p2p_latency_ns: u64::from(p2p),
        bounce_latency_ns: u64::from(bounce),
        min_speedup_permille: u64::from(min_sp),
    };
    match evaluate_bench_gate(&sample) {
        BenchVerdict::Pass { speedup_permille } => {
            assert!(bytes > 0 && p2p > 0 && bounce > 0);
            assert!(speedup_permille >= u64::from(min_sp));
        }
        BenchVerdict::Regressed { speedup_permille } => {
            assert!(speedup_permille < u64::from(min_sp));
        }
        BenchVerdict::InvalidSample => {
            assert!(bytes == 0 || p2p == 0 || bounce == 0);
        }
    }
}
