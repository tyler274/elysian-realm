//! Zero-`kani::assume` bounded proofs for `abi_dispatch`.

use crate::abi_dispatch::{
    AbiRouteKind, CudaAbiRequest, GPU_MAX_LAUNCH_DIM, GPU_MAX_VRAM_BYTES, GPU_MMIO_POISON_U32,
    GPU_MMIO_POISON_U64, GpuFenceOutcome, dispatch_cuda_abi, poll_gpu_fence_bounded,
    validate_vram_alloc,
};
use crate::cuda13_coopmat::CudaGeneration;

#[kani::proof]
fn kani_dispatch_rejects_poison_and_overflow() {
    let rt_tag: u8 = kani::any();
    let drv_tag: u8 = kani::any();
    let runtime_gen = match rt_tag % 3 {
        0 => CudaGeneration::Cuda11Legacy,
        1 => CudaGeneration::Cuda12,
        _ => CudaGeneration::Cuda13,
    };
    let driver_gen = match drv_tag % 3 {
        0 => CudaGeneration::Cuda11Legacy,
        1 => CudaGeneration::Cuda12,
        _ => CudaGeneration::Cuda13,
    };
    let req = CudaAbiRequest {
        runtime_gen,
        driver_gen,
        opcode: kani::any(),
        grid_x: kani::any(),
        block_x: kani::any(),
        has_cu130: kani::any(),
        has_legacy_compat: kani::any(),
    };
    if let Ok(route) = dispatch_cuda_abi(req) {
        assert_ne!(req.opcode, GPU_MMIO_POISON_U32);
        assert!(req.grid_x > 0 && req.grid_x <= GPU_MAX_LAUNCH_DIM);
        assert!(req.block_x > 0 && req.block_x <= GPU_MAX_LAUNCH_DIM);
        match route {
            AbiRouteKind::NativeCu130 => {
                assert_eq!(runtime_gen, CudaGeneration::Cuda13);
                assert_eq!(driver_gen, CudaGeneration::Cuda13);
                assert!(req.has_cu130);
            }
            AbiRouteKind::LegacyCompatShim => {
                assert!(req.has_legacy_compat);
                assert_ne!(runtime_gen, CudaGeneration::Cuda13);
            }
        }
    }
}

#[kani::proof]
fn kani_vram_alloc_never_overflows_or_exceeds_limit() {
    let req: u64 = kani::any();
    let used: u64 = kani::any();
    let limit: u64 = kani::any();
    if let Ok(next_used) = validate_vram_alloc(req, used, limit) {
        assert_ne!(req, GPU_MMIO_POISON_U64);
        assert_ne!(used, GPU_MMIO_POISON_U64);
        assert_ne!(limit, GPU_MMIO_POISON_U64);
        assert!(req > 0 && limit > 0 && limit <= GPU_MAX_VRAM_BYTES);
        assert_eq!(used.checked_add(req), Some(next_used));
        assert!(next_used <= limit);
    }
}

#[kani::proof]
#[kani::unwind(5)]
fn kani_gpu_fence_poll_bounded_and_poison_aborts() {
    let target: u32 = kani::any();
    let v0: u32 = kani::any();
    let v1: u32 = kani::any();
    let max_iters: u32 = if kani::any() { 0 } else { 3 };
    let mut calls = 0u32;
    let outcome = poll_gpu_fence_bounded(
        || {
            let v = if calls == 0 { v0 } else { v1 };
            calls += 1;
            v
        },
        target,
        max_iters,
    );
    assert!(calls <= max_iters);
    if max_iters == 0 {
        assert_eq!(outcome, GpuFenceOutcome::TimedOut);
    } else if v0 == GPU_MMIO_POISON_U32 {
        assert_eq!(outcome, GpuFenceOutcome::Poisoned);
        assert_eq!(calls, 1);
    }
}
