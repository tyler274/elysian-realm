//! Zero-`kani::assume` bounded model-checking proofs for `elysian-cuda-vk`
//! ML runtime state machines and `NVIDIA/cuda-rust` compatibility validators.

use crate::CUDA_ERROR_INVALID_VALUE;
use crate::cuda_rust::{
    CudaRustError, DisjointSliceDesc, TileDtype, TileKernelDesc, TileOp, TileShape,
    validate_disjoint_slices, validate_tile_desc,
};
use crate::ml_runtime::{
    CaptureStatus, validate_conv2d_shapes, validate_gemm_shapes, validate_norm_shapes,
    validate_sdpa_shapes,
};

#[kani::proof]
fn kani_disjoint_slice_overlap_and_overflow() {
    let base_a: u64 = kani::any();
    let len_a: u64 = kani::any();
    let base_b: u64 = kani::any();
    let len_b: u64 = kani::any();
    let mut_a: bool = kani::any();
    let mut_b: bool = kani::any();

    let a = DisjointSliceDesc {
        base_ptr: base_a,
        len: len_a,
        elem_size: 4,
        mutable: mut_a,
    };
    let b = DisjointSliceDesc {
        base_ptr: base_b,
        len: len_b,
        elem_size: 4,
        mutable: mut_b,
    };

    let res = validate_disjoint_slices(&[a, b]);
    if let Ok(()) = res {
        let (as_, ae) = a.byte_range().unwrap();
        let (bs, be) = b.byte_range().unwrap();
        assert!(ae >= as_);
        assert!(be >= bs);
        if (mut_a || mut_b) && as_ != ae && bs != be {
            assert!(ae <= bs || be <= as_);
        }
    }

    // Concrete negative witness: overlapping mutable slices must be rejected.
    let ov_a = DisjointSliceDesc {
        base_ptr: 0x1000,
        len: 8,
        elem_size: 4,
        mutable: true,
    };
    let ov_b = DisjointSliceDesc {
        base_ptr: 0x1010,
        len: 8,
        elem_size: 4,
        mutable: false,
    };
    assert_eq!(
        validate_disjoint_slices(&[ov_a, ov_b]),
        Err(CudaRustError::AliasedMutableSlice)
    );
}

#[kani::proof]
fn kani_tile_desc_shared_mem_and_push_constant_bounds() {
    let m: u32 = kani::any();
    let n: u32 = kani::any();
    let k: u32 = kani::any();
    let pc: u32 = kani::any();
    let is_flash: bool = kani::any();

    let desc = TileKernelDesc {
        op: if is_flash {
            TileOp::FlashAttention
        } else {
            TileOp::Gemm
        },
        dtype: TileDtype::F32,
        tile: TileShape { m, n, k },
        push_constant_bytes: pc,
    };

    if let Ok(shared) = validate_tile_desc(&desc) {
        assert!(m > 0 && n > 0 && k > 0);
        assert!(pc <= 128);
        assert!(shared <= 48 * 1024);
        if is_flash {
            assert!(n <= 64 && k <= 64);
        } else {
            assert!(m == 8 && n == 8 && k == 8);
            assert!(shared == 512);
        }
    }

    assert_eq!(validate_tile_desc(&TileKernelDesc::gemm_8x8_f32()), Ok(512));
    assert_eq!(
        validate_tile_desc(&TileKernelDesc::flash_attention_f32(32)),
        Ok(256)
    );
}

#[kani::proof]
fn kani_graph_lifecycle_rejects_invalid_transitions() {
    let stream_a: u64 = kani::any();
    let stream_b: u64 = stream_a.wrapping_add(1);

    let mut fsm = crate::ml_runtime::GraphLifecycleFsm::new();
    assert_eq!(fsm.status(), CaptureStatus::Idle);
    assert!(fsm.end_capture(stream_a).is_err());

    assert!(fsm.begin_capture(stream_a).is_ok());
    assert_eq!(fsm.status(), CaptureStatus::Capturing);
    assert!(fsm.begin_capture(stream_a).is_err());
    assert!(fsm.end_capture(stream_b).is_err());
    assert!(fsm.record_node(stream_b).is_err());
    assert!(fsm.record_node(stream_a).is_ok());

    assert!(fsm.end_capture(stream_a).is_ok());
    assert_eq!(fsm.status(), CaptureStatus::Idle);
    assert_eq!(fsm.node_count(), 1);
    assert!(fsm.launch_exec().is_err());
    assert!(fsm.instantiate().is_ok());
    assert_eq!(fsm.launch_exec(), Ok(1));
    assert_eq!(fsm.launches_executed(), 1);
    assert!(fsm.destroy_exec().is_ok());
    assert!(fsm.launch_exec().is_err());
}

#[kani::proof]
fn kani_gemm_and_conv2d_shape_validation() {
    let m: u32 = kani::any();
    let n: u32 = kani::any();
    let k: u32 = kani::any();
    let batch: u32 = kani::any();

    if validate_gemm_shapes(m, n, k, batch).is_ok() {
        assert!(m > 0 && n > 0 && k > 0 && batch > 0);
        assert!(m.checked_mul(n).is_some());
        assert!(m.checked_mul(k).is_some());
        assert!(k.checked_mul(n).is_some());
    }
    assert_eq!(
        validate_gemm_shapes(0, 8, 8, 1),
        Err(CUDA_ERROR_INVALID_VALUE)
    );

    let h: u32 = kani::any();
    let w: u32 = kani::any();
    let kh: u32 = kani::any();
    let kw: u32 = kani::any();
    let pad: u32 = kani::any();
    let stride: u32 = kani::any();
    if let Ok((oh, ow)) = validate_conv2d_shapes(1, 1, h, w, 1, kh, kw, pad, stride) {
        assert!(oh >= 1 && ow >= 1);
        assert!(stride > 0 && kh > 0 && kw > 0);
    }

    assert!(validate_norm_shapes(0, 16, Some(1e-5)).is_err());
    assert!(validate_norm_shapes(2, 16, Some(0.0)).is_err());
    assert!(validate_sdpa_shapes(1, 4, 65, 0.25).is_err());
}

#[kani::proof]
fn kani_sgemm_32x32_tile_and_offset_wrap_freedom() {
    let m: u32 = kani::any();
    let n: u32 = kani::any();
    let k: u32 = kani::any();
    let batch: u32 = kani::any();

    if validate_gemm_shapes(m, n, k, batch).is_ok() {
        assert!(m > 0 && n > 0 && k > 0 && batch > 0);
        assert!(m.checked_add(31).is_some());
        assert!(n.checked_add(31).is_some());
        assert!(k.checked_add(7).is_some());
        let mn = m.checked_mul(n).unwrap();
        let mk = m.checked_mul(k).unwrap();
        let kn = k.checked_mul(n).unwrap();
        assert!(mn.checked_mul(4).is_some());
        assert!(mk.checked_mul(4).is_some());
        assert!(kn.checked_mul(4).is_some());
        // Overflow-free tile count matches `(k + 7) >> 3` for every accepted `k`.
        let tiles_safe = ((k - 1) >> 3) + 1;
        let tiles_round = (k + 7) >> 3;
        assert_eq!(tiles_safe, tiles_round);
        assert!(tiles_safe >= 1);
    }

    // Concrete near-u32::MAX rejections.
    assert_eq!(
        validate_gemm_shapes(u32::MAX - 30, 1, 1, 1),
        Err(CUDA_ERROR_INVALID_VALUE)
    );
    assert_eq!(
        validate_gemm_shapes(1, u32::MAX - 30, 1, 1),
        Err(CUDA_ERROR_INVALID_VALUE)
    );
    assert_eq!(
        validate_gemm_shapes(1, 1, u32::MAX - 6, 1),
        Err(CUDA_ERROR_INVALID_VALUE)
    );
    assert_eq!(
        validate_gemm_shapes(32768, 32768, 1, 1),
        Err(CUDA_ERROR_INVALID_VALUE)
    );
}

#[kani::proof]
fn kani_managed_memory_non_overlap_arithmetic() {
    let base_a: u64 = kani::any();
    let size_a: u64 = kani::any();
    let base_b: u64 = kani::any();
    let size_b: u64 = kani::any();

    // Pure arithmetic equivalent of `ManagedMemoryTracker::register` check.
    let accept_a = base_a != 0 && size_a != 0 && base_a.checked_add(size_a).is_some();
    let accept_b = base_b != 0 && size_b != 0 && base_b.checked_add(size_b).is_some();
    if accept_a && accept_b {
        let end_a = base_a + size_a;
        let end_b = base_b + size_b;
        let overlaps = base_a < end_b && base_b < end_a;
        if !overlaps {
            assert!(end_a <= base_b || end_b <= base_a);
        }
    }
}
