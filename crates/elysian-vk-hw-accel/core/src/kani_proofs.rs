//! Zero-`kani::assume` formal proofs for `elysian-vk-hw-accel-core` (`DAB-750`).

use crate::coop_matrix::{
    ComponentType, CoopMatrixError, CoopMatrixTile, Scope, compute_gemm_sizes,
};
use crate::extensions::{ALL_EXTENSIONS, resolve_dependency_closure};
use crate::ray_query::{AsError, RayDesc, compute_as_sizes};

#[kani::proof]
fn kani_coop_matrix_tile_alignment_and_buffer_bounds() {
    let m: u32 = kani::any();
    let n: u32 = kani::any();
    let k: u32 = kani::any();
    let tile = CoopMatrixTile {
        m,
        n,
        k,
        a_type: ComponentType::Float16,
        b_type: ComponentType::Float16,
        c_type: ComponentType::Float32,
        scope: Scope::Subgroup,
    };
    if tile.validate().is_err() {
        assert_eq!(
            compute_gemm_sizes(tile, 64, 64, 64),
            Err(tile.validate().unwrap_err())
        );
        return;
    }
    let s = compute_gemm_sizes(tile, k as usize, n as usize, n as usize)
        .expect("valid tile with tight strides must size cleanly");
    assert_eq!(s.a_bytes, (m as usize) * (k as usize) * 2);
    assert_eq!(s.b_bytes, (k as usize) * (n as usize) * 2);
    assert_eq!(s.c_bytes, (m as usize) * (n as usize) * 4);
    assert_eq!(
        compute_gemm_sizes(tile, 0, n as usize, n as usize),
        Err(CoopMatrixError::InvalidStride)
    );
}

#[kani::proof]
fn kani_as_sizing_alignment_and_overflow_safety() {
    let raw_as: u64 = kani::any();
    let raw_scratch: u64 = kani::any();
    let align_pow: u32 = kani::any();
    let scratch_align = 1u64 << (align_pow % 16);
    match compute_as_sizes(raw_as, raw_scratch, scratch_align) {
        Ok(sz) => {
            assert!(sz.as_bytes >= raw_as);
            assert_eq!(sz.as_bytes % 256, 0);
            assert!(sz.scratch_bytes >= raw_scratch);
            assert_eq!(sz.scratch_bytes % scratch_align, 0);
        }
        Err(AsError::Overflow) => {
            let as_ov = raw_as.checked_add(255).is_none();
            let sc_ov = raw_scratch.checked_add(scratch_align - 1).is_none();
            assert!(as_ov || sc_ov);
        }
        Err(_) => panic!("unexpected error for power-of-two align"),
    }
}

#[kani::proof]
fn kani_ray_desc_validation_rejects_invalid_rays() {
    let tmin: f32 = kani::any();
    let tmax: f32 = kani::any();
    let dx: f32 = kani::any();
    let ray = RayDesc {
        origin: [0.0, 0.0, 0.0],
        direction: [dx, 0.0, -1.0],
        tmin,
        tmax,
    };
    if ray.validate().is_ok() {
        assert!(tmin.is_finite() && tmax.is_finite() && dx.is_finite());
        assert!(tmin >= 0.0 && tmax >= tmin);
    }

    let bad_zero = RayDesc {
        origin: [0.0, 0.0, 0.0],
        direction: [0.0, 0.0, 0.0],
        tmin: 0.0,
        tmax: 10.0,
    };
    assert_eq!(bad_zero.validate(), Err(AsError::ZeroDirection));
}

#[kani::proof]
fn kani_extension_dependency_closure_sound() {
    let requested: u64 = kani::any();
    let available: u64 = kani::any();
    let valid_bits = (1u64 << ALL_EXTENSIONS.len()) - 1;
    let req = requested & valid_bits;
    let avail = available & valid_bits;
    if let Ok(closure) = resolve_dependency_closure(req, avail) {
        assert_eq!(closure.enabled_mask & req, req);
        assert_eq!(closure.enabled_mask & avail, closure.enabled_mask);
        assert!(closure.is_dependency_closed());
    }
}
