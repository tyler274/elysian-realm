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

#[kani::proof]
fn kani_sbt_layout_aligned_and_non_overlapping() {
    use crate::rt_pipeline::{SbtProperties, compute_sbt_layout};

    let handle_size: u16 = kani::any();
    let h_pow: u8 = kani::any();
    let b_pow: u8 = kani::any();
    let miss_cnt: u16 = kani::any();
    let hit_cnt: u16 = kani::any();
    let call_cnt: u16 = kani::any();

    let h_align = 1u64 << (h_pow % 8);
    let b_align = 1u64 << (b_pow % 8);
    let hs = u64::from(handle_size);
    let props = SbtProperties {
        shader_group_handle_size: hs,
        shader_group_handle_alignment: h_align,
        shader_group_base_alignment: b_align,
        max_ray_dispatch_invocation_count: 1 << 30,
        max_ray_recursion_depth: 4,
    };
    if let Ok(layout) = compute_sbt_layout(
        props,
        1,
        u64::from(miss_cnt),
        u64::from(hit_cnt),
        u64::from(call_cnt),
    ) {
        assert!(hs > 0);
        assert_eq!(layout.raygen.size, layout.raygen.stride);
        assert_eq!(layout.raygen.stride % h_align, 0);
        assert!(layout.raygen.stride >= hs);
        assert_eq!(layout.raygen.offset % b_align, 0);
        assert_eq!(layout.miss.offset % b_align, 0);
        assert_eq!(layout.hit.offset % b_align, 0);
        assert_eq!(layout.callable.offset % b_align, 0);
        assert!(layout.miss.offset >= layout.raygen.offset + layout.raygen.size);
        assert!(layout.hit.offset >= layout.miss.offset + layout.miss.size);
        assert!(layout.callable.offset >= layout.hit.offset + layout.hit.size);
        assert!(layout.total_bytes >= layout.callable.offset + layout.callable.size);
    }
}

#[kani::proof]
fn kani_vendor_tile_selection_always_valid() {
    use crate::coop_matrix::select_vendor_tile;
    use crate::extensions::ExtVendor;

    let vendor_tag: u8 = kani::any();
    let arch_gen: u8 = kani::any();
    let avail: u64 = kani::any();
    let vendor = match vendor_tag % 5 {
        0 => ExtVendor::Khr,
        1 => ExtVendor::Ext,
        2 => ExtVendor::Nvidia,
        3 => ExtVendor::Intel,
        _ => ExtVendor::Amd,
    };
    if let Some(tile) = select_vendor_tile(vendor, arch_gen, avail) {
        assert!(tile.validate().is_ok());
    }
}
