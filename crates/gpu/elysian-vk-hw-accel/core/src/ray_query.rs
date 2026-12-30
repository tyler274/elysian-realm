//! Ray-query geometry sizing, ray validation, Moller-Trumbore CPU reference,
//! and pure-safe SPIR-V 1.6 `SPV_KHR_ray_query` shader emitter.

use crate::spirv::SpirvBuilder;
use alloc::vec::Vec;

/// Ray description validated before `OpRayQueryInitializeKHR`.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct RayDesc {
    /// Ray origin `[x, y, z]`.
    pub origin: [f32; 3],
    /// Ray direction `[dx, dy, dz]`.
    pub direction: [f32; 3],
    /// Minimum intersection distance (`>= 0`).
    pub tmin: f32,
    /// Maximum intersection distance (`>= tmin`).
    pub tmax: f32,
}

impl RayDesc {
    /// Validates finite origin/direction, non-zero direction, and `0 <= tmin <= tmax`.
    pub fn validate(&self) -> Result<(), AsError> {
        for &v in self.origin.iter().chain(self.direction.iter()) {
            if !v.is_finite() {
                return Err(AsError::NonFiniteRayParam);
            }
        }
        if !self.tmin.is_finite() || !self.tmax.is_finite() {
            return Err(AsError::NonFiniteRayParam);
        }
        if self.tmin < 0.0 || self.tmax < self.tmin {
            return Err(AsError::InvalidRayInterval);
        }
        let d2 = self.direction[0] * self.direction[0]
            + self.direction[1] * self.direction[1]
            + self.direction[2] * self.direction[2];
        if !d2.is_finite() || d2 <= 0.0 {
            return Err(AsError::ZeroDirection);
        }
        Ok(())
    }
}

/// Single triangle geometry used for BLAS verification.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct TriangleGeometry {
    /// Vertex 0.
    pub v0: [f32; 3],
    /// Vertex 1.
    pub v1: [f32; 3],
    /// Vertex 2.
    pub v2: [f32; 3],
}

/// Errors returned by acceleration-structure sizing and ray validation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AsError {
    /// Alignment was zero or not a power of two.
    InvalidAlignment,
    /// Arithmetic overflow during alignment/size calculation.
    Overflow,
    /// Ray contained NaN or infinity.
    NonFiniteRayParam,
    /// Ray had `tmin < 0` or `tmax < tmin`.
    InvalidRayInterval,
    /// Ray direction had zero length.
    ZeroDirection,
}

/// Aligned BLAS/TLAS buffer and scratch sizes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AsBufferSizing {
    /// Aligned acceleration-structure backing buffer size (256B aligned per Vulkan spec).
    pub as_bytes: u64,
    /// Aligned build scratch buffer size (`scratch_align` aligned).
    pub scratch_bytes: u64,
    /// Scratch buffer alignment (`minAccelerationStructureScratchOffsetAlignment`).
    pub scratch_align: u64,
}

/// Aligns `size` up to `align` (must be power of two, `>= 1`) with overflow checking.
pub const fn align_up_u64(size: u64, align: u64) -> Result<u64, AsError> {
    if align == 0 || !align.is_power_of_two() {
        return Err(AsError::InvalidAlignment);
    }
    let mask = align - 1;
    match size.checked_add(mask) {
        Some(padded) => Ok(padded & !mask),
        None => Err(AsError::Overflow),
    }
}

/// Computes aligned AS backing and scratch sizes honoring Vulkan alignment rules.
pub const fn compute_as_sizes(
    raw_as_size: u64,
    raw_scratch_size: u64,
    scratch_align: u64,
) -> Result<AsBufferSizing, AsError> {
    let as_bytes = match align_up_u64(raw_as_size, 256) {
        Ok(v) => v,
        Err(e) => return Err(e),
    };
    let scratch_bytes = match align_up_u64(raw_scratch_size, scratch_align) {
        Ok(v) => v,
        Err(e) => return Err(e),
    };
    Ok(AsBufferSizing {
        as_bytes,
        scratch_bytes,
        scratch_align,
    })
}

/// Moller-Trumbore CPU reference ray-triangle intersection returning hit distance `t`.
pub fn cpu_intersect_triangle(
    ray: &RayDesc,
    tri: &TriangleGeometry,
) -> Result<Option<f32>, AsError> {
    ray.validate()?;
    let sub = |a: [f32; 3], b: [f32; 3]| [a[0] - b[0], a[1] - b[1], a[2] - b[2]];
    let cross = |a: [f32; 3], b: [f32; 3]| {
        [
            a[1] * b[2] - a[2] * b[1],
            a[2] * b[0] - a[0] * b[2],
            a[0] * b[1] - a[1] * b[0],
        ]
    };
    let dot = |a: [f32; 3], b: [f32; 3]| a[0] * b[0] + a[1] * b[1] + a[2] * b[2];

    let e1 = sub(tri.v1, tri.v0);
    let e2 = sub(tri.v2, tri.v0);
    let h = cross(ray.direction, e2);
    let det = dot(e1, h);
    if det.abs() < 1e-7 {
        return Ok(None);
    }
    let inv_det = 1.0 / det;
    let s = sub(ray.origin, tri.v0);
    let u = inv_det * dot(s, h);
    if !(0.0..=1.0).contains(&u) {
        return Ok(None);
    }
    let q = cross(s, e1);
    let v = inv_det * dot(ray.direction, q);
    if v < 0.0 || u + v > 1.0 {
        return Ok(None);
    }
    let t = inv_det * dot(e2, q);
    if t >= ray.tmin && t <= ray.tmax {
        Ok(Some(t))
    } else {
        Ok(None)
    }
}

/// Emits a valid SPIR-V 1.6 compute shader performing one hardware ray-triangle
/// query against a TLAS using `SPV_KHR_ray_query`.
///
/// Descriptor set 0 bindings:
/// - binding 0: `accelerationStructureEXT tlas`
/// - binding 1: `struct RayInput { vec4 origin_tmin; vec4 dir_tmax; } rays[]`
/// - binding 2: `struct HitOutput { uint hit_type; float t; } hits[]`
#[must_use]
pub fn emit_ray_query_spirv() -> Vec<u32> {
    let mut b = SpirvBuilder::new();
    // Capabilities.
    b.capability(1); // Shader
    b.capability(4472); // RayQueryKHR
    // Extensions.
    b.extension("SPV_KHR_ray_query");
    // Memory model: Logical GLSL450.
    b.memory_model(0, 1);

    let void_t = b.id();
    let fn_t = b.id();
    let bool_t = b.id();
    let u32_t = b.id();
    let f32_t = b.id();
    let vec3_f32 = b.id();
    let vec4_f32 = b.id();
    let vec3_u32 = b.id();
    let as_t = b.id();
    let rq_t = b.id();

    let ray_in_st = b.id();
    let arr_ray_in = b.id();
    let rays_buf_st = b.id();
    let hit_out_st = b.id();
    let arr_hit_out = b.id();
    let hits_buf_st = b.id();

    let ptr_uc_as = b.id();
    let ptr_sb_rays = b.id();
    let ptr_sb_hits = b.id();
    let ptr_sb_f32 = b.id();
    let ptr_sb_u32 = b.id();
    let ptr_in_vec3u = b.id();
    let ptr_in_u32 = b.id();
    let ptr_fn_rq = b.id();

    let var_tlas = b.id();
    let var_rays = b.id();
    let var_hits = b.id();
    let var_gid = b.id();
    let main_fn = b.id();

    let c_u32_0 = b.id();
    let c_u32_1 = b.id();
    let c_u32_2 = b.id();
    let c_u32_3 = b.id();
    let c_cull_all = b.id();
    let c_ray_flags = b.id();
    let c_committed = b.id();

    // Entry point & execution mode.
    b.entry_point(5, main_fn, "main", &[var_tlas, var_rays, var_hits, var_gid]);
    b.execution_mode(main_fn, 17, &[1, 1, 1]); // LocalSize 1 1 1

    // Decorations.
    b.decorate(var_gid, 11, &[28]); // BuiltIn GlobalInvocationId
    b.member_decorate(ray_in_st, 0, 35, &[0]); // origin_tmin
    b.member_decorate(ray_in_st, 1, 35, &[16]); // dir_tmax
    b.decorate(arr_ray_in, 6, &[32]);
    b.decorate(rays_buf_st, 2, &[]);
    b.member_decorate(rays_buf_st, 0, 35, &[0]);

    b.member_decorate(hit_out_st, 0, 35, &[0]); // hit_type
    b.member_decorate(hit_out_st, 1, 35, &[4]); // t
    b.decorate(arr_hit_out, 6, &[8]);
    b.decorate(hits_buf_st, 2, &[]);
    b.member_decorate(hits_buf_st, 0, 35, &[0]);

    b.decorate(var_tlas, 34, &[0]);
    b.decorate(var_tlas, 33, &[0]);
    b.decorate(var_rays, 34, &[0]);
    b.decorate(var_rays, 33, &[1]);
    b.decorate(var_hits, 34, &[0]);
    b.decorate(var_hits, 33, &[2]);

    // Types & constants.
    b.type_op(19, &[void_t]);
    b.type_op(33, &[fn_t, void_t]);
    b.type_op(20, &[bool_t]);
    b.type_op(21, &[u32_t, 32, 0]);
    b.type_op(22, &[f32_t, 32]);
    b.type_op(23, &[vec3_f32, f32_t, 3]);
    b.type_op(23, &[vec4_f32, f32_t, 4]);
    b.type_op(23, &[vec3_u32, u32_t, 3]);
    b.type_op(5341, &[as_t]); // OpTypeAccelerationStructureKHR
    b.type_op(4472, &[rq_t]); // OpTypeRayQueryKHR

    b.type_op(30, &[ray_in_st, vec4_f32, vec4_f32]);
    b.type_op(29, &[arr_ray_in, ray_in_st]);
    b.type_op(30, &[rays_buf_st, arr_ray_in]);

    b.type_op(30, &[hit_out_st, u32_t, f32_t]);
    b.type_op(29, &[arr_hit_out, hit_out_st]);
    b.type_op(30, &[hits_buf_st, arr_hit_out]);

    b.type_op(32, &[ptr_uc_as, 0, as_t]); // UniformConstant
    b.type_op(32, &[ptr_sb_rays, 12, rays_buf_st]); // StorageBuffer
    b.type_op(32, &[ptr_sb_hits, 12, hits_buf_st]);
    b.type_op(32, &[ptr_sb_f32, 12, f32_t]);
    b.type_op(32, &[ptr_sb_u32, 12, u32_t]);
    b.type_op(32, &[ptr_in_vec3u, 1, vec3_u32]); // Input
    b.type_op(32, &[ptr_in_u32, 1, u32_t]);
    b.type_op(32, &[ptr_fn_rq, 7, rq_t]); // Function

    b.type_op(59, &[ptr_uc_as, var_tlas, 0]);
    b.type_op(59, &[ptr_sb_rays, var_rays, 12]);
    b.type_op(59, &[ptr_sb_hits, var_hits, 12]);
    b.type_op(59, &[ptr_in_vec3u, var_gid, 1]);

    b.type_op(43, &[u32_t, c_u32_0, 0]);
    b.type_op(43, &[u32_t, c_u32_1, 1]);
    b.type_op(43, &[u32_t, c_u32_2, 2]);
    b.type_op(43, &[u32_t, c_u32_3, 3]);
    b.type_op(43, &[u32_t, c_cull_all, 0xFF]);
    b.type_op(43, &[u32_t, c_ray_flags, 0]);
    b.type_op(43, &[u32_t, c_committed, 1]); // CommittedIntersection

    // Function main.
    let entry_lbl = b.id();
    let loop_hdr = b.id();
    let loop_body = b.id();
    let loop_cont = b.id();
    let loop_end = b.id();
    let var_rq = b.id();
    let tlas_val = b.id();
    let p_gx = b.id();
    let gx = b.id();

    let p_ox = b.id();
    let p_oy = b.id();
    let p_oz = b.id();
    let p_tmin = b.id();
    let p_dx = b.id();
    let p_dy = b.id();
    let p_dz = b.id();
    let p_tmax = b.id();
    let ox = b.id();
    let oy = b.id();
    let oz = b.id();
    let tmin = b.id();
    let dx = b.id();
    let dy = b.id();
    let dz = b.id();
    let tmax = b.id();
    let orig = b.id();
    let dir = b.id();
    let proceed = b.id();
    let hit_type = b.id();
    let hit_t = b.id();
    let p_out_type = b.id();
    let p_out_t = b.id();

    b.fn_op(54, &[void_t, main_fn, 0, fn_t]);
    b.fn_op(248, &[entry_lbl]);
    b.fn_op(59, &[ptr_fn_rq, var_rq, 7]);
    b.fn_op(61, &[as_t, tlas_val, var_tlas]);
    b.fn_op(65, &[ptr_in_u32, p_gx, var_gid, c_u32_0]);
    b.fn_op(61, &[u32_t, gx, p_gx]);

    b.fn_op(
        65,
        &[ptr_sb_f32, p_ox, var_rays, c_u32_0, gx, c_u32_0, c_u32_0],
    );
    b.fn_op(
        65,
        &[ptr_sb_f32, p_oy, var_rays, c_u32_0, gx, c_u32_0, c_u32_1],
    );
    b.fn_op(
        65,
        &[ptr_sb_f32, p_oz, var_rays, c_u32_0, gx, c_u32_0, c_u32_2],
    );
    b.fn_op(
        65,
        &[ptr_sb_f32, p_tmin, var_rays, c_u32_0, gx, c_u32_0, c_u32_3],
    );
    b.fn_op(
        65,
        &[ptr_sb_f32, p_dx, var_rays, c_u32_0, gx, c_u32_1, c_u32_0],
    );
    b.fn_op(
        65,
        &[ptr_sb_f32, p_dy, var_rays, c_u32_0, gx, c_u32_1, c_u32_1],
    );
    b.fn_op(
        65,
        &[ptr_sb_f32, p_dz, var_rays, c_u32_0, gx, c_u32_1, c_u32_2],
    );
    b.fn_op(
        65,
        &[ptr_sb_f32, p_tmax, var_rays, c_u32_0, gx, c_u32_1, c_u32_3],
    );

    b.fn_op(61, &[f32_t, ox, p_ox]);
    b.fn_op(61, &[f32_t, oy, p_oy]);
    b.fn_op(61, &[f32_t, oz, p_oz]);
    b.fn_op(61, &[f32_t, tmin, p_tmin]);
    b.fn_op(61, &[f32_t, dx, p_dx]);
    b.fn_op(61, &[f32_t, dy, p_dy]);
    b.fn_op(61, &[f32_t, dz, p_dz]);
    b.fn_op(61, &[f32_t, tmax, p_tmax]);
    b.fn_op(80, &[vec3_f32, orig, ox, oy, oz]); // OpCompositeConstruct
    b.fn_op(80, &[vec3_f32, dir, dx, dy, dz]);

    // OpRayQueryInitializeKHR (4473)
    b.fn_op(
        4473,
        &[
            var_rq,
            tlas_val,
            c_ray_flags,
            c_cull_all,
            orig,
            tmin,
            dir,
            tmax,
        ],
    );
    b.fn_op(249, &[loop_hdr]); // OpBranch

    b.fn_op(248, &[loop_hdr]);
    b.fn_op(246, &[loop_end, loop_cont, 0]); // OpLoopMerge
    b.fn_op(249, &[loop_body]);

    b.fn_op(248, &[loop_body]);
    b.fn_op(4477, &[bool_t, proceed, var_rq]); // OpRayQueryProceedKHR
    b.fn_op(250, &[proceed, loop_cont, loop_end]); // OpBranchConditional

    b.fn_op(248, &[loop_cont]);
    b.fn_op(249, &[loop_hdr]);

    b.fn_op(248, &[loop_end]);
    b.fn_op(4479, &[u32_t, hit_type, var_rq, c_committed]); // OpRayQueryGetIntersectionTypeKHR
    b.fn_op(6018, &[f32_t, hit_t, var_rq, c_committed]); // OpRayQueryGetIntersectionTKHR
    b.fn_op(
        65,
        &[ptr_sb_u32, p_out_type, var_hits, c_u32_0, gx, c_u32_0],
    );
    b.fn_op(65, &[ptr_sb_f32, p_out_t, var_hits, c_u32_0, gx, c_u32_1]);
    b.fn_op(62, &[p_out_type, hit_type]); // OpStore
    b.fn_op(62, &[p_out_t, hit_t]);
    b.fn_op(253, &[]);
    b.fn_op(56, &[]);

    b.finish()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cpu_ray_triangle_hit_and_miss() {
        let tri = TriangleGeometry {
            v0: [-1.0, -1.0, -5.0],
            v1: [1.0, -1.0, -5.0],
            v2: [0.0, 1.0, -5.0],
        };
        let hit = RayDesc {
            origin: [0.0, 0.0, 0.0],
            direction: [0.0, 0.0, -1.0],
            tmin: 0.01,
            tmax: 100.0,
        };
        let t = cpu_intersect_triangle(&hit, &tri).unwrap().unwrap();
        assert!((t - 5.0).abs() < 1e-5);

        let miss = RayDesc {
            origin: [10.0, 10.0, 0.0],
            direction: [0.0, 0.0, -1.0],
            tmin: 0.01,
            tmax: 100.0,
        };
        assert_eq!(cpu_intersect_triangle(&miss, &tri).unwrap(), None);
    }
}
