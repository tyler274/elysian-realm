//! Pure-safe (`#![forbid(unsafe_code)]`), `#![no_std]` Vulkan Tensor Core,
//! Intel XMX, AMD WMMA, and Ray Tracing Core support library (`DAB-750`).

#![no_std]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

extern crate alloc;

pub mod coop_matrix;
pub mod extensions;
pub mod ray_query;
pub mod rt_pipeline;
pub mod spirv;

#[cfg(kani)]
mod kani_proofs;

pub use coop_matrix::{
    ComponentType, CoopMatrixError, CoopMatrixTile, Scope, compute_gemm_sizes, cpu_gemm_f16_to_f32,
    emit_coop_matrix_gemm_spirv, f16_to_f32, f32_to_f16, select_vendor_tile,
};
pub use extensions::{
    ALL_EXTENSIONS, ExtCategory, ExtError, ExtSpec, ExtVendor, ExtensionClosure,
    HardwareCapabilities, resolve_dependency_closure,
};
pub use ray_query::{
    AsBufferSizing, AsError, RayDesc, TriangleGeometry, compute_as_sizes, cpu_intersect_triangle,
    emit_ray_query_spirv,
};
pub use rt_pipeline::{
    SbtError, SbtProperties, SbtRegionLayout, SbtTableLayout, TraceRaysDispatch,
    compute_sbt_layout, validate_trace_rays,
};
