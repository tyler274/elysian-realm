//! Pure-safe CUDA-to-Vulkan/SPIR-V 1.5 translation layer core.
//!
//! Provides:
//! - [`coopmat`]: `SPV_KHR_cooperative_matrix` emitter and tile validation.
//! - [`decompress`]: pure-safe bounded LZ4 block and zlib/DEFLATE decompressors
//!   for compressed NVIDIA `.nv_fatbin` payloads.
//! - [`ptx`]: bounded PTX parser, IR, and NVIDIA `.nv_fatbin` PTX extractor.
//! - [`spirv`]: pure-Rust PTX -> SPIR-V 1.5 `GLCompute` compiler using
//!   `StorageBuffer` descriptors + push constants (zero BDA/fp64/int64-atomic
//!   requirement, compatible with Lavapipe, RADV, ANV, Turnip, and NVIDIA).
//! - [`state`]: non-overlapping `CUdeviceptr` range allocator supporting
//!   pointer arithmetic (`base + offset`), `dma-buf` external memory metadata,
//!   and CUDA Driver/Runtime handle tracking.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod coopmat;
pub mod decompress;
pub mod ptx;
pub mod spirv;
pub mod state;

#[cfg(kani)]
mod kani_proofs;
