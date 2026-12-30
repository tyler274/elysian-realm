//! Clean-room Metal runtime and AIR-to-Vulkan lowering contracts (`DAB-3500`, M43).

#![cfg_attr(not(any(test, loom)), no_std)]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

extern crate alloc;

pub mod air;
pub mod latch;
pub mod pipeline;

#[cfg(kani)]
mod kani_proofs;

#[cfg(all(test, loom))]
mod loom_tests;

pub use air::{
    AIR_BC_MAGIC, MAX_AIR_BYTES, MAX_AIR_FUNCTIONS, MAX_BUFFER_BINDINGS, MAX_SAMPLER_BINDINGS,
    MAX_TEXTURE_BINDINGS, METALLIB_MAGIC, MetalContainerKind, MetalLoweringPlan, MetalShaderStage,
    MetalSlotBindings, plan_air_to_vulkan, validate_container_header, validate_slot_bindings,
};
pub use latch::{
    AtomicMetalLatch, METAL_COMPILED_MASK, METAL_EPOCH_MASK, METAL_EPOCH_SHIFT, METAL_FAULT_BIT,
    pack_metal_latch, unpack_metal_latch,
};
pub use pipeline::{
    MAX_COMMAND_BUFFERS, MAX_DRAWS_PER_ENCODER, MAX_HEAP_BYTES, MetalHeapKind,
    MetalPipelineDescriptor, MetalStorageMode, VulkanMemoryFlags, map_storage_mode,
    validate_pipeline_descriptor,
};

/// Errors produced by Metal container validation, slot checks, and pipeline planning.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MetalError {
    /// Container was shorter than the minimum header or exceeded [`MAX_AIR_BYTES`].
    InvalidContainerSize,
    /// Container magic did not match LLVM bitcode (`BC\xc0\xde`) or `MTLB`.
    InvalidContainerMagic,
    /// Container version or reserved header flags were unsupported.
    UnsupportedContainerVersion,
    /// Shader function count was zero or exceeded [`MAX_AIR_FUNCTIONS`].
    InvalidFunctionCount,
    /// Buffer, texture, or sampler binding count exceeded Metal limits.
    BindingLimitExceeded,
    /// Pipeline descriptor name or threadgroup geometry was invalid.
    InvalidPipelineDescriptor,
    /// Heap allocation size was zero, unaligned, or exceeded [`MAX_HEAP_BYTES`].
    InvalidHeapSize,
    /// Command buffer count or encoder draw count exceeded safety bounds.
    CommandLimitExceeded,
    /// Runtime fault latch is permanently engaged.
    RuntimeFaulted,
}
