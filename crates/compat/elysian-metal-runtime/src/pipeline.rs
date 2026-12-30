//! Metal pipeline descriptor, unified-memory heap, and command bounds checks.

use crate::MetalError;

/// Maximum memory size permitted for one tracked Metal heap (`256 MiB`).
pub const MAX_HEAP_BYTES: u64 = 256 * 1024 * 1024;
/// Maximum command buffers accepted in flight on one queue.
pub const MAX_COMMAND_BUFFERS: usize = 64;
/// Maximum draw or dispatch calls permitted per command encoder.
pub const MAX_DRAWS_PER_ENCODER: usize = 4_096;

/// Metal resource storage mode.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MetalStorageMode {
    /// CPU- and GPU-visible unified memory.
    Shared,
    /// Explicitly synchronized CPU/GPU memory.
    Managed,
    /// GPU-private memory.
    Private,
    /// Transient tile-local memory.
    Memoryless,
}

/// Metal heap allocation strategy.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MetalHeapKind {
    /// Automatic sub-allocation inside heap bounds.
    Automatic,
    /// Explicit caller-managed offset placement.
    Placement,
}

/// Mapped Vulkan memory property flag summary.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VulkanMemoryFlags {
    /// `VK_MEMORY_PROPERTY_DEVICE_LOCAL_BIT`.
    pub device_local: bool,
    /// `VK_MEMORY_PROPERTY_HOST_VISIBLE_BIT`.
    pub host_visible: bool,
    /// `VK_MEMORY_PROPERTY_HOST_COHERENT_BIT`.
    pub host_coherent: bool,
    /// `VK_MEMORY_PROPERTY_LAZILY_ALLOCATED_BIT`.
    pub lazily_allocated: bool,
}

/// Validated Metal render or compute pipeline descriptor summary.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MetalPipelineDescriptor {
    /// Heap backing size in bytes (`1..=MAX_HEAP_BYTES`, 4 KiB aligned).
    pub heap_bytes: u64,
    /// Requested storage mode.
    pub storage_mode: MetalStorageMode,
    /// Heap placement strategy.
    pub heap_kind: MetalHeapKind,
    /// In-flight command buffer count (`1..=MAX_COMMAND_BUFFERS`).
    pub command_buffers: usize,
    /// Draw/dispatch calls encoded per pass (`<= MAX_DRAWS_PER_ENCODER`).
    pub draws_per_encoder: usize,
}

/// Maps a Metal storage mode onto equivalent Vulkan 1.3 memory property flags.
#[must_use]
pub const fn map_storage_mode(mode: MetalStorageMode) -> VulkanMemoryFlags {
    match mode {
        MetalStorageMode::Shared => VulkanMemoryFlags {
            device_local: true,
            host_visible: true,
            host_coherent: true,
            lazily_allocated: false,
        },
        MetalStorageMode::Managed => VulkanMemoryFlags {
            device_local: true,
            host_visible: true,
            host_coherent: false,
            lazily_allocated: false,
        },
        MetalStorageMode::Private => VulkanMemoryFlags {
            device_local: true,
            host_visible: false,
            host_coherent: false,
            lazily_allocated: false,
        },
        MetalStorageMode::Memoryless => VulkanMemoryFlags {
            device_local: true,
            host_visible: false,
            host_coherent: false,
            lazily_allocated: true,
        },
    }
}

/// Validates heap size, alignment, and command-encoder bounds for one pipeline.
pub const fn validate_pipeline_descriptor(
    desc: MetalPipelineDescriptor,
) -> Result<VulkanMemoryFlags, MetalError> {
    if desc.heap_bytes == 0 || desc.heap_bytes > MAX_HEAP_BYTES || (desc.heap_bytes & 0xfff) != 0 {
        return Err(MetalError::InvalidHeapSize);
    }
    if desc.command_buffers == 0
        || desc.command_buffers > MAX_COMMAND_BUFFERS
        || desc.draws_per_encoder > MAX_DRAWS_PER_ENCODER
    {
        return Err(MetalError::CommandLimitExceeded);
    }
    Ok(map_storage_mode(desc.storage_mode))
}
