//! Pure-Rust cross-platform dynamic Vulkan compute backend with automatic Mesa
//! Lavapipe CPU ICD fallback when no hardware Vulkan GPU is present.
//!
//! Uses direct `extern "system"` (`VKAPI_CALL`) ABI structs and [`crate::platform::VulkanLibrary`] with zero
//! external crate dependencies and zero NVIDIA proprietary driver requirement.

use core::ffi::{CStr, c_char, c_void};
use core::mem::{MaybeUninit, size_of};
use core::ptr;
use std::collections::BTreeMap;
use std::env;
use std::ffi::CString;

use crate::hw_policy::{
    BackendMode, CandidateDevice, DEFAULT_STAGING_CHUNK_BYTES, MemoryTier,
    choose_compute_queue_family, choose_transfer_queue_family, negotiate_vulkan_api_version,
    plan_chunked_staging, select_device, select_memory_type,
};
use crate::platform::{
    TargetOs, VK_INSTANCE_CREATE_ENUMERATE_PORTABILITY_BIT_KHR, VK_KHR_PORTABILITY_ENUMERATION_EXT,
    VK_KHR_PORTABILITY_SUBSET_EXT, VulkanLibrary, requires_portability_extensions,
};

// Vulkan handles (64-bit non-dispatchable handles are always u64 on 64-bit).
pub type VkInstance = *mut c_void;
pub type VkPhysicalDevice = *mut c_void;
pub type VkDevice = *mut c_void;
pub type VkQueue = *mut c_void;
pub type VkCommandPool = u64;
pub type VkCommandBuffer = *mut c_void;
pub type VkBuffer = u64;
pub type VkDeviceMemory = u64;
pub type VkShaderModule = u64;
pub type VkDescriptorSetLayout = u64;
pub type VkPipelineLayout = u64;
pub type VkPipeline = u64;
pub type VkDescriptorPool = u64;
pub type VkDescriptorSet = u64;
pub type VkFence = u64;
pub type VkPipelineCache = u64;
pub type VkResult = i32;
pub type VkFlags = u32;
pub type VkBool32 = u32;
pub type VkDeviceSize = u64;

pub const VK_SUCCESS: VkResult = 0;
pub const VK_WHOLE_SIZE: VkDeviceSize = u64::MAX;
const VK_ERROR_OUT_OF_POOL_MEMORY: VkResult = -1000069000;
const VK_ERROR_FRAGMENTED_POOL: VkResult = -1000069001;
const DESC_POOL_MAX_SETS: u32 = 128;
const DESC_POOL_DEFAULT_DESCS: u32 = 1024;
const MAX_DESC_POOLS: usize = 64;
const MAX_PIPELINE_BINDINGS: u32 = 4096;

const VK_API_VERSION_1_2: u32 = (1 << 22) | (2 << 12);
const VK_STRUCTURE_TYPE_PIPELINE_CACHE_CREATE_INFO: u32 = 17;
const VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_PROPERTIES_2: u32 = 1000059001;
const VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_SUBGROUP_PROPERTIES: u32 = 1000094000;

const VK_STRUCTURE_TYPE_APPLICATION_INFO: u32 = 0;
const VK_STRUCTURE_TYPE_INSTANCE_CREATE_INFO: u32 = 1;
const VK_STRUCTURE_TYPE_DEVICE_QUEUE_CREATE_INFO: u32 = 2;
const VK_STRUCTURE_TYPE_DEVICE_CREATE_INFO: u32 = 3;
const VK_STRUCTURE_TYPE_SUBMIT_INFO: u32 = 4;
const VK_STRUCTURE_TYPE_MEMORY_ALLOCATE_INFO: u32 = 5;
const VK_STRUCTURE_TYPE_FENCE_CREATE_INFO: u32 = 8;
const VK_STRUCTURE_TYPE_BUFFER_CREATE_INFO: u32 = 12;
const VK_STRUCTURE_TYPE_SHADER_MODULE_CREATE_INFO: u32 = 16;
const VK_STRUCTURE_TYPE_PIPELINE_SHADER_STAGE_CREATE_INFO: u32 = 18;
const VK_STRUCTURE_TYPE_COMPUTE_PIPELINE_CREATE_INFO: u32 = 29;
const VK_STRUCTURE_TYPE_PIPELINE_LAYOUT_CREATE_INFO: u32 = 30;
const VK_STRUCTURE_TYPE_DESCRIPTOR_SET_LAYOUT_CREATE_INFO: u32 = 32;
const VK_STRUCTURE_TYPE_DESCRIPTOR_POOL_CREATE_INFO: u32 = 33;
const VK_STRUCTURE_TYPE_DESCRIPTOR_SET_ALLOCATE_INFO: u32 = 34;
const VK_STRUCTURE_TYPE_WRITE_DESCRIPTOR_SET: u32 = 35;
const VK_STRUCTURE_TYPE_COMMAND_POOL_CREATE_INFO: u32 = 39;
const VK_STRUCTURE_TYPE_COMMAND_BUFFER_ALLOCATE_INFO: u32 = 40;
const VK_STRUCTURE_TYPE_COMMAND_BUFFER_BEGIN_INFO: u32 = 42;
const VK_STRUCTURE_TYPE_MEMORY_BARRIER: u32 = 46;

const VK_BUFFER_USAGE_TRANSFER_SRC_BIT: VkFlags = 0x1;
const VK_BUFFER_USAGE_TRANSFER_DST_BIT: VkFlags = 0x2;
const VK_BUFFER_USAGE_STORAGE_BUFFER_BIT: VkFlags = 0x20;
const VK_SHARING_MODE_EXCLUSIVE: u32 = 0;

const VK_MEMORY_PROPERTY_DEVICE_LOCAL_BIT: VkFlags = 0x1;
const VK_MEMORY_PROPERTY_HOST_VISIBLE_BIT: VkFlags = 0x2;
const VK_MEMORY_PROPERTY_HOST_COHERENT_BIT: VkFlags = 0x4;

const VK_SHADER_STAGE_COMPUTE_BIT: VkFlags = 0x20;
const VK_DESCRIPTOR_TYPE_STORAGE_BUFFER: u32 = 7;
const VK_DESCRIPTOR_POOL_CREATE_FREE_DESCRIPTOR_SET_BIT: VkFlags = 0x1;
const VK_PIPELINE_BIND_POINT_COMPUTE: u32 = 1;

const VK_COMMAND_POOL_CREATE_RESET_COMMAND_BUFFER_BIT: VkFlags = 0x2;
const VK_COMMAND_BUFFER_LEVEL_PRIMARY: u32 = 0;
const VK_COMMAND_BUFFER_USAGE_ONE_TIME_SUBMIT_BIT: VkFlags = 0x1;

const VK_ACCESS_SHADER_READ_BIT: VkFlags = 0x20;
const VK_ACCESS_SHADER_WRITE_BIT: VkFlags = 0x40;
const VK_ACCESS_TRANSFER_READ_BIT: VkFlags = 0x800;
const VK_ACCESS_TRANSFER_WRITE_BIT: VkFlags = 0x1000;
const VK_ACCESS_HOST_READ_BIT: VkFlags = 0x2000;
const VK_ACCESS_HOST_WRITE_BIT: VkFlags = 0x4000;
const VK_PIPELINE_STAGE_COMPUTE_SHADER_BIT: VkFlags = 0x800;
const VK_PIPELINE_STAGE_TRANSFER_BIT: VkFlags = 0x1000;
const VK_PIPELINE_STAGE_HOST_BIT: VkFlags = 0x4000;

pub const VK_PHYSICAL_DEVICE_TYPE_CPU: u32 = 4;

#[repr(C)]
struct VkApplicationInfo {
    s_type: u32,
    p_next: *const c_void,
    p_application_name: *const c_char,
    application_version: u32,
    p_engine_name: *const c_char,
    engine_version: u32,
    api_version: u32,
}

#[repr(C)]
struct VkInstanceCreateInfo {
    s_type: u32,
    p_next: *const c_void,
    flags: VkFlags,
    p_application_info: *const VkApplicationInfo,
    enabled_layer_count: u32,
    pp_enabled_layer_names: *const *const c_char,
    enabled_extension_count: u32,
    pp_enabled_extension_names: *const *const c_char,
}

#[repr(C)]
struct VkQueueFamilyProperties {
    queue_flags: VkFlags,
    queue_count: u32,
    timestamp_valid_bits: u32,
    min_image_transfer_granularity: [u32; 3],
}

#[repr(C, align(8))]
struct VkPhysicalDevicePropertiesBuf {
    bytes: [u8; 1024],
}

#[repr(C)]
#[derive(Clone, Copy)]
struct VkMemoryType {
    property_flags: VkFlags,
    heap_index: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct VkMemoryHeap {
    size: VkDeviceSize,
    flags: VkFlags,
    _pad: u32,
}

#[repr(C)]
struct VkPhysicalDeviceMemoryProperties {
    memory_type_count: u32,
    memory_types: [VkMemoryType; 32],
    memory_heap_count: u32,
    memory_heaps: [VkMemoryHeap; 16],
}

#[repr(C)]
struct VkDeviceQueueCreateInfo {
    s_type: u32,
    p_next: *const c_void,
    flags: VkFlags,
    queue_family_index: u32,
    queue_count: u32,
    p_queue_priorities: *const f32,
}

#[repr(C)]
struct VkDeviceCreateInfo {
    s_type: u32,
    p_next: *const c_void,
    flags: VkFlags,
    queue_create_info_count: u32,
    p_queue_create_infos: *const VkDeviceQueueCreateInfo,
    enabled_layer_count: u32,
    pp_enabled_layer_names: *const *const c_char,
    enabled_extension_count: u32,
    pp_enabled_extension_names: *const *const c_char,
    p_enabled_features: *const c_void,
}

#[repr(C)]
struct VkBufferCreateInfo {
    s_type: u32,
    p_next: *const c_void,
    flags: VkFlags,
    size: VkDeviceSize,
    usage: VkFlags,
    sharing_mode: u32,
    queue_family_index_count: u32,
    p_queue_family_indices: *const u32,
}

#[repr(C)]
struct VkMemoryRequirements {
    size: VkDeviceSize,
    alignment: VkDeviceSize,
    memory_type_bits: u32,
}

#[repr(C)]
struct VkMemoryAllocateInfo {
    s_type: u32,
    p_next: *const c_void,
    allocation_size: VkDeviceSize,
    memory_type_index: u32,
}

#[repr(C)]
struct VkShaderModuleCreateInfo {
    s_type: u32,
    p_next: *const c_void,
    flags: VkFlags,
    code_size: usize,
    p_code: *const u32,
}

#[repr(C)]
struct VkDescriptorSetLayoutBinding {
    binding: u32,
    descriptor_type: u32,
    descriptor_count: u32,
    stage_flags: VkFlags,
    p_immutable_samplers: *const c_void,
}

#[repr(C)]
struct VkDescriptorSetLayoutCreateInfo {
    s_type: u32,
    p_next: *const c_void,
    flags: VkFlags,
    binding_count: u32,
    p_bindings: *const VkDescriptorSetLayoutBinding,
}

#[repr(C)]
struct VkPushConstantRange {
    stage_flags: VkFlags,
    offset: u32,
    size: u32,
}

#[repr(C)]
struct VkPipelineLayoutCreateInfo {
    s_type: u32,
    p_next: *const c_void,
    flags: VkFlags,
    set_layout_count: u32,
    p_set_layouts: *const VkDescriptorSetLayout,
    push_constant_range_count: u32,
    p_push_constant_ranges: *const VkPushConstantRange,
}

#[repr(C)]
struct VkPipelineShaderStageCreateInfo {
    s_type: u32,
    p_next: *const c_void,
    flags: VkFlags,
    stage: VkFlags,
    module: VkShaderModule,
    p_name: *const c_char,
    p_specialization_info: *const c_void,
}

#[repr(C)]
struct VkComputePipelineCreateInfo {
    s_type: u32,
    p_next: *const c_void,
    flags: VkFlags,
    stage: VkPipelineShaderStageCreateInfo,
    layout: VkPipelineLayout,
    base_pipeline_handle: VkPipeline,
    base_pipeline_index: i32,
}

#[repr(C)]
struct VkDescriptorPoolSize {
    ty: u32,
    descriptor_count: u32,
}

#[repr(C)]
struct VkDescriptorPoolCreateInfo {
    s_type: u32,
    p_next: *const c_void,
    flags: VkFlags,
    max_sets: u32,
    pool_size_count: u32,
    p_pool_sizes: *const VkDescriptorPoolSize,
}

#[repr(C)]
struct VkDescriptorSetAllocateInfo {
    s_type: u32,
    p_next: *const c_void,
    descriptor_pool: VkDescriptorPool,
    descriptor_set_count: u32,
    p_set_layouts: *const VkDescriptorSetLayout,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct VkDescriptorBufferInfo {
    buffer: VkBuffer,
    offset: VkDeviceSize,
    range: VkDeviceSize,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct VkWriteDescriptorSet {
    s_type: u32,
    p_next: *const c_void,
    dst_set: VkDescriptorSet,
    dst_binding: u32,
    dst_array_element: u32,
    descriptor_count: u32,
    descriptor_type: u32,
    p_image_info: *const c_void,
    p_buffer_info: *const VkDescriptorBufferInfo,
    p_texel_buffer_view: *const c_void,
}

#[repr(C)]
struct VkCommandPoolCreateInfo {
    s_type: u32,
    p_next: *const c_void,
    flags: VkFlags,
    queue_family_index: u32,
}

#[repr(C)]
struct VkCommandBufferAllocateInfo {
    s_type: u32,
    p_next: *const c_void,
    command_pool: VkCommandPool,
    level: u32,
    command_buffer_count: u32,
}

#[repr(C)]
struct VkCommandBufferBeginInfo {
    s_type: u32,
    p_next: *const c_void,
    flags: VkFlags,
    p_inheritance_info: *const c_void,
}

#[repr(C)]
struct VkMemoryBarrier {
    s_type: u32,
    p_next: *const c_void,
    src_access_mask: VkFlags,
    dst_access_mask: VkFlags,
}

#[repr(C)]
struct VkSubmitInfo {
    s_type: u32,
    p_next: *const c_void,
    wait_semaphore_count: u32,
    p_wait_semaphores: *const u64,
    p_wait_dst_stage_mask: *const VkFlags,
    command_buffer_count: u32,
    p_command_buffers: *const VkCommandBuffer,
    signal_semaphore_count: u32,
    p_signal_semaphores: *const u64,
}

#[repr(C)]
struct VkFenceCreateInfo {
    s_type: u32,
    p_next: *const c_void,
    flags: VkFlags,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct VkBufferCopy {
    src_offset: VkDeviceSize,
    dst_offset: VkDeviceSize,
    size: VkDeviceSize,
}

#[repr(C)]
struct VkPipelineCacheCreateInfo {
    s_type: u32,
    p_next: *const c_void,
    flags: VkFlags,
    initial_data_size: usize,
    p_initial_data: *const c_void,
}

#[repr(C)]
#[derive(Clone)]
struct VkExtensionProperties {
    extension_name: [c_char; 256],
    spec_version: u32,
}

#[repr(C)]
struct VkPhysicalDeviceSubgroupProperties {
    s_type: u32,
    p_next: *mut c_void,
    subgroup_size: u32,
    supported_stages: VkFlags,
    supported_operations: VkFlags,
    quad_operations_in_all_stages: VkBool32,
}

#[repr(C, align(8))]
struct VkPhysicalDeviceProperties2 {
    s_type: u32,
    p_next: *mut c_void,
    properties: VkPhysicalDevicePropertiesBuf,
}

// Vulkan function pointer types.
type FnGetInstanceProcAddr = unsafe extern "system" fn(VkInstance, *const c_char) -> *mut c_void;
type FnCreateInstance = unsafe extern "system" fn(
    *const VkInstanceCreateInfo,
    *const c_void,
    *mut VkInstance,
) -> VkResult;
type FnDestroyInstance = unsafe extern "system" fn(VkInstance, *const c_void);
type FnEnumeratePhysicalDevices =
    unsafe extern "system" fn(VkInstance, *mut u32, *mut VkPhysicalDevice) -> VkResult;
type FnGetPhysicalDeviceProperties =
    unsafe extern "system" fn(VkPhysicalDevice, *mut VkPhysicalDevicePropertiesBuf);
type FnGetPhysicalDeviceMemoryProperties =
    unsafe extern "system" fn(VkPhysicalDevice, *mut VkPhysicalDeviceMemoryProperties);
type FnGetPhysicalDeviceQueueFamilyProperties =
    unsafe extern "system" fn(VkPhysicalDevice, *mut u32, *mut VkQueueFamilyProperties);
type FnCreateDevice = unsafe extern "system" fn(
    VkPhysicalDevice,
    *const VkDeviceCreateInfo,
    *const c_void,
    *mut VkDevice,
) -> VkResult;
type FnDestroyDevice = unsafe extern "system" fn(VkDevice, *const c_void);
type FnGetDeviceQueue = unsafe extern "system" fn(VkDevice, u32, u32, *mut VkQueue);
type FnDeviceWaitIdle = unsafe extern "system" fn(VkDevice) -> VkResult;
type FnCreateBuffer = unsafe extern "system" fn(
    VkDevice,
    *const VkBufferCreateInfo,
    *const c_void,
    *mut VkBuffer,
) -> VkResult;
type FnDestroyBuffer = unsafe extern "system" fn(VkDevice, VkBuffer, *const c_void);
type FnGetBufferMemoryRequirements =
    unsafe extern "system" fn(VkDevice, VkBuffer, *mut VkMemoryRequirements);
type FnAllocateMemory = unsafe extern "system" fn(
    VkDevice,
    *const VkMemoryAllocateInfo,
    *const c_void,
    *mut VkDeviceMemory,
) -> VkResult;
type FnFreeMemory = unsafe extern "system" fn(VkDevice, VkDeviceMemory, *const c_void);
type FnBindBufferMemory =
    unsafe extern "system" fn(VkDevice, VkBuffer, VkDeviceMemory, VkDeviceSize) -> VkResult;
type FnMapMemory = unsafe extern "system" fn(
    VkDevice,
    VkDeviceMemory,
    VkDeviceSize,
    VkDeviceSize,
    VkFlags,
    *mut *mut c_void,
) -> VkResult;
type FnUnmapMemory = unsafe extern "system" fn(VkDevice, VkDeviceMemory);
type FnCreateShaderModule = unsafe extern "system" fn(
    VkDevice,
    *const VkShaderModuleCreateInfo,
    *const c_void,
    *mut VkShaderModule,
) -> VkResult;
type FnDestroyShaderModule = unsafe extern "system" fn(VkDevice, VkShaderModule, *const c_void);
type FnCreateDescriptorSetLayout = unsafe extern "system" fn(
    VkDevice,
    *const VkDescriptorSetLayoutCreateInfo,
    *const c_void,
    *mut VkDescriptorSetLayout,
) -> VkResult;
type FnDestroyDescriptorSetLayout =
    unsafe extern "system" fn(VkDevice, VkDescriptorSetLayout, *const c_void);
type FnCreatePipelineLayout = unsafe extern "system" fn(
    VkDevice,
    *const VkPipelineLayoutCreateInfo,
    *const c_void,
    *mut VkPipelineLayout,
) -> VkResult;
type FnDestroyPipelineLayout = unsafe extern "system" fn(VkDevice, VkPipelineLayout, *const c_void);
type FnCreateComputePipelines = unsafe extern "system" fn(
    VkDevice,
    u64,
    u32,
    *const VkComputePipelineCreateInfo,
    *const c_void,
    *mut VkPipeline,
) -> VkResult;
type FnDestroyPipeline = unsafe extern "system" fn(VkDevice, VkPipeline, *const c_void);
type FnCreateDescriptorPool = unsafe extern "system" fn(
    VkDevice,
    *const VkDescriptorPoolCreateInfo,
    *const c_void,
    *mut VkDescriptorPool,
) -> VkResult;
type FnDestroyDescriptorPool = unsafe extern "system" fn(VkDevice, VkDescriptorPool, *const c_void);
type FnAllocateDescriptorSets = unsafe extern "system" fn(
    VkDevice,
    *const VkDescriptorSetAllocateInfo,
    *mut VkDescriptorSet,
) -> VkResult;
type FnFreeDescriptorSets =
    unsafe extern "system" fn(VkDevice, VkDescriptorPool, u32, *const VkDescriptorSet) -> VkResult;
type FnUpdateDescriptorSets =
    unsafe extern "system" fn(VkDevice, u32, *const VkWriteDescriptorSet, u32, *const c_void);
type FnCreateCommandPool = unsafe extern "system" fn(
    VkDevice,
    *const VkCommandPoolCreateInfo,
    *const c_void,
    *mut VkCommandPool,
) -> VkResult;
type FnDestroyCommandPool = unsafe extern "system" fn(VkDevice, VkCommandPool, *const c_void);
type FnAllocateCommandBuffers = unsafe extern "system" fn(
    VkDevice,
    *const VkCommandBufferAllocateInfo,
    *mut VkCommandBuffer,
) -> VkResult;
type FnFreeCommandBuffers =
    unsafe extern "system" fn(VkDevice, VkCommandPool, u32, *const VkCommandBuffer);
type FnBeginCommandBuffer =
    unsafe extern "system" fn(VkCommandBuffer, *const VkCommandBufferBeginInfo) -> VkResult;
type FnEndCommandBuffer = unsafe extern "system" fn(VkCommandBuffer) -> VkResult;
type FnResetCommandBuffer = unsafe extern "system" fn(VkCommandBuffer, VkFlags) -> VkResult;
type FnCmdBindPipeline = unsafe extern "system" fn(VkCommandBuffer, u32, VkPipeline);
type FnCmdBindDescriptorSets = unsafe extern "system" fn(
    VkCommandBuffer,
    u32,
    VkPipelineLayout,
    u32,
    u32,
    *const VkDescriptorSet,
    u32,
    *const u32,
);
type FnCmdPushConstants =
    unsafe extern "system" fn(VkCommandBuffer, VkPipelineLayout, VkFlags, u32, u32, *const c_void);
type FnCmdDispatch = unsafe extern "system" fn(VkCommandBuffer, u32, u32, u32);
type FnCmdPipelineBarrier = unsafe extern "system" fn(
    VkCommandBuffer,
    VkFlags,
    VkFlags,
    VkFlags,
    u32,
    *const VkMemoryBarrier,
    u32,
    *const c_void,
    u32,
    *const c_void,
);
type FnQueueSubmit =
    unsafe extern "system" fn(VkQueue, u32, *const VkSubmitInfo, VkFence) -> VkResult;
type FnQueueWaitIdle = unsafe extern "system" fn(VkQueue) -> VkResult;
type FnCreateFence = unsafe extern "system" fn(
    VkDevice,
    *const VkFenceCreateInfo,
    *const c_void,
    *mut VkFence,
) -> VkResult;
type FnDestroyFence = unsafe extern "system" fn(VkDevice, VkFence, *const c_void);
type FnWaitForFences =
    unsafe extern "system" fn(VkDevice, u32, *const VkFence, VkBool32, u64) -> VkResult;
type FnResetFences = unsafe extern "system" fn(VkDevice, u32, *const VkFence) -> VkResult;
type FnEnumerateInstanceVersion = unsafe extern "system" fn(*mut u32) -> VkResult;
type FnEnumerateDeviceExtensionProperties = unsafe extern "system" fn(
    VkPhysicalDevice,
    *const c_char,
    *mut u32,
    *mut VkExtensionProperties,
) -> VkResult;
type FnGetPhysicalDeviceProperties2 =
    unsafe extern "system" fn(VkPhysicalDevice, *mut VkPhysicalDeviceProperties2);
type FnCmdCopyBuffer =
    unsafe extern "system" fn(VkCommandBuffer, VkBuffer, VkBuffer, u32, *const VkBufferCopy);
type FnCreatePipelineCache = unsafe extern "system" fn(
    VkDevice,
    *const VkPipelineCacheCreateInfo,
    *const c_void,
    *mut VkPipelineCache,
) -> VkResult;
type FnDestroyPipelineCache = unsafe extern "system" fn(VkDevice, VkPipelineCache, *const c_void);
type FnGetPipelineCacheData =
    unsafe extern "system" fn(VkDevice, VkPipelineCache, *mut usize, *mut c_void) -> VkResult;

/// Metadata for an enumerated Vulkan physical device.
#[derive(Clone, Debug)]
pub struct VulkanDeviceInfo {
    /// Human-readable Vulkan `deviceName`.
    pub name: String,
    /// PCI / Vulkan `vendorID`.
    pub vendor_id: u32,
    /// Vulkan `apiVersion` reported by the physical device.
    pub api_version: u32,
    /// Vulkan `VkPhysicalDeviceType`.
    pub device_type: u32,
    /// Total device-local (or host-visible fallback) memory in bytes.
    pub total_mem_bytes: u64,
    /// Whether device exposes `DEVICE_LOCAL | HOST_VISIBLE | HOST_COHERENT` (ReBAR).
    pub is_rebar: bool,
    /// Whether device exposes a `DEVICE_LOCAL` heap.
    pub has_device_local: bool,
    /// Subgroup / warp size reported by Vulkan (`VkPhysicalDeviceSubgroupProperties`).
    pub subgroup_size: u32,
    /// Whether `VK_KHR_shader_float16_int8` is advertised.
    pub has_fp16: bool,
    /// Whether `VK_KHR_cooperative_matrix` is advertised.
    pub has_cooperative_matrix: bool,
    /// Whether `VK_KHR_external_memory_fd` + `VK_EXT_external_memory_dma_buf` are advertised.
    pub has_dmabuf_interop: bool,
    /// Selected compute queue family index.
    pub compute_queue_family: u32,
    /// Whether `compute_queue_family` is a dedicated async compute queue (`!graphics`).
    pub has_dedicated_compute_queue: bool,
    /// Selected transfer queue family index (falls back to compute queue family).
    pub transfer_queue_family: u32,
}

impl VulkanDeviceInfo {
    /// Derives fail-closed [`elysian_cuda_vk_core::spirv::CompileCapabilities`]
    /// from the physical device's reported Vulkan API version and extensions.
    #[must_use]
    pub fn recommended_compile_caps(&self) -> elysian_cuda_vk_core::spirv::CompileCapabilities {
        let vulkan_1_3 = self.api_version >= ((1u32 << 22) | (3u32 << 12));
        crate::coopmat_negot::negotiate_compile_caps(crate::coopmat_negot::Vulkan13FeatureSet {
            vulkan_1_3,
            buffer_device_address: false,
            subgroup_shuffle: self.subgroup_size > 1,
            subgroup_ballot: self.subgroup_size > 1,
            subgroup_arithmetic: self.subgroup_size > 1,
            cooperative_matrix_khr: self.has_cooperative_matrix,
        })
    }
}

/// Allocated Vulkan buffer backing a CUDA `CUdeviceptr`.
///
/// Uses direct mapped ReBAR (`DEVICE_LOCAL | HOST_VISIBLE | HOST_COHERENT`) when
/// available, pure `DEVICE_LOCAL` VRAM with chunked DMA staging when not, or
/// `HOST_VISIBLE | HOST_COHERENT` on UMA / Lavapipe.
pub struct VulkanBuffer {
    pub buffer: VkBuffer,
    pub memory: VkDeviceMemory,
    pub size: u64,
    /// Non-null when persistently mapped; null on pure `DEVICE_LOCAL` VRAM.
    pub mapped: *mut u8,
    pub tier: MemoryTier,
    pub is_device_local: bool,
    pub is_rebar: bool,
}

// SAFETY: Access to VulkanBuffer is serialized by the runtime Mutex; Vulkan
// host-coherent mapped pointers remain valid across threads until unmapped.
unsafe impl Send for VulkanBuffer {}

/// Compiled Vulkan compute pipeline bound to a CUDA kernel function.
pub struct VulkanPipeline {
    pub module: VkShaderModule,
    pub set_layout: VkDescriptorSetLayout,
    pub layout: VkPipelineLayout,
    pub pipeline: VkPipeline,
    pub buffer_bindings: u32,
    pub push_constant_size: u32,
    desc_pool: VkDescriptorPool,
    desc_set: VkDescriptorSet,
    cached_bindings: Vec<(VkBuffer, u64, u64)>,
}

const MAX_INLINE_BINDINGS: usize = 16;

/// Validates a `VkDescriptorBufferInfo` `(offset, range)` against `buf_size`.
///
/// Enforces Vulkan `VUID-VkDescriptorBufferInfo-offset-00340` (`offset < buf_size`)
/// and `VUID-VkDescriptorBufferInfo-range-00341` (`range` is non-zero or `VK_WHOLE_SIZE`).
pub(crate) fn validate_descriptor_buffer_range(
    buf_size: u64,
    off: u64,
    range: u64,
) -> Result<u64, &'static str> {
    if off >= buf_size {
        return Err("descriptor buffer offset out of bounds");
    }
    if range == 0 {
        return Ok(VK_WHOLE_SIZE);
    }
    let avail = buf_size - off;
    if range > avail {
        return Err("descriptor buffer range out of bounds");
    }
    Ok(range)
}

pub(crate) fn can_grow_desc_pool(
    alloc_res: VkResult,
    pool_count: usize,
    buffer_bindings: u32,
) -> bool {
    matches!(
        alloc_res,
        VK_ERROR_OUT_OF_POOL_MEMORY | VK_ERROR_FRAGMENTED_POOL
    ) && pool_count < MAX_DESC_POOLS
        && buffer_bindings <= MAX_PIPELINE_BINDINGS
}

struct VkFns {
    destroy_instance: FnDestroyInstance,
    get_phys_props: FnGetPhysicalDeviceProperties,
    get_phys_mem_props: FnGetPhysicalDeviceMemoryProperties,
    get_queue_families: FnGetPhysicalDeviceQueueFamilyProperties,
    create_device: FnCreateDevice,
    destroy_device: FnDestroyDevice,
    get_device_queue: FnGetDeviceQueue,
    device_wait_idle: FnDeviceWaitIdle,
    create_buffer: FnCreateBuffer,
    destroy_buffer: FnDestroyBuffer,
    get_buf_mem_reqs: FnGetBufferMemoryRequirements,
    allocate_memory: FnAllocateMemory,
    free_memory: FnFreeMemory,
    bind_buffer_memory: FnBindBufferMemory,
    map_memory: FnMapMemory,
    unmap_memory: FnUnmapMemory,
    create_shader_module: FnCreateShaderModule,
    destroy_shader_module: FnDestroyShaderModule,
    create_desc_set_layout: FnCreateDescriptorSetLayout,
    destroy_desc_set_layout: FnDestroyDescriptorSetLayout,
    create_pipeline_layout: FnCreatePipelineLayout,
    destroy_pipeline_layout: FnDestroyPipelineLayout,
    create_compute_pipelines: FnCreateComputePipelines,
    destroy_pipeline: FnDestroyPipeline,
    create_desc_pool: FnCreateDescriptorPool,
    destroy_desc_pool: FnDestroyDescriptorPool,
    alloc_desc_sets: FnAllocateDescriptorSets,
    free_desc_sets: FnFreeDescriptorSets,
    update_desc_sets: FnUpdateDescriptorSets,
    create_cmd_pool: FnCreateCommandPool,
    destroy_cmd_pool: FnDestroyCommandPool,
    alloc_cmd_bufs: FnAllocateCommandBuffers,
    free_cmd_bufs: FnFreeCommandBuffers,
    begin_cmd_buf: FnBeginCommandBuffer,
    end_cmd_buf: FnEndCommandBuffer,
    reset_cmd_buf: FnResetCommandBuffer,
    cmd_bind_pipeline: FnCmdBindPipeline,
    cmd_bind_desc_sets: FnCmdBindDescriptorSets,
    cmd_push_constants: FnCmdPushConstants,
    cmd_dispatch: FnCmdDispatch,
    cmd_pipeline_barrier: FnCmdPipelineBarrier,
    queue_submit: FnQueueSubmit,
    queue_wait_idle: FnQueueWaitIdle,
    create_fence: FnCreateFence,
    destroy_fence: FnDestroyFence,
    wait_for_fences: FnWaitForFences,
    reset_fences: FnResetFences,
    cmd_copy_buffer: Option<FnCmdCopyBuffer>,
    create_pipeline_cache: Option<FnCreatePipelineCache>,
    destroy_pipeline_cache: Option<FnDestroyPipelineCache>,
    get_pipeline_cache_data: Option<FnGetPipelineCacheData>,
}

unsafe fn load_sym<T: Copy>(
    get_proc: FnGetInstanceProcAddr,
    instance: VkInstance,
    name: &CStr,
) -> Result<T, String> {
    // SAFETY: Caller supplies a valid Vulkan instance (or null for global fns)
    // and NUL-terminated ASCII symbol name matching type T's exact C ABI.
    let ptr = unsafe { get_proc(instance, name.as_ptr()) };
    if ptr.is_null() {
        return Err(format!("missing Vulkan symbol {}", name.to_string_lossy()));
    }
    // SAFETY: Vulkan guarantees every returned function pointer matches the
    // specification signature for `name`; size_of::<T>() == size_of::<*mut c_void>().
    debug_assert_eq!(size_of::<T>(), size_of::<*mut c_void>());
    Ok(unsafe { core::mem::transmute_copy(&ptr) })
}

unsafe fn load_opt_sym<T: Copy>(
    get_proc: FnGetInstanceProcAddr,
    instance: VkInstance,
    name: &CStr,
) -> Option<T> {
    // SAFETY: Same contract as `load_sym`, returning `None` when absent.
    unsafe { load_sym(get_proc, instance, name) }.ok()
}

/// Active Vulkan compute context owning the loader handle, device, queue, and
/// live allocations.
pub struct VulkanBackend {
    instance: VkInstance,
    pub phys_devices: Vec<VkPhysicalDevice>,
    pub device_infos: Vec<VulkanDeviceInfo>,
    active_device_idx: usize,
    device: VkDevice,
    queue: VkQueue,
    mem_props: VkPhysicalDeviceMemoryProperties,
    cmd_pool: VkCommandPool,
    cmd_buf: VkCommandBuffer,
    desc_pools: Vec<VkDescriptorPool>,
    pipeline_cache: VkPipelineCache,
    pipeline_cache_path: Option<std::path::PathBuf>,
    fence: VkFence,
    fns: VkFns,
    pub buffers: BTreeMap<u64, VulkanBuffer>,
    pub pipelines: BTreeMap<u64, VulkanPipeline>,
    next_pipeline_id: u64,
    dispatch_count: u64,
    desc_update_skips: u64,
    // Dropped last so the dynamic library stays loaded through `Drop::drop`.
    _lib: VulkanLibrary,
}

// SAFETY: VulkanBackend is exclusively held inside a global Mutex.
unsafe impl Send for VulkanBackend {}

impl VulkanBackend {
    /// Initializes Vulkan via the cross-platform [`VulkanLibrary`] loader with
    /// optional `ELYSIAN_CUDA_VK_DEVICE` selection and automatic Mesa Lavapipe fallback.
    pub fn init() -> Result<Self, String> {
        let lib = VulkanLibrary::load()?;
        let gipa_raw = lib
            .get_symbol(c"vkGetInstanceProcAddr")
            .ok_or_else(|| "vkGetInstanceProcAddr not found in Vulkan loader".to_owned())?;
        // SAFETY: `vkGetInstanceProcAddr` matches `FnGetInstanceProcAddr`.
        let get_proc: FnGetInstanceProcAddr = unsafe { core::mem::transmute_copy(&gipa_raw) };

        let create_instance: FnCreateInstance =
            unsafe { load_sym(get_proc, ptr::null_mut(), c"vkCreateInstance") }?;
        let mut instance_ver = VK_API_VERSION_1_2;
        if let Some(enum_ver) = unsafe {
            load_opt_sym::<FnEnumerateInstanceVersion>(
                get_proc,
                ptr::null_mut(),
                c"vkEnumerateInstanceVersion",
            )
        } {
            let mut queried = VK_API_VERSION_1_2;
            // SAFETY: Valid writable u32 pointer passed to vkEnumerateInstanceVersion.
            if unsafe { enum_ver(&mut queried) } == VK_SUCCESS {
                instance_ver = negotiate_vulkan_api_version(queried);
            }
        }
        let use_portability = requires_portability_extensions(TargetOs::current());
        let inst_exts: [*const c_char; 1] = [VK_KHR_PORTABILITY_ENUMERATION_EXT.as_ptr()];
        let (inst_flags, inst_ext_count, inst_ext_ptr) = if use_portability {
            (
                VK_INSTANCE_CREATE_ENUMERATE_PORTABILITY_BIT_KHR,
                inst_exts.len() as u32,
                inst_exts.as_ptr(),
            )
        } else {
            (0, 0, ptr::null())
        };
        let app_name = c"elysian-cuda-vk";
        let app_info = VkApplicationInfo {
            s_type: VK_STRUCTURE_TYPE_APPLICATION_INFO,
            p_next: ptr::null(),
            p_application_name: app_name.as_ptr(),
            application_version: 1,
            p_engine_name: app_name.as_ptr(),
            engine_version: 1,
            api_version: instance_ver,
        };
        let inst_info = VkInstanceCreateInfo {
            s_type: VK_STRUCTURE_TYPE_INSTANCE_CREATE_INFO,
            p_next: ptr::null(),
            flags: inst_flags,
            p_application_info: &app_info,
            enabled_layer_count: 0,
            pp_enabled_layer_names: ptr::null(),
            enabled_extension_count: inst_ext_count,
            pp_enabled_extension_names: inst_ext_ptr,
        };
        let mut instance: VkInstance = ptr::null_mut();
        // SAFETY: All pointers in `inst_info` stay valid for the duration of the call.
        let res = unsafe { create_instance(&inst_info, ptr::null(), &mut instance) };
        if res != VK_SUCCESS || instance.is_null() {
            return Err(format!("vkCreateInstance failed with VkResult={res}"));
        }

        let enum_phys: FnEnumeratePhysicalDevices =
            unsafe { load_sym(get_proc, instance, c"vkEnumeratePhysicalDevices") }?;
        let fns = VkFns {
            destroy_instance: unsafe { load_sym(get_proc, instance, c"vkDestroyInstance") }?,
            get_phys_props: unsafe {
                load_sym(get_proc, instance, c"vkGetPhysicalDeviceProperties")
            }?,
            get_phys_mem_props: unsafe {
                load_sym(get_proc, instance, c"vkGetPhysicalDeviceMemoryProperties")
            }?,
            get_queue_families: unsafe {
                load_sym(
                    get_proc,
                    instance,
                    c"vkGetPhysicalDeviceQueueFamilyProperties",
                )
            }?,
            create_device: unsafe { load_sym(get_proc, instance, c"vkCreateDevice") }?,
            destroy_device: unsafe { load_sym(get_proc, instance, c"vkDestroyDevice") }?,
            get_device_queue: unsafe { load_sym(get_proc, instance, c"vkGetDeviceQueue") }?,
            device_wait_idle: unsafe { load_sym(get_proc, instance, c"vkDeviceWaitIdle") }?,
            create_buffer: unsafe { load_sym(get_proc, instance, c"vkCreateBuffer") }?,
            destroy_buffer: unsafe { load_sym(get_proc, instance, c"vkDestroyBuffer") }?,
            get_buf_mem_reqs: unsafe {
                load_sym(get_proc, instance, c"vkGetBufferMemoryRequirements")
            }?,
            allocate_memory: unsafe { load_sym(get_proc, instance, c"vkAllocateMemory") }?,
            free_memory: unsafe { load_sym(get_proc, instance, c"vkFreeMemory") }?,
            bind_buffer_memory: unsafe { load_sym(get_proc, instance, c"vkBindBufferMemory") }?,
            map_memory: unsafe { load_sym(get_proc, instance, c"vkMapMemory") }?,
            unmap_memory: unsafe { load_sym(get_proc, instance, c"vkUnmapMemory") }?,
            create_shader_module: unsafe { load_sym(get_proc, instance, c"vkCreateShaderModule") }?,
            destroy_shader_module: unsafe {
                load_sym(get_proc, instance, c"vkDestroyShaderModule")
            }?,
            create_desc_set_layout: unsafe {
                load_sym(get_proc, instance, c"vkCreateDescriptorSetLayout")
            }?,
            destroy_desc_set_layout: unsafe {
                load_sym(get_proc, instance, c"vkDestroyDescriptorSetLayout")
            }?,
            create_pipeline_layout: unsafe {
                load_sym(get_proc, instance, c"vkCreatePipelineLayout")
            }?,
            destroy_pipeline_layout: unsafe {
                load_sym(get_proc, instance, c"vkDestroyPipelineLayout")
            }?,
            create_compute_pipelines: unsafe {
                load_sym(get_proc, instance, c"vkCreateComputePipelines")
            }?,
            destroy_pipeline: unsafe { load_sym(get_proc, instance, c"vkDestroyPipeline") }?,
            create_desc_pool: unsafe { load_sym(get_proc, instance, c"vkCreateDescriptorPool") }?,
            destroy_desc_pool: unsafe { load_sym(get_proc, instance, c"vkDestroyDescriptorPool") }?,
            alloc_desc_sets: unsafe { load_sym(get_proc, instance, c"vkAllocateDescriptorSets") }?,
            free_desc_sets: unsafe { load_sym(get_proc, instance, c"vkFreeDescriptorSets") }?,
            update_desc_sets: unsafe { load_sym(get_proc, instance, c"vkUpdateDescriptorSets") }?,
            create_cmd_pool: unsafe { load_sym(get_proc, instance, c"vkCreateCommandPool") }?,
            destroy_cmd_pool: unsafe { load_sym(get_proc, instance, c"vkDestroyCommandPool") }?,
            alloc_cmd_bufs: unsafe { load_sym(get_proc, instance, c"vkAllocateCommandBuffers") }?,
            free_cmd_bufs: unsafe { load_sym(get_proc, instance, c"vkFreeCommandBuffers") }?,
            begin_cmd_buf: unsafe { load_sym(get_proc, instance, c"vkBeginCommandBuffer") }?,
            end_cmd_buf: unsafe { load_sym(get_proc, instance, c"vkEndCommandBuffer") }?,
            reset_cmd_buf: unsafe { load_sym(get_proc, instance, c"vkResetCommandBuffer") }?,
            cmd_bind_pipeline: unsafe { load_sym(get_proc, instance, c"vkCmdBindPipeline") }?,
            cmd_bind_desc_sets: unsafe {
                load_sym(get_proc, instance, c"vkCmdBindDescriptorSets")
            }?,
            cmd_push_constants: unsafe { load_sym(get_proc, instance, c"vkCmdPushConstants") }?,
            cmd_dispatch: unsafe { load_sym(get_proc, instance, c"vkCmdDispatch") }?,
            cmd_pipeline_barrier: unsafe { load_sym(get_proc, instance, c"vkCmdPipelineBarrier") }?,
            queue_submit: unsafe { load_sym(get_proc, instance, c"vkQueueSubmit") }?,
            queue_wait_idle: unsafe { load_sym(get_proc, instance, c"vkQueueWaitIdle") }?,
            create_fence: unsafe { load_sym(get_proc, instance, c"vkCreateFence") }?,
            destroy_fence: unsafe { load_sym(get_proc, instance, c"vkDestroyFence") }?,
            wait_for_fences: unsafe { load_sym(get_proc, instance, c"vkWaitForFences") }?,
            reset_fences: unsafe { load_sym(get_proc, instance, c"vkResetFences") }?,
            cmd_copy_buffer: unsafe { load_opt_sym(get_proc, instance, c"vkCmdCopyBuffer") },
            create_pipeline_cache: unsafe {
                load_opt_sym(get_proc, instance, c"vkCreatePipelineCache")
            },
            destroy_pipeline_cache: unsafe {
                load_opt_sym(get_proc, instance, c"vkDestroyPipelineCache")
            },
            get_pipeline_cache_data: unsafe {
                load_opt_sym(get_proc, instance, c"vkGetPipelineCacheData")
            },
        };
        let enum_dev_exts: Option<FnEnumerateDeviceExtensionProperties> =
            unsafe { load_opt_sym(get_proc, instance, c"vkEnumerateDeviceExtensionProperties") };
        let get_phys_props2: Option<FnGetPhysicalDeviceProperties2> =
            unsafe { load_opt_sym(get_proc, instance, c"vkGetPhysicalDeviceProperties2") };

        let mut phys_count = 0u32;
        // SAFETY: Querying physical device count with null output pointer per Vulkan spec.
        let r1 = unsafe { enum_phys(instance, &mut phys_count, ptr::null_mut()) };
        if r1 != VK_SUCCESS || phys_count == 0 {
            // SAFETY: Valid instance.
            unsafe { (fns.destroy_instance)(instance, ptr::null()) };
            return Err("no Vulkan physical devices found (set VK_ICD_FILENAMES to lvp_icd.x86_64.json for Lavapipe)".to_owned());
        }
        let mut phys_devices = vec![ptr::null_mut(); phys_count as usize];
        // SAFETY: `phys_devices` has capacity `phys_count`.
        let r2 = unsafe { enum_phys(instance, &mut phys_count, phys_devices.as_mut_ptr()) };
        if r2 != VK_SUCCESS {
            unsafe { (fns.destroy_instance)(instance, ptr::null()) };
            return Err(format!("vkEnumeratePhysicalDevices failed: {r2}"));
        }

        let mut device_infos = Vec::with_capacity(phys_devices.len());
        let mut device_has_portability_subset = Vec::with_capacity(phys_devices.len());
        for &pd in &phys_devices {
            let mut props = VkPhysicalDevicePropertiesBuf { bytes: [0; 1024] };
            // SAFETY: `props` is 8-byte aligned and larger than VkPhysicalDeviceProperties.
            unsafe { (fns.get_phys_props)(pd, &mut props) };
            let api_version = u32::from_ne_bytes([
                props.bytes[0],
                props.bytes[1],
                props.bytes[2],
                props.bytes[3],
            ]);
            let vendor_id = u32::from_ne_bytes([
                props.bytes[8],
                props.bytes[9],
                props.bytes[10],
                props.bytes[11],
            ]);
            let device_type = u32::from_ne_bytes([
                props.bytes[16],
                props.bytes[17],
                props.bytes[18],
                props.bytes[19],
            ]);
            // SAFETY: deviceName starts at offset 20 and is NUL-terminated per Vulkan spec.
            let name = unsafe { CStr::from_ptr(props.bytes.as_ptr().add(20).cast::<c_char>()) }
                .to_string_lossy()
                .into_owned();

            let mut subgroup_size = 32u32;
            if let Some(gp2) = get_phys_props2 {
                let mut sg = VkPhysicalDeviceSubgroupProperties {
                    s_type: VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_SUBGROUP_PROPERTIES,
                    p_next: ptr::null_mut(),
                    subgroup_size: 32,
                    supported_stages: 0,
                    supported_operations: 0,
                    quad_operations_in_all_stages: 0,
                };
                let mut p2 = VkPhysicalDeviceProperties2 {
                    s_type: VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_PROPERTIES_2,
                    p_next: (&raw mut sg).cast::<c_void>(),
                    properties: VkPhysicalDevicePropertiesBuf { bytes: [0; 1024] },
                };
                // SAFETY: Valid physical device and properly chained VkPhysicalDeviceSubgroupProperties.
                unsafe { gp2(pd, &mut p2) };
                if sg.subgroup_size > 0 {
                    subgroup_size = sg.subgroup_size;
                }
            }

            let mut has_fp16 = false;
            let mut has_cooperative_matrix = false;
            let mut has_ext_mem_fd = false;
            let mut has_dmabuf = false;
            let mut has_portability_subset = false;
            if let Some(enum_exts) = enum_dev_exts {
                let mut ext_count = 0u32;
                // SAFETY: Querying device extension count with null buffer.
                if unsafe { enum_exts(pd, ptr::null(), &mut ext_count, ptr::null_mut()) }
                    == VK_SUCCESS
                    && ext_count > 0
                {
                    let mut exts = vec![
                        VkExtensionProperties {
                            extension_name: [0; 256],
                            spec_version: 0,
                        };
                        ext_count as usize
                    ];
                    // SAFETY: `exts` has length `ext_count`.
                    if unsafe { enum_exts(pd, ptr::null(), &mut ext_count, exts.as_mut_ptr()) }
                        == VK_SUCCESS
                    {
                        for ext in exts.iter().take(ext_count as usize) {
                            // SAFETY: Vulkan guarantees NUL-terminated ASCII extension name.
                            let ename = unsafe { CStr::from_ptr(ext.extension_name.as_ptr()) }
                                .to_string_lossy();
                            match ename.as_ref() {
                                "VK_KHR_shader_float16_int8" => has_fp16 = true,
                                "VK_KHR_cooperative_matrix" => has_cooperative_matrix = true,
                                "VK_KHR_external_memory_fd" => has_ext_mem_fd = true,
                                "VK_EXT_external_memory_dma_buf" => has_dmabuf = true,
                                "VK_KHR_portability_subset" => has_portability_subset = true,
                                _ => {}
                            }
                        }
                    }
                }
            }
            device_has_portability_subset.push(has_portability_subset);

            let mut mem_props = MaybeUninit::<VkPhysicalDeviceMemoryProperties>::zeroed();
            // SAFETY: Output buffer has exact layout of VkPhysicalDeviceMemoryProperties.
            let mem_props = unsafe {
                (fns.get_phys_mem_props)(pd, mem_props.as_mut_ptr());
                mem_props.assume_init()
            };
            let heap_count = (mem_props.memory_heap_count as usize).min(16);
            let mut total_mem_bytes = 0u64;
            for h in &mem_props.memory_heaps[..heap_count] {
                total_mem_bytes = total_mem_bytes.max(h.size);
            }
            let type_count = (mem_props.memory_type_count as usize).min(32);
            let rebar_mask = VK_MEMORY_PROPERTY_DEVICE_LOCAL_BIT
                | VK_MEMORY_PROPERTY_HOST_VISIBLE_BIT
                | VK_MEMORY_PROPERTY_HOST_COHERENT_BIT;
            let is_rebar = mem_props.memory_types[..type_count]
                .iter()
                .any(|t| (t.property_flags & rebar_mask) == rebar_mask);
            let has_device_local = mem_props.memory_types[..type_count]
                .iter()
                .any(|t| (t.property_flags & VK_MEMORY_PROPERTY_DEVICE_LOCAL_BIT) != 0);

            let mut qf_count = 0u32;
            // SAFETY: Query queue family count per Vulkan spec.
            unsafe { (fns.get_queue_families)(pd, &mut qf_count, ptr::null_mut()) };
            let mut qfs = Vec::with_capacity(qf_count as usize);
            if qf_count > 0 {
                qfs.resize_with(qf_count as usize, || VkQueueFamilyProperties {
                    queue_flags: 0,
                    queue_count: 0,
                    timestamp_valid_bits: 0,
                    min_image_transfer_granularity: [0; 3],
                });
                // SAFETY: `qfs` holds `qf_count` elements.
                unsafe { (fns.get_queue_families)(pd, &mut qf_count, qfs.as_mut_ptr()) };
            }
            let q_flags: Vec<u32> = qfs.iter().map(|q| q.queue_flags).collect();
            let q_counts: Vec<u32> = qfs.iter().map(|q| q.queue_count).collect();
            let (compute_qf, has_dedicated_compute_queue) =
                choose_compute_queue_family(&q_flags, &q_counts);
            let transfer_queue_family =
                choose_transfer_queue_family(&q_flags, &q_counts, compute_qf);

            device_infos.push(VulkanDeviceInfo {
                name,
                vendor_id,
                api_version,
                device_type,
                total_mem_bytes,
                is_rebar,
                has_device_local,
                subgroup_size,
                has_fp16,
                has_cooperative_matrix,
                has_dmabuf_interop: has_ext_mem_fd && has_dmabuf,
                compute_queue_family: compute_qf,
                has_dedicated_compute_queue,
                transfer_queue_family,
            });
        }

        let active_device_idx = match select_device_index(&device_infos) {
            Ok(idx) => idx,
            Err(err) => {
                // SAFETY: Clean up instance on fail-closed selection error; `lib` drops automatically.
                unsafe { (fns.destroy_instance)(instance, ptr::null()) };
                return Err(err.to_owned());
            }
        };
        let chosen_pd = phys_devices[active_device_idx];
        let chosen_qf = device_infos[active_device_idx].compute_queue_family;

        let mut mem_props = MaybeUninit::<VkPhysicalDeviceMemoryProperties>::zeroed();
        // SAFETY: Valid physical device and properly sized output struct.
        let mem_props = unsafe {
            (fns.get_phys_mem_props)(chosen_pd, mem_props.as_mut_ptr());
            mem_props.assume_init()
        };

        let priority = 1.0f32;
        let q_info = VkDeviceQueueCreateInfo {
            s_type: VK_STRUCTURE_TYPE_DEVICE_QUEUE_CREATE_INFO,
            p_next: ptr::null(),
            flags: 0,
            queue_family_index: chosen_qf,
            queue_count: 1,
            p_queue_priorities: &priority,
        };
        let dev_exts: [*const c_char; 1] = [VK_KHR_PORTABILITY_SUBSET_EXT.as_ptr()];
        let enable_subset = use_portability
            && device_has_portability_subset
                .get(active_device_idx)
                .copied()
                .unwrap_or(false);
        let (dev_ext_count, dev_ext_ptr) = if enable_subset {
            (dev_exts.len() as u32, dev_exts.as_ptr())
        } else {
            (0, ptr::null())
        };
        let d_info = VkDeviceCreateInfo {
            s_type: VK_STRUCTURE_TYPE_DEVICE_CREATE_INFO,
            p_next: ptr::null(),
            flags: 0,
            queue_create_info_count: 1,
            p_queue_create_infos: &q_info,
            enabled_layer_count: 0,
            pp_enabled_layer_names: ptr::null(),
            enabled_extension_count: dev_ext_count,
            pp_enabled_extension_names: dev_ext_ptr,
            p_enabled_features: ptr::null(),
        };
        let mut device: VkDevice = ptr::null_mut();
        // SAFETY: All pointers in `d_info` stay live across vkCreateDevice.
        let d_res = unsafe { (fns.create_device)(chosen_pd, &d_info, ptr::null(), &mut device) };
        if d_res != VK_SUCCESS || device.is_null() {
            unsafe { (fns.destroy_instance)(instance, ptr::null()) };
            return Err(format!("vkCreateDevice failed: {d_res}"));
        }

        let mut queue: VkQueue = ptr::null_mut();
        // SAFETY: Queue family `chosen_qf` exists with count >= 1.
        unsafe { (fns.get_device_queue)(device, chosen_qf, 0, &mut queue) };

        let pool_info = VkCommandPoolCreateInfo {
            s_type: VK_STRUCTURE_TYPE_COMMAND_POOL_CREATE_INFO,
            p_next: ptr::null(),
            flags: VK_COMMAND_POOL_CREATE_RESET_COMMAND_BUFFER_BIT,
            queue_family_index: chosen_qf,
        };
        let mut cmd_pool: VkCommandPool = 0;
        // SAFETY: Valid device and create info.
        let cp_res =
            unsafe { (fns.create_cmd_pool)(device, &pool_info, ptr::null(), &mut cmd_pool) };
        if cp_res != VK_SUCCESS {
            // SAFETY: Cleaning up initialized Vulkan objects on error.
            unsafe {
                (fns.destroy_device)(device, ptr::null());
                (fns.destroy_instance)(instance, ptr::null());
            }
            return Err(format!("vkCreateCommandPool failed: {cp_res}"));
        }

        let cb_info = VkCommandBufferAllocateInfo {
            s_type: VK_STRUCTURE_TYPE_COMMAND_BUFFER_ALLOCATE_INFO,
            p_next: ptr::null(),
            command_pool: cmd_pool,
            level: VK_COMMAND_BUFFER_LEVEL_PRIMARY,
            command_buffer_count: 1,
        };
        let mut cmd_buf: VkCommandBuffer = ptr::null_mut();
        // SAFETY: Valid device and command pool.
        let cb_res = unsafe { (fns.alloc_cmd_bufs)(device, &cb_info, &mut cmd_buf) };
        if cb_res != VK_SUCCESS {
            // SAFETY: Cleaning up initialized Vulkan objects on error.
            unsafe {
                (fns.destroy_cmd_pool)(device, cmd_pool, ptr::null());
                (fns.destroy_device)(device, ptr::null());
                (fns.destroy_instance)(instance, ptr::null());
            }
            return Err(format!("vkAllocateCommandBuffers failed: {cb_res}"));
        }

        let dp_sizes = [VkDescriptorPoolSize {
            ty: VK_DESCRIPTOR_TYPE_STORAGE_BUFFER,
            descriptor_count: DESC_POOL_DEFAULT_DESCS,
        }];
        let dp_info = VkDescriptorPoolCreateInfo {
            s_type: VK_STRUCTURE_TYPE_DESCRIPTOR_POOL_CREATE_INFO,
            p_next: ptr::null(),
            flags: VK_DESCRIPTOR_POOL_CREATE_FREE_DESCRIPTOR_SET_BIT,
            max_sets: DESC_POOL_MAX_SETS,
            pool_size_count: dp_sizes.len() as u32,
            p_pool_sizes: dp_sizes.as_ptr(),
        };
        let mut desc_pool: VkDescriptorPool = 0;
        // SAFETY: Valid device and descriptor pool sizes.
        let dp_res =
            unsafe { (fns.create_desc_pool)(device, &dp_info, ptr::null(), &mut desc_pool) };
        if dp_res != VK_SUCCESS {
            // SAFETY: Cleaning up initialized Vulkan objects on error.
            unsafe {
                (fns.free_cmd_bufs)(device, cmd_pool, 1, &cmd_buf);
                (fns.destroy_cmd_pool)(device, cmd_pool, ptr::null());
                (fns.destroy_device)(device, ptr::null());
                (fns.destroy_instance)(instance, ptr::null());
            }
            return Err(format!("vkCreateDescriptorPool failed: {dp_res}"));
        }

        let fence_info = VkFenceCreateInfo {
            s_type: VK_STRUCTURE_TYPE_FENCE_CREATE_INFO,
            p_next: ptr::null(),
            flags: 0,
        };
        let mut fence: VkFence = 0;
        // SAFETY: Valid device and fence create info.
        let f_res = unsafe { (fns.create_fence)(device, &fence_info, ptr::null(), &mut fence) };
        if f_res != VK_SUCCESS {
            // SAFETY: Cleaning up initialized Vulkan objects on error.
            unsafe {
                (fns.destroy_desc_pool)(device, desc_pool, ptr::null());
                (fns.free_cmd_bufs)(device, cmd_pool, 1, &cmd_buf);
                (fns.destroy_cmd_pool)(device, cmd_pool, ptr::null());
                (fns.destroy_device)(device, ptr::null());
                (fns.destroy_instance)(instance, ptr::null());
            }
            return Err(format!("vkCreateFence failed: {f_res}"));
        }

        let pipeline_cache_path = env::var("ELYSIAN_CUDA_VK_PIPELINE_CACHE")
            .ok()
            .filter(|s| !s.is_empty())
            .map(std::path::PathBuf::from);
        let initial_cache_bytes = pipeline_cache_path
            .as_ref()
            .and_then(|p| std::fs::read(p).ok())
            .unwrap_or_default();
        let mut pipeline_cache: VkPipelineCache = 0;
        if let Some(create_pc) = fns.create_pipeline_cache {
            let pc_info = VkPipelineCacheCreateInfo {
                s_type: VK_STRUCTURE_TYPE_PIPELINE_CACHE_CREATE_INFO,
                p_next: ptr::null(),
                flags: 0,
                initial_data_size: initial_cache_bytes.len(),
                p_initial_data: if initial_cache_bytes.is_empty() {
                    ptr::null()
                } else {
                    initial_cache_bytes.as_ptr().cast::<c_void>()
                },
            };
            // SAFETY: Valid device and cache create info; if initial data is incompatible,
            // fall back cleanly to an empty pipeline cache.
            if unsafe { create_pc(device, &pc_info, ptr::null(), &mut pipeline_cache) }
                != VK_SUCCESS
            {
                let empty_pc = VkPipelineCacheCreateInfo {
                    s_type: VK_STRUCTURE_TYPE_PIPELINE_CACHE_CREATE_INFO,
                    p_next: ptr::null(),
                    flags: 0,
                    initial_data_size: 0,
                    p_initial_data: ptr::null(),
                };
                if unsafe { create_pc(device, &empty_pc, ptr::null(), &mut pipeline_cache) }
                    != VK_SUCCESS
                {
                    pipeline_cache = 0;
                }
            }
        }

        Ok(Self {
            instance,
            phys_devices,
            device_infos,
            active_device_idx,
            device,
            queue,
            mem_props,
            cmd_pool,
            cmd_buf,
            desc_pools: vec![desc_pool],
            pipeline_cache,
            pipeline_cache_path,
            fence,
            fns,
            buffers: BTreeMap::new(),
            pipelines: BTreeMap::new(),
            next_pipeline_id: 1,
            dispatch_count: 0,
            desc_update_skips: 0,
            _lib: lib,
        })
    }

    pub fn active_device_info(&self) -> &VulkanDeviceInfo {
        &self.device_infos[self.active_device_idx]
    }

    /// Returns `(rebar_buffers, device_local_staged_buffers, host_visible_buffers)`.
    pub fn memory_tier_stats(&self) -> (usize, usize, usize) {
        let mut rebar = 0usize;
        let mut staged = 0usize;
        let mut host = 0usize;
        for b in self.buffers.values() {
            match b.tier {
                MemoryTier::RebarDeviceLocalHostVisible => {
                    debug_assert!(b.is_rebar && b.is_device_local);
                    rebar += 1;
                }
                MemoryTier::DeviceLocalStaged => {
                    debug_assert!(!b.is_rebar && b.is_device_local);
                    staged += 1;
                }
                MemoryTier::HostVisibleCoherent => {
                    host += 1;
                }
            }
        }
        (rebar, staged, host)
    }

    /// Writes `VkPipelineCache` bytes to `ELYSIAN_CUDA_VK_PIPELINE_CACHE` if configured.
    pub fn flush_pipeline_cache(&self) -> Option<usize> {
        if self.pipeline_cache == 0 {
            return None;
        }
        let (path, get_data) = (
            self.pipeline_cache_path.as_ref()?,
            self.fns.get_pipeline_cache_data?,
        );
        let mut size = 0usize;
        // SAFETY: Querying pipeline cache data size with null buffer.
        if unsafe { get_data(self.device, self.pipeline_cache, &mut size, ptr::null_mut()) }
            != VK_SUCCESS
            || size == 0
        {
            return None;
        }
        let mut data = vec![0u8; size];
        // SAFETY: `data` has capacity `size`.
        if unsafe {
            get_data(
                self.device,
                self.pipeline_cache,
                &mut size,
                data.as_mut_ptr().cast::<c_void>(),
            )
        } != VK_SUCCESS
        {
            return None;
        }
        data.truncate(size);
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            let _ = std::fs::create_dir_all(parent);
        }
        std::fs::write(path, &data).ok()?;
        Some(data.len())
    }

    pub fn device_count(&self) -> usize {
        self.phys_devices.len()
    }

    fn find_memory_type(&self, type_bits: u32, required: VkFlags) -> Option<u32> {
        let count = (self.mem_props.memory_type_count as usize).min(32);
        for (i, mem_type) in self.mem_props.memory_types.iter().enumerate().take(count) {
            if (type_bits & (1u32 << i)) != 0 && (mem_type.property_flags & required) == required {
                return Some(i as u32);
            }
        }
        None
    }

    fn select_mem_tier(&self, type_bits: u32) -> Option<crate::hw_policy::MemorySelection> {
        let count = (self.mem_props.memory_type_count as usize).min(32);
        let flags: Vec<u32> = self.mem_props.memory_types[..count]
            .iter()
            .map(|t| t.property_flags)
            .collect();
        select_memory_type(&flags, type_bits)
    }

    fn alloc_raw_buffer(
        &self,
        size: u64,
        required_host: bool,
    ) -> Result<(VkBuffer, VkDeviceMemory, *mut u8, MemoryTier, u32), String> {
        let alloc_bytes = size.max(16);
        let b_info = VkBufferCreateInfo {
            s_type: VK_STRUCTURE_TYPE_BUFFER_CREATE_INFO,
            p_next: ptr::null(),
            flags: 0,
            size: alloc_bytes,
            usage: VK_BUFFER_USAGE_STORAGE_BUFFER_BIT
                | VK_BUFFER_USAGE_TRANSFER_SRC_BIT
                | VK_BUFFER_USAGE_TRANSFER_DST_BIT,
            sharing_mode: VK_SHARING_MODE_EXCLUSIVE,
            queue_family_index_count: 0,
            p_queue_family_indices: ptr::null(),
        };
        let mut buffer: VkBuffer = 0;
        // SAFETY: Valid device and buffer create info.
        let r = unsafe { (self.fns.create_buffer)(self.device, &b_info, ptr::null(), &mut buffer) };
        if r != VK_SUCCESS {
            return Err(format!("vkCreateBuffer failed: {r}"));
        }

        let mut reqs = VkMemoryRequirements {
            size: 0,
            alignment: 0,
            memory_type_bits: 0,
        };
        // SAFETY: Valid device and buffer.
        unsafe { (self.fns.get_buf_mem_reqs)(self.device, buffer, &mut reqs) };
        let (mem_type, tier, mem_flags) = if required_host {
            let Some(idx) = self.find_memory_type(
                reqs.memory_type_bits,
                VK_MEMORY_PROPERTY_HOST_VISIBLE_BIT | VK_MEMORY_PROPERTY_HOST_COHERENT_BIT,
            ) else {
                unsafe { (self.fns.destroy_buffer)(self.device, buffer, ptr::null()) };
                return Err("no HOST_VISIBLE|HOST_COHERENT staging memory type".to_owned());
            };
            (
                idx,
                MemoryTier::HostVisibleCoherent,
                self.mem_props.memory_types[idx as usize].property_flags,
            )
        } else {
            let Some(sel) = self.select_mem_tier(reqs.memory_type_bits) else {
                unsafe { (self.fns.destroy_buffer)(self.device, buffer, ptr::null()) };
                return Err("no compatible Vulkan memory type".to_owned());
            };
            (sel.index, sel.tier, sel.flags)
        };

        let a_info = VkMemoryAllocateInfo {
            s_type: VK_STRUCTURE_TYPE_MEMORY_ALLOCATE_INFO,
            p_next: ptr::null(),
            allocation_size: reqs.size,
            memory_type_index: mem_type,
        };
        let mut memory: VkDeviceMemory = 0;
        // SAFETY: Valid device and allocate info.
        let ar =
            unsafe { (self.fns.allocate_memory)(self.device, &a_info, ptr::null(), &mut memory) };
        if ar != VK_SUCCESS {
            unsafe { (self.fns.destroy_buffer)(self.device, buffer, ptr::null()) };
            return Err(format!("vkAllocateMemory failed: {ar}"));
        }

        // SAFETY: Buffer and memory were just created with matching requirements.
        let br = unsafe { (self.fns.bind_buffer_memory)(self.device, buffer, memory, 0) };
        if br != VK_SUCCESS {
            unsafe {
                (self.fns.free_memory)(self.device, memory, ptr::null());
                (self.fns.destroy_buffer)(self.device, buffer, ptr::null());
            }
            return Err(format!("vkBindBufferMemory failed: {br}"));
        }

        let mapped_ptr = if tier == MemoryTier::DeviceLocalStaged {
            ptr::null_mut()
        } else {
            let mut mapped: *mut c_void = ptr::null_mut();
            // SAFETY: Memory is HOST_VISIBLE and not yet mapped.
            let mr = unsafe {
                (self.fns.map_memory)(self.device, memory, 0, VK_WHOLE_SIZE, 0, &mut mapped)
            };
            if mr != VK_SUCCESS || mapped.is_null() {
                unsafe {
                    (self.fns.free_memory)(self.device, memory, ptr::null());
                    (self.fns.destroy_buffer)(self.device, buffer, ptr::null());
                }
                return Err(format!("vkMapMemory failed: {mr}"));
            }
            mapped.cast::<u8>()
        };
        Ok((buffer, memory, mapped_ptr, tier, mem_flags))
    }

    fn submit_buffer_copy(
        &self,
        src_buf: VkBuffer,
        src_off: u64,
        dst_buf: VkBuffer,
        dst_off: u64,
        len: u64,
    ) -> Result<(), String> {
        let Some(cmd_copy) = self.fns.cmd_copy_buffer else {
            return Err("vkCmdCopyBuffer unavailable for DEVICE_LOCAL DMA transfer".to_owned());
        };
        let begin = VkCommandBufferBeginInfo {
            s_type: VK_STRUCTURE_TYPE_COMMAND_BUFFER_BEGIN_INFO,
            p_next: ptr::null(),
            flags: VK_COMMAND_BUFFER_USAGE_ONE_TIME_SUBMIT_BIT,
            p_inheritance_info: ptr::null(),
        };
        let pre_barrier = VkMemoryBarrier {
            s_type: VK_STRUCTURE_TYPE_MEMORY_BARRIER,
            p_next: ptr::null(),
            src_access_mask: VK_ACCESS_HOST_WRITE_BIT | VK_ACCESS_SHADER_WRITE_BIT,
            dst_access_mask: VK_ACCESS_TRANSFER_READ_BIT,
        };
        let post_barrier = VkMemoryBarrier {
            s_type: VK_STRUCTURE_TYPE_MEMORY_BARRIER,
            p_next: ptr::null(),
            src_access_mask: VK_ACCESS_TRANSFER_WRITE_BIT,
            dst_access_mask: VK_ACCESS_HOST_READ_BIT | VK_ACCESS_SHADER_READ_BIT,
        };
        let region = VkBufferCopy {
            src_offset: src_off,
            dst_offset: dst_off,
            size: len,
        };
        let submit = VkSubmitInfo {
            s_type: VK_STRUCTURE_TYPE_SUBMIT_INFO,
            p_next: ptr::null(),
            wait_semaphore_count: 0,
            p_wait_semaphores: ptr::null(),
            p_wait_dst_stage_mask: ptr::null(),
            command_buffer_count: 1,
            p_command_buffers: &self.cmd_buf,
            signal_semaphore_count: 0,
            p_signal_semaphores: ptr::null(),
        };
        // SAFETY: Runtime Mutex serializes single command buffer and fence reuse.
        unsafe {
            let _ = (self.fns.reset_cmd_buf)(self.cmd_buf, 0);
            let _ = (self.fns.reset_fences)(self.device, 1, &self.fence);
            let r_beg = (self.fns.begin_cmd_buf)(self.cmd_buf, &begin);
            if r_beg != VK_SUCCESS {
                return Err(format!("vkBeginCommandBuffer (copy) failed: {r_beg}"));
            }
            (self.fns.cmd_pipeline_barrier)(
                self.cmd_buf,
                VK_PIPELINE_STAGE_HOST_BIT | VK_PIPELINE_STAGE_COMPUTE_SHADER_BIT,
                VK_PIPELINE_STAGE_TRANSFER_BIT,
                0,
                1,
                &pre_barrier,
                0,
                ptr::null(),
                0,
                ptr::null(),
            );
            cmd_copy(self.cmd_buf, src_buf, dst_buf, 1, &region);
            (self.fns.cmd_pipeline_barrier)(
                self.cmd_buf,
                VK_PIPELINE_STAGE_TRANSFER_BIT,
                VK_PIPELINE_STAGE_HOST_BIT | VK_PIPELINE_STAGE_COMPUTE_SHADER_BIT,
                0,
                1,
                &post_barrier,
                0,
                ptr::null(),
                0,
                ptr::null(),
            );
            let r_end = (self.fns.end_cmd_buf)(self.cmd_buf);
            if r_end != VK_SUCCESS {
                return Err(format!("vkEndCommandBuffer (copy) failed: {r_end}"));
            }
            let r_sub = (self.fns.queue_submit)(self.queue, 1, &submit, self.fence);
            if r_sub != VK_SUCCESS {
                return Err(format!("vkQueueSubmit (copy) failed: {r_sub}"));
            }
            let r_wait = (self.fns.wait_for_fences)(self.device, 1, &self.fence, 1, u64::MAX);
            if r_wait != VK_SUCCESS {
                return Err(format!("vkWaitForFences (copy) failed: {r_wait}"));
            }
        }
        Ok(())
    }

    /// Allocates a storage buffer prioritizing ReBAR -> pure DEVICE_LOCAL -> HOST_VISIBLE.
    pub fn alloc_buffer(&mut self, id: u64, size: u64) -> Result<(), String> {
        let alloc_bytes = size.max(16);
        let (buffer, memory, mapped, tier, mem_flags) =
            self.alloc_raw_buffer(alloc_bytes, false)?;
        let is_device_local = (mem_flags & VK_MEMORY_PROPERTY_DEVICE_LOCAL_BIT) != 0;
        let is_rebar = tier == MemoryTier::RebarDeviceLocalHostVisible;

        self.buffers.insert(
            id,
            VulkanBuffer {
                buffer,
                memory,
                size: alloc_bytes,
                mapped,
                tier,
                is_device_local,
                is_rebar,
            },
        );
        Ok(())
    }

    pub fn free_buffer(&mut self, id: u64) {
        if let Some(buf) = self.buffers.remove(&id) {
            for pipe in self.pipelines.values_mut() {
                if pipe
                    .cached_bindings
                    .iter()
                    .any(|&(h, _, _)| h == buf.buffer)
                {
                    pipe.cached_bindings.clear();
                }
            }
            // SAFETY: Buffer is idle (or wait idle) and exclusively owned here.
            unsafe {
                let _ = (self.fns.device_wait_idle)(self.device);
                if !buf.mapped.is_null() {
                    (self.fns.unmap_memory)(self.device, buf.memory);
                }
                (self.fns.destroy_buffer)(self.device, buf.buffer, ptr::null());
                (self.fns.free_memory)(self.device, buf.memory, ptr::null());
            }
        }
    }

    pub fn copy_htod(&self, id: u64, offset: usize, src: &[u8]) -> Result<(), String> {
        let buf = self.buffers.get(&id).ok_or("unknown buffer id")?;
        let end = offset.checked_add(src.len()).ok_or("copy overflow")?;
        if end > buf.size as usize {
            return Err("HtoD copy out of bounds".to_owned());
        }
        if !buf.mapped.is_null() {
            // SAFETY: `buf.mapped` is valid host-coherent mapping of `buf.size` bytes;
            // bounds checked above and `src` cannot alias a freshly mapped Vulkan buffer.
            unsafe { ptr::copy_nonoverlapping(src.as_ptr(), buf.mapped.add(offset), src.len()) };
            return Ok(());
        }
        let chunks = plan_chunked_staging(src.len() as u64, DEFAULT_STAGING_CHUNK_BYTES)?;
        let stage_size = chunks.iter().map(|c| c.len).max().unwrap_or(16);
        let (st_buf, st_mem, st_map, _, _) = self.alloc_raw_buffer(stage_size, true)?;
        let mut res = Ok(());
        for c in chunks {
            let co = c.offset as usize;
            let cl = c.len as usize;
            // SAFETY: `st_map` is mapped host-coherent staging buffer of size >= `cl`.
            unsafe { ptr::copy_nonoverlapping(src.as_ptr().add(co), st_map, cl) };
            if let Err(e) =
                self.submit_buffer_copy(st_buf, 0, buf.buffer, (offset + co) as u64, c.len)
            {
                res = Err(e);
                break;
            }
        }
        // SAFETY: Staging transfer completed or failed; release transient staging resources.
        unsafe {
            (self.fns.unmap_memory)(self.device, st_mem);
            (self.fns.destroy_buffer)(self.device, st_buf, ptr::null());
            (self.fns.free_memory)(self.device, st_mem, ptr::null());
        }
        res
    }

    pub fn copy_dtoh(&self, id: u64, offset: usize, dst: &mut [u8]) -> Result<(), String> {
        let buf = self.buffers.get(&id).ok_or("unknown buffer id")?;
        let end = offset.checked_add(dst.len()).ok_or("copy overflow")?;
        if end > buf.size as usize {
            return Err("DtoH copy out of bounds".to_owned());
        }
        if !buf.mapped.is_null() {
            // SAFETY: `buf.mapped` is valid host-coherent mapping of `buf.size` bytes.
            unsafe {
                ptr::copy_nonoverlapping(buf.mapped.add(offset), dst.as_mut_ptr(), dst.len())
            };
            return Ok(());
        }
        let chunks = plan_chunked_staging(dst.len() as u64, DEFAULT_STAGING_CHUNK_BYTES)?;
        let stage_size = chunks.iter().map(|c| c.len).max().unwrap_or(16);
        let (st_buf, st_mem, st_map, _, _) = self.alloc_raw_buffer(stage_size, true)?;
        let mut res = Ok(());
        for c in chunks {
            let co = c.offset as usize;
            let cl = c.len as usize;
            if let Err(e) =
                self.submit_buffer_copy(buf.buffer, (offset + co) as u64, st_buf, 0, c.len)
            {
                res = Err(e);
                break;
            }
            // SAFETY: `st_map` is mapped host-coherent staging buffer of size >= `cl`.
            unsafe { ptr::copy_nonoverlapping(st_map, dst.as_mut_ptr().add(co), cl) };
        }
        // SAFETY: Staging transfer completed or failed; release transient staging resources.
        unsafe {
            (self.fns.unmap_memory)(self.device, st_mem);
            (self.fns.destroy_buffer)(self.device, st_buf, ptr::null());
            (self.fns.free_memory)(self.device, st_mem, ptr::null());
        }
        res
    }

    pub fn copy_dtod(
        &self,
        src_id: u64,
        src_off: u64,
        dst_id: u64,
        dst_off: u64,
        len: u64,
    ) -> Result<(), String> {
        let src = self.buffers.get(&src_id).ok_or("unknown src buffer")?;
        let dst = self.buffers.get(&dst_id).ok_or("unknown dst buffer")?;
        let src_end = src_off.checked_add(len).ok_or("DtoD src overflow")?;
        let dst_end = dst_off.checked_add(len).ok_or("DtoD dst overflow")?;
        if src_end > src.size || dst_end > dst.size {
            return Err("DtoD copy out of bounds".to_owned());
        }
        if len == 0 {
            return Ok(());
        }
        if src_id != dst_id
            && (src.is_device_local || dst.is_device_local)
            && self.fns.cmd_copy_buffer.is_some()
        {
            return self.submit_buffer_copy(src.buffer, src_off, dst.buffer, dst_off, len);
        }
        if !src.mapped.is_null() && !dst.mapped.is_null() {
            if src_id == dst_id {
                // SAFETY: Overlapping same-buffer copy uses ptr::copy.
                unsafe {
                    ptr::copy(
                        src.mapped.add(src_off as usize),
                        dst.mapped.add(dst_off as usize),
                        len as usize,
                    )
                };
            } else {
                // SAFETY: Distinct buffers cannot alias.
                unsafe {
                    ptr::copy_nonoverlapping(
                        src.mapped.add(src_off as usize),
                        dst.mapped.add(dst_off as usize),
                        len as usize,
                    )
                };
            }
            return Ok(());
        }
        // Fallback for overlapping pure DEVICE_LOCAL copy via host staging.
        let mut tmp = vec![0u8; usize::try_from(len).map_err(|_| "DtoD len overflow")?];
        self.copy_dtoh(src_id, src_off as usize, &mut tmp)?;
        self.copy_htod(dst_id, dst_off as usize, &tmp)
    }

    /// Fills `[offset, offset + count)` in buffer `id` with byte `value`.
    pub fn memset_d8(&self, id: u64, offset: usize, value: u8, count: usize) -> Result<(), String> {
        let buf = self.buffers.get(&id).ok_or("unknown buffer id")?;
        let end = offset.checked_add(count).ok_or("memset overflow")?;
        if end > buf.size as usize {
            return Err("memsetD8 out of bounds".to_owned());
        }
        if !buf.mapped.is_null() {
            // SAFETY: `buf.mapped` is a valid host-coherent mapping of `buf.size` bytes;
            // bounds checked above.
            unsafe { ptr::write_bytes(buf.mapped.add(offset), value, count) };
            return Ok(());
        }
        let pattern = vec![value; count];
        self.copy_htod(id, offset, &pattern)
    }

    /// Fills `count` 32-bit words starting at `offset` in buffer `id` with `value`.
    pub fn memset_d32(
        &self,
        id: u64,
        offset: usize,
        value: u32,
        count: usize,
    ) -> Result<(), String> {
        let buf = self.buffers.get(&id).ok_or("unknown buffer id")?;
        let byte_len = count.checked_mul(4).ok_or("memsetD32 overflow")?;
        let end = offset.checked_add(byte_len).ok_or("memsetD32 overflow")?;
        if end > buf.size as usize {
            return Err("memsetD32 out of bounds".to_owned());
        }
        let pattern = value.to_ne_bytes();
        if !buf.mapped.is_null() {
            // SAFETY: `buf.mapped` is a valid host-coherent mapping of `buf.size` bytes;
            // bounds checked above and each element is written byte-wise to avoid
            // unaligned u32 pointer UB if `offset` is not 4-byte aligned.
            unsafe {
                let mut dst = buf.mapped.add(offset);
                for _ in 0..count {
                    ptr::copy_nonoverlapping(pattern.as_ptr(), dst, 4);
                    dst = dst.add(4);
                }
            }
            return Ok(());
        }
        let mut bytes = Vec::with_capacity(byte_len);
        for _ in 0..count {
            bytes.extend_from_slice(&pattern);
        }
        self.copy_htod(id, offset, &bytes)
    }

    fn create_desc_pool_chunk(&self, min_descriptors: u32) -> Result<VkDescriptorPool, String> {
        let descriptor_count = DESC_POOL_DEFAULT_DESCS.max(min_descriptors);
        let dp_sizes = [VkDescriptorPoolSize {
            ty: VK_DESCRIPTOR_TYPE_STORAGE_BUFFER,
            descriptor_count,
        }];
        let dp_info = VkDescriptorPoolCreateInfo {
            s_type: VK_STRUCTURE_TYPE_DESCRIPTOR_POOL_CREATE_INFO,
            p_next: ptr::null(),
            flags: VK_DESCRIPTOR_POOL_CREATE_FREE_DESCRIPTOR_SET_BIT,
            max_sets: DESC_POOL_MAX_SETS,
            pool_size_count: dp_sizes.len() as u32,
            p_pool_sizes: dp_sizes.as_ptr(),
        };
        let mut pool: VkDescriptorPool = 0;
        // SAFETY: Valid device and descriptor pool sizes.
        let res =
            unsafe { (self.fns.create_desc_pool)(self.device, &dp_info, ptr::null(), &mut pool) };
        if res != VK_SUCCESS {
            return Err(format!("vkCreateDescriptorPool failed: {res}"));
        }
        Ok(pool)
    }

    fn evict_one_desc_set(&mut self, skip_id: Option<u64>) -> bool {
        let victim = self
            .pipelines
            .iter()
            .find(|&(&id, p)| Some(id) != skip_id && p.desc_set != 0 && p.desc_pool != 0)
            .map(|(&id, _)| id);
        let Some(victim_id) = victim else {
            return false;
        };
        if let Some(p) = self.pipelines.get_mut(&victim_id) {
            let pool = p.desc_pool;
            let set = p.desc_set;
            // SAFETY: Runtime Mutex serializes dispatch and every dispatch waits on
            // `self.fence`, so every other pipeline's cached descriptor set is idle.
            unsafe {
                let _ = (self.fns.free_desc_sets)(self.device, pool, 1, &set);
            }
            p.desc_set = 0;
            p.desc_pool = 0;
            p.cached_bindings.clear();
            return true;
        }
        false
    }

    fn alloc_pipeline_desc_set(
        &mut self,
        set_layout: VkDescriptorSetLayout,
        buffer_bindings: u32,
        skip_evict_id: Option<u64>,
    ) -> Result<(VkDescriptorPool, VkDescriptorSet), String> {
        if buffer_bindings > MAX_PIPELINE_BINDINGS {
            return Err(format!(
                "pipeline binding count {buffer_bindings} exceeds max {MAX_PIPELINE_BINDINGS}"
            ));
        }
        // Try existing pools, growing up to MAX_DESC_POOLS, then evict idle cached
        // sets so arbitrarily many pipelines never hit VK_ERROR_OUT_OF_POOL_MEMORY.
        for attempt in 0..2 {
            let mut last_err = VK_ERROR_OUT_OF_POOL_MEMORY;
            for &pool in &self.desc_pools {
                let ds_alloc = VkDescriptorSetAllocateInfo {
                    s_type: VK_STRUCTURE_TYPE_DESCRIPTOR_SET_ALLOCATE_INFO,
                    p_next: ptr::null(),
                    descriptor_pool: pool,
                    descriptor_set_count: 1,
                    p_set_layouts: &set_layout,
                };
                let mut desc_set: VkDescriptorSet = 0;
                // SAFETY: Valid descriptor pool and set layout; owned by pipeline until freed.
                let res =
                    unsafe { (self.fns.alloc_desc_sets)(self.device, &ds_alloc, &mut desc_set) };
                if res == VK_SUCCESS {
                    return Ok((pool, desc_set));
                }
                last_err = res;
                if !matches!(res, VK_ERROR_OUT_OF_POOL_MEMORY | VK_ERROR_FRAGMENTED_POOL) {
                    return Err(format!("vkAllocateDescriptorSets failed: {res}"));
                }
            }
            if can_grow_desc_pool(last_err, self.desc_pools.len(), buffer_bindings) {
                let new_pool = self.create_desc_pool_chunk(buffer_bindings)?;
                let ds_alloc = VkDescriptorSetAllocateInfo {
                    s_type: VK_STRUCTURE_TYPE_DESCRIPTOR_SET_ALLOCATE_INFO,
                    p_next: ptr::null(),
                    descriptor_pool: new_pool,
                    descriptor_set_count: 1,
                    p_set_layouts: &set_layout,
                };
                let mut desc_set: VkDescriptorSet = 0;
                // SAFETY: Valid newly created descriptor pool and set layout.
                let res =
                    unsafe { (self.fns.alloc_desc_sets)(self.device, &ds_alloc, &mut desc_set) };
                if res != VK_SUCCESS {
                    unsafe { (self.fns.destroy_desc_pool)(self.device, new_pool, ptr::null()) };
                    return Err(format!("vkAllocateDescriptorSets failed: {res}"));
                }
                self.desc_pools.push(new_pool);
                return Ok((new_pool, desc_set));
            }
            if attempt == 0 && self.evict_one_desc_set(skip_evict_id) {
                continue;
            }
            return Err(format!(
                "descriptor pool capacity exhausted after {} pools (last error {last_err})",
                self.desc_pools.len()
            ));
        }
        Err("descriptor pool capacity exhausted".to_owned())
    }

    /// Creates a compute pipeline from validated SPIR-V 1.5 words.
    pub fn create_pipeline(
        &mut self,
        spirv_words: &[u32],
        entry_point: &str,
        buffer_bindings: u32,
        push_constant_size: u32,
    ) -> Result<u64, String> {
        let sm_info = VkShaderModuleCreateInfo {
            s_type: VK_STRUCTURE_TYPE_SHADER_MODULE_CREATE_INFO,
            p_next: ptr::null(),
            flags: 0,
            code_size: spirv_words.len() * 4,
            p_code: spirv_words.as_ptr(),
        };
        let mut module: VkShaderModule = 0;
        // SAFETY: `spirv_words` is aligned u32 slice live across vkCreateShaderModule.
        let r1 = unsafe {
            (self.fns.create_shader_module)(self.device, &sm_info, ptr::null(), &mut module)
        };
        if r1 != VK_SUCCESS {
            return Err(format!("vkCreateShaderModule failed: {r1}"));
        }

        let bindings: Vec<VkDescriptorSetLayoutBinding> = (0..buffer_bindings)
            .map(|b| VkDescriptorSetLayoutBinding {
                binding: b,
                descriptor_type: VK_DESCRIPTOR_TYPE_STORAGE_BUFFER,
                descriptor_count: 1,
                stage_flags: VK_SHADER_STAGE_COMPUTE_BIT,
                p_immutable_samplers: ptr::null(),
            })
            .collect();
        let dsl_info = VkDescriptorSetLayoutCreateInfo {
            s_type: VK_STRUCTURE_TYPE_DESCRIPTOR_SET_LAYOUT_CREATE_INFO,
            p_next: ptr::null(),
            flags: 0,
            binding_count: bindings.len() as u32,
            p_bindings: if bindings.is_empty() {
                ptr::null()
            } else {
                bindings.as_ptr()
            },
        };
        let mut set_layout: VkDescriptorSetLayout = 0;
        // SAFETY: Valid device and descriptor bindings array.
        let r2 = unsafe {
            (self.fns.create_desc_set_layout)(self.device, &dsl_info, ptr::null(), &mut set_layout)
        };
        if r2 != VK_SUCCESS {
            unsafe { (self.fns.destroy_shader_module)(self.device, module, ptr::null()) };
            return Err(format!("vkCreateDescriptorSetLayout failed: {r2}"));
        }

        let pc_range = VkPushConstantRange {
            stage_flags: VK_SHADER_STAGE_COMPUTE_BIT,
            offset: 0,
            size: push_constant_size,
        };
        let pl_info = VkPipelineLayoutCreateInfo {
            s_type: VK_STRUCTURE_TYPE_PIPELINE_LAYOUT_CREATE_INFO,
            p_next: ptr::null(),
            flags: 0,
            set_layout_count: 1,
            p_set_layouts: &set_layout,
            push_constant_range_count: u32::from(push_constant_size > 0),
            p_push_constant_ranges: if push_constant_size > 0 {
                &pc_range
            } else {
                ptr::null()
            },
        };
        let mut layout: VkPipelineLayout = 0;
        // SAFETY: Valid device and set_layout.
        let r3 = unsafe {
            (self.fns.create_pipeline_layout)(self.device, &pl_info, ptr::null(), &mut layout)
        };
        if r3 != VK_SUCCESS {
            unsafe {
                (self.fns.destroy_desc_set_layout)(self.device, set_layout, ptr::null());
                (self.fns.destroy_shader_module)(self.device, module, ptr::null());
            }
            return Err(format!("vkCreatePipelineLayout failed: {r3}"));
        }

        let c_entry = CString::new(entry_point).map_err(|_| "invalid entry point name")?;
        let cp_info = VkComputePipelineCreateInfo {
            s_type: VK_STRUCTURE_TYPE_COMPUTE_PIPELINE_CREATE_INFO,
            p_next: ptr::null(),
            flags: 0,
            stage: VkPipelineShaderStageCreateInfo {
                s_type: VK_STRUCTURE_TYPE_PIPELINE_SHADER_STAGE_CREATE_INFO,
                p_next: ptr::null(),
                flags: 0,
                stage: VK_SHADER_STAGE_COMPUTE_BIT,
                module,
                p_name: c_entry.as_ptr(),
                p_specialization_info: ptr::null(),
            },
            layout,
            base_pipeline_handle: 0,
            base_pipeline_index: -1,
        };
        let mut pipeline: VkPipeline = 0;
        // SAFETY: Valid device, shader module, entry point string, and layout.
        let r4 = unsafe {
            (self.fns.create_compute_pipelines)(
                self.device,
                self.pipeline_cache,
                1,
                &cp_info,
                ptr::null(),
                &mut pipeline,
            )
        };
        if r4 != VK_SUCCESS {
            unsafe {
                (self.fns.destroy_pipeline_layout)(self.device, layout, ptr::null());
                (self.fns.destroy_desc_set_layout)(self.device, set_layout, ptr::null());
                (self.fns.destroy_shader_module)(self.device, module, ptr::null());
            }
            return Err(format!("vkCreateComputePipelines failed: {r4}"));
        }

        let (desc_pool, desc_set) =
            match self.alloc_pipeline_desc_set(set_layout, buffer_bindings, None) {
                Ok(pair) => pair,
                Err(err) => {
                    unsafe {
                        (self.fns.destroy_pipeline)(self.device, pipeline, ptr::null());
                        (self.fns.destroy_pipeline_layout)(self.device, layout, ptr::null());
                        (self.fns.destroy_desc_set_layout)(self.device, set_layout, ptr::null());
                        (self.fns.destroy_shader_module)(self.device, module, ptr::null());
                    }
                    return Err(err);
                }
            };

        let id = self.next_pipeline_id;
        self.next_pipeline_id += 1;
        self.pipelines.insert(
            id,
            VulkanPipeline {
                module,
                set_layout,
                layout,
                pipeline,
                buffer_bindings,
                push_constant_size,
                desc_pool,
                desc_set,
                cached_bindings: Vec::new(),
            },
        );
        Ok(id)
    }

    pub fn destroy_pipeline(&mut self, id: u64) {
        if let Some(p) = self.pipelines.remove(&id) {
            // SAFETY: Wait idle before destroying pipeline objects and cached descriptor set.
            unsafe {
                let _ = (self.fns.device_wait_idle)(self.device);
                if p.desc_set != 0 && p.desc_pool != 0 {
                    let _ = (self.fns.free_desc_sets)(self.device, p.desc_pool, 1, &p.desc_set);
                }
                (self.fns.destroy_pipeline)(self.device, p.pipeline, ptr::null());
                (self.fns.destroy_pipeline_layout)(self.device, p.layout, ptr::null());
                (self.fns.destroy_desc_set_layout)(self.device, p.set_layout, ptr::null());
                (self.fns.destroy_shader_module)(self.device, p.module, ptr::null());
            }
        }
    }

    /// Returns `(total_dispatches, descriptor_update_skips)`.
    pub fn dispatch_cache_stats(&self) -> (u64, u64) {
        (self.dispatch_count, self.desc_update_skips)
    }

    /// Dispatches a compiled compute pipeline binding `(buf_id, offset, range)`
    /// descriptors and optional push constants, then waits for host visibility.
    ///
    /// Reuses the pipeline's persistent `VkDescriptorSet` and skips
    /// `vkUpdateDescriptorSets` whenever resolved buffer bindings are unchanged.
    pub fn dispatch(
        &mut self,
        pipeline_id: u64,
        bindings: &[(u64, u64, u64)],
        push_constants: &[u8],
        grid: [u32; 3],
    ) -> Result<(), String> {
        let pipe = self
            .pipelines
            .get(&pipeline_id)
            .ok_or("unknown pipeline id")?;
        if bindings.len() < pipe.buffer_bindings as usize {
            return Err("not enough buffer bindings for pipeline".to_owned());
        }
        let pipe_set_layout = pipe.set_layout;
        let pipe_buf_bindings = pipe.buffer_bindings;
        let mut desc_set = pipe.desc_set;
        let pipe_handle = pipe.pipeline;
        let pipe_layout = pipe.layout;
        let pipe_pc_size = pipe.push_constant_size;
        let n_bind = bindings.len();

        let mut stack_buf_infos = [VkDescriptorBufferInfo {
            buffer: 0,
            offset: 0,
            range: 0,
        }; MAX_INLINE_BINDINGS];
        let mut heap_buf_infos = Vec::new();
        let buf_infos: &mut [VkDescriptorBufferInfo] = if n_bind <= MAX_INLINE_BINDINGS {
            &mut stack_buf_infos[..n_bind]
        } else {
            heap_buf_infos.resize(
                n_bind,
                VkDescriptorBufferInfo {
                    buffer: 0,
                    offset: 0,
                    range: 0,
                },
            );
            &mut heap_buf_infos[..n_bind]
        };

        let mut bindings_match = desc_set != 0 && pipe.cached_bindings.len() == n_bind;
        for (idx, &(id, off, range)) in bindings.iter().enumerate() {
            let b = self.buffers.get(&id).ok_or("unknown bound buffer id")?;
            let clamped = validate_descriptor_buffer_range(b.size, off, range)?;
            buf_infos[idx] = VkDescriptorBufferInfo {
                buffer: b.buffer,
                offset: off,
                range: clamped,
            };
            if bindings_match && pipe.cached_bindings[idx] != (b.buffer, off, clamped) {
                bindings_match = false;
            }
        }

        // Lazily re-allocate descriptor set if evicted under pool pressure,
        // only after all bindings pass validation.
        if desc_set == 0 {
            let (new_pool, new_set) = self.alloc_pipeline_desc_set(
                pipe_set_layout,
                pipe_buf_bindings,
                Some(pipeline_id),
            )?;
            if let Some(pipe_mut) = self.pipelines.get_mut(&pipeline_id) {
                pipe_mut.desc_pool = new_pool;
                pipe_mut.desc_set = new_set;
                pipe_mut.cached_bindings.clear();
            }
            desc_set = new_set;
        }

        if bindings_match {
            self.desc_update_skips = self.desc_update_skips.saturating_add(1);
        } else if n_bind > 0 {
            let mut stack_writes = [VkWriteDescriptorSet {
                s_type: VK_STRUCTURE_TYPE_WRITE_DESCRIPTOR_SET,
                p_next: ptr::null(),
                dst_set: desc_set,
                dst_binding: 0,
                dst_array_element: 0,
                descriptor_count: 1,
                descriptor_type: VK_DESCRIPTOR_TYPE_STORAGE_BUFFER,
                p_image_info: ptr::null(),
                p_buffer_info: ptr::null(),
                p_texel_buffer_view: ptr::null(),
            }; MAX_INLINE_BINDINGS];
            let mut heap_writes = Vec::new();
            let writes: &mut [VkWriteDescriptorSet] = if n_bind <= MAX_INLINE_BINDINGS {
                &mut stack_writes[..n_bind]
            } else {
                heap_writes.resize(
                    n_bind,
                    VkWriteDescriptorSet {
                        s_type: VK_STRUCTURE_TYPE_WRITE_DESCRIPTOR_SET,
                        p_next: ptr::null(),
                        dst_set: desc_set,
                        dst_binding: 0,
                        dst_array_element: 0,
                        descriptor_count: 1,
                        descriptor_type: VK_DESCRIPTOR_TYPE_STORAGE_BUFFER,
                        p_image_info: ptr::null(),
                        p_buffer_info: ptr::null(),
                        p_texel_buffer_view: ptr::null(),
                    },
                );
                &mut heap_writes[..n_bind]
            };
            for (idx, (w, bi)) in writes.iter_mut().zip(buf_infos.iter()).enumerate() {
                w.dst_binding = idx as u32;
                w.p_buffer_info = bi;
            }
            // SAFETY: `writes` and `buf_infos` remain valid across vkUpdateDescriptorSets.
            unsafe {
                (self.fns.update_desc_sets)(
                    self.device,
                    writes.len() as u32,
                    writes.as_ptr(),
                    0,
                    ptr::null(),
                )
            };
            if let Some(pipe_mut) = self.pipelines.get_mut(&pipeline_id) {
                pipe_mut.cached_bindings.clear();
                pipe_mut
                    .cached_bindings
                    .extend(buf_infos.iter().map(|bi| (bi.buffer, bi.offset, bi.range)));
            }
        }

        let begin = VkCommandBufferBeginInfo {
            s_type: VK_STRUCTURE_TYPE_COMMAND_BUFFER_BEGIN_INFO,
            p_next: ptr::null(),
            flags: VK_COMMAND_BUFFER_USAGE_ONE_TIME_SUBMIT_BIT,
            p_inheritance_info: ptr::null(),
        };
        let pre_barrier = VkMemoryBarrier {
            s_type: VK_STRUCTURE_TYPE_MEMORY_BARRIER,
            p_next: ptr::null(),
            src_access_mask: VK_ACCESS_HOST_WRITE_BIT | VK_ACCESS_TRANSFER_WRITE_BIT,
            dst_access_mask: VK_ACCESS_SHADER_READ_BIT | VK_ACCESS_SHADER_WRITE_BIT,
        };
        let barrier = VkMemoryBarrier {
            s_type: VK_STRUCTURE_TYPE_MEMORY_BARRIER,
            p_next: ptr::null(),
            src_access_mask: VK_ACCESS_SHADER_WRITE_BIT,
            dst_access_mask: VK_ACCESS_HOST_READ_BIT
                | VK_ACCESS_TRANSFER_READ_BIT
                | VK_ACCESS_SHADER_READ_BIT
                | VK_ACCESS_SHADER_WRITE_BIT,
        };
        let submit = VkSubmitInfo {
            s_type: VK_STRUCTURE_TYPE_SUBMIT_INFO,
            p_next: ptr::null(),
            wait_semaphore_count: 0,
            p_wait_semaphores: ptr::null(),
            p_wait_dst_stage_mask: ptr::null(),
            command_buffer_count: 1,
            p_command_buffers: &self.cmd_buf,
            signal_semaphore_count: 0,
            p_signal_semaphores: ptr::null(),
        };

        // SAFETY: Runtime Mutex serializes single command buffer, descriptor set, and fence reuse.
        let dispatch_res = unsafe {
            let _ = (self.fns.reset_cmd_buf)(self.cmd_buf, 0);
            let _ = (self.fns.reset_fences)(self.device, 1, &self.fence);
            let r_beg = (self.fns.begin_cmd_buf)(self.cmd_buf, &begin);
            if r_beg != VK_SUCCESS {
                Err(format!("vkBeginCommandBuffer failed: {r_beg}"))
            } else {
                (self.fns.cmd_bind_pipeline)(
                    self.cmd_buf,
                    VK_PIPELINE_BIND_POINT_COMPUTE,
                    pipe_handle,
                );
                (self.fns.cmd_bind_desc_sets)(
                    self.cmd_buf,
                    VK_PIPELINE_BIND_POINT_COMPUTE,
                    pipe_layout,
                    0,
                    1,
                    &desc_set,
                    0,
                    ptr::null(),
                );
                if pipe_pc_size > 0 && !push_constants.is_empty() {
                    let pc_len = push_constants.len().min(pipe_pc_size as usize) as u32;
                    (self.fns.cmd_push_constants)(
                        self.cmd_buf,
                        pipe_layout,
                        VK_SHADER_STAGE_COMPUTE_BIT,
                        0,
                        pc_len,
                        push_constants.as_ptr().cast::<c_void>(),
                    );
                }
                (self.fns.cmd_pipeline_barrier)(
                    self.cmd_buf,
                    VK_PIPELINE_STAGE_HOST_BIT | VK_PIPELINE_STAGE_TRANSFER_BIT,
                    VK_PIPELINE_STAGE_COMPUTE_SHADER_BIT,
                    0,
                    1,
                    &pre_barrier,
                    0,
                    ptr::null(),
                    0,
                    ptr::null(),
                );
                (self.fns.cmd_dispatch)(self.cmd_buf, grid[0], grid[1], grid[2]);
                (self.fns.cmd_pipeline_barrier)(
                    self.cmd_buf,
                    VK_PIPELINE_STAGE_COMPUTE_SHADER_BIT,
                    VK_PIPELINE_STAGE_HOST_BIT
                        | VK_PIPELINE_STAGE_TRANSFER_BIT
                        | VK_PIPELINE_STAGE_COMPUTE_SHADER_BIT,
                    0,
                    1,
                    &barrier,
                    0,
                    ptr::null(),
                    0,
                    ptr::null(),
                );
                let r_end = (self.fns.end_cmd_buf)(self.cmd_buf);
                if r_end != VK_SUCCESS {
                    Err(format!("vkEndCommandBuffer failed: {r_end}"))
                } else {
                    let r_sub = (self.fns.queue_submit)(self.queue, 1, &submit, self.fence);
                    if r_sub != VK_SUCCESS {
                        Err(format!("vkQueueSubmit failed: {r_sub}"))
                    } else {
                        let r_wait =
                            (self.fns.wait_for_fences)(self.device, 1, &self.fence, 1, u64::MAX);
                        if r_wait != VK_SUCCESS {
                            Err(format!("vkWaitForFences failed: {r_wait}"))
                        } else {
                            Ok(())
                        }
                    }
                }
            }
        };
        self.dispatch_count = self.dispatch_count.saturating_add(1);
        dispatch_res
    }

    pub fn sync_device(&self) -> Result<(), String> {
        // SAFETY: Valid queue owned by this backend.
        let r = unsafe { (self.fns.queue_wait_idle)(self.queue) };
        if r == VK_SUCCESS {
            Ok(())
        } else {
            Err(format!("vkQueueWaitIdle failed: {r}"))
        }
    }
}

impl Drop for VulkanBackend {
    fn drop(&mut self) {
        // SAFETY: Drain device and release all owned Vulkan handles before dlclose.
        unsafe {
            let _ = (self.fns.device_wait_idle)(self.device);
            let pipe_ids: Vec<u64> = self.pipelines.keys().copied().collect();
            for id in pipe_ids {
                if let Some(p) = self.pipelines.remove(&id) {
                    if p.desc_set != 0 && p.desc_pool != 0 {
                        let _ = (self.fns.free_desc_sets)(self.device, p.desc_pool, 1, &p.desc_set);
                    }
                    (self.fns.destroy_pipeline)(self.device, p.pipeline, ptr::null());
                    (self.fns.destroy_pipeline_layout)(self.device, p.layout, ptr::null());
                    (self.fns.destroy_desc_set_layout)(self.device, p.set_layout, ptr::null());
                    (self.fns.destroy_shader_module)(self.device, p.module, ptr::null());
                }
            }
            let buf_ids: Vec<u64> = self.buffers.keys().copied().collect();
            for id in buf_ids {
                if let Some(b) = self.buffers.remove(&id) {
                    if !b.mapped.is_null() {
                        (self.fns.unmap_memory)(self.device, b.memory);
                    }
                    (self.fns.destroy_buffer)(self.device, b.buffer, ptr::null());
                    (self.fns.free_memory)(self.device, b.memory, ptr::null());
                }
            }
            if self.pipeline_cache != 0 {
                let _ = self.flush_pipeline_cache();
                if let Some(destroy_pc) = self.fns.destroy_pipeline_cache {
                    destroy_pc(self.device, self.pipeline_cache, ptr::null());
                }
            }
            (self.fns.destroy_fence)(self.device, self.fence, ptr::null());
            for pool in self.desc_pools.drain(..) {
                (self.fns.destroy_desc_pool)(self.device, pool, ptr::null());
            }
            (self.fns.free_cmd_bufs)(self.device, self.cmd_pool, 1, &self.cmd_buf);
            (self.fns.destroy_cmd_pool)(self.device, self.cmd_pool, ptr::null());
            (self.fns.destroy_device)(self.device, ptr::null());
            (self.fns.destroy_instance)(self.instance, ptr::null());
            // `_lib` drops automatically after `Drop::drop` finishes.
        }
    }
}

fn select_device_index(devices: &[VulkanDeviceInfo]) -> Result<usize, &'static str> {
    if let Ok(sel) = env::var("ELYSIAN_CUDA_VK_DEVICE") {
        if let Ok(idx) = sel.parse::<usize>()
            && idx < devices.len()
        {
            return Ok(idx);
        }
        let needle = sel.to_ascii_lowercase();
        if needle == "lavapipe" || needle == "cpu" {
            if let Some(i) = devices
                .iter()
                .position(|d| d.device_type == VK_PHYSICAL_DEVICE_TYPE_CPU)
            {
                return Ok(i);
            }
        } else if let Some(i) = devices
            .iter()
            .position(|d| d.name.to_ascii_lowercase().contains(&needle))
        {
            return Ok(i);
        }
    }
    let mode = BackendMode::from_env_str(env::var("ELYSIAN_CUDA_VK_BACKEND").ok().as_deref())?;
    let candidates: Vec<CandidateDevice> = devices
        .iter()
        .map(|d| CandidateDevice {
            vendor_id: d.vendor_id,
            device_type: d.device_type,
        })
        .collect();
    select_device(&candidates, mode)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn descriptor_buffer_range_fails_closed_on_oob_and_zero_range() {
        assert_eq!(
            validate_descriptor_buffer_range(0, 0, 0),
            Err("descriptor buffer offset out of bounds")
        );
        assert_eq!(
            validate_descriptor_buffer_range(64, 64, 0),
            Err("descriptor buffer offset out of bounds")
        );
        assert_eq!(
            validate_descriptor_buffer_range(64, 64, 16),
            Err("descriptor buffer offset out of bounds")
        );
        assert_eq!(
            validate_descriptor_buffer_range(64, 80, 0),
            Err("descriptor buffer offset out of bounds")
        );
        assert_eq!(
            validate_descriptor_buffer_range(64, 48, 32),
            Err("descriptor buffer range out of bounds")
        );
        assert_eq!(
            validate_descriptor_buffer_range(64, 0, 0),
            Ok(VK_WHOLE_SIZE)
        );
        assert_eq!(
            validate_descriptor_buffer_range(64, 32, 0),
            Ok(VK_WHOLE_SIZE)
        );
        assert_eq!(validate_descriptor_buffer_range(64, 32, 32), Ok(32));
        assert_eq!(validate_descriptor_buffer_range(64, 0, 16), Ok(16));
    }

    #[test]
    fn desc_pool_growth_enforces_pool_and_binding_caps() {
        assert!(can_grow_desc_pool(VK_ERROR_OUT_OF_POOL_MEMORY, 1, 8));
        assert!(can_grow_desc_pool(
            VK_ERROR_FRAGMENTED_POOL,
            MAX_DESC_POOLS - 1,
            MAX_PIPELINE_BINDINGS
        ));
        assert!(!can_grow_desc_pool(
            VK_ERROR_OUT_OF_POOL_MEMORY,
            MAX_DESC_POOLS,
            8
        ));
        assert!(!can_grow_desc_pool(
            VK_ERROR_OUT_OF_POOL_MEMORY,
            1,
            MAX_PIPELINE_BINDINGS + 1
        ));
        assert!(!can_grow_desc_pool(-2, 1, 8));
    }

    #[cfg(not(miri))]
    #[test]
    fn pipeline_desc_pool_grows_past_128_without_exhaustion() {
        use elysian_cuda_vk_core::ptx::parse_ptx;
        use elysian_cuda_vk_core::spirv::{CompileOptions, compile_entry};
        let mut backend = match VulkanBackend::init() {
            Ok(b) => b,
            Err(err) => {
                eprintln!("skipping live pool growth test (no Vulkan ICD): {err}");
                return;
            }
        };
        let ptx = ".version 8.0\n.target sm_80\n.address_size 64\n.visible .entry noop(.param .u64 p) { ret; }\n";
        let module = parse_ptx(ptx).expect("parse noop ptx");
        let compiled = compile_entry(
            &module,
            "noop",
            CompileOptions {
                local_size: [1, 1, 1],
                dynamic_shared_bytes: 0,
            },
        )
        .expect("compile noop spirv");
        let mut ids = Vec::with_capacity(160);
        for i in 0..160u32 {
            let id = backend
                .create_pipeline(
                    &compiled.spirv_words,
                    "main",
                    compiled.storage_binding_count,
                    compiled.push_constant_size,
                )
                .unwrap_or_else(|e| panic!("pipeline {i} failed: {e}"));
            ids.push(id);
        }
        assert_eq!(ids.len(), 160);
        assert!(
            (1..=MAX_DESC_POOLS).contains(&backend.desc_pools.len()),
            "unexpected descriptor pool count: {}",
            backend.desc_pools.len()
        );
        eprintln!(
            "160 pipelines created cleanly on {} using {} desc pool(s)",
            backend.active_device_info().name,
            backend.desc_pools.len()
        );
        for id in ids {
            backend.destroy_pipeline(id);
        }
    }
}
