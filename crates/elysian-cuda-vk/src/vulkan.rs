//! Pure-Rust dynamic `libvulkan.so.1` compute backend with automatic Mesa
//! Lavapipe CPU ICD fallback when no hardware Vulkan GPU is present.
//!
//! Uses direct C ABI `#[repr(C)]` structs and `dlopen`/`dlsym` with zero
//! external crate dependencies and zero NVIDIA proprietary driver requirement.

use core::ffi::{CStr, c_char, c_void};
use core::mem::{MaybeUninit, size_of};
use core::ptr;
use std::collections::BTreeMap;
use std::env;
use std::ffi::CString;

// POSIX dlopen constants (glibc x86_64/aarch64 Linux).
const RTLD_NOW: i32 = 2;
const RTLD_LOCAL: i32 = 0;

unsafe extern "C" {
    fn dlopen(filename: *const c_char, flags: i32) -> *mut c_void;
    fn dlsym(handle: *mut c_void, symbol: *const c_char) -> *mut c_void;
    fn dlclose(handle: *mut c_void) -> i32;
}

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
pub type VkResult = i32;
pub type VkFlags = u32;
pub type VkBool32 = u32;
pub type VkDeviceSize = u64;

pub const VK_SUCCESS: VkResult = 0;
pub const VK_WHOLE_SIZE: VkDeviceSize = u64::MAX;

const VK_API_VERSION_1_2: u32 = (1 << 22) | (2 << 12);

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

const VK_QUEUE_COMPUTE_BIT: VkFlags = 0x2;
const VK_BUFFER_USAGE_TRANSFER_SRC_BIT: VkFlags = 0x1;
const VK_BUFFER_USAGE_TRANSFER_DST_BIT: VkFlags = 0x2;
const VK_BUFFER_USAGE_STORAGE_BUFFER_BIT: VkFlags = 0x20;
const VK_SHARING_MODE_EXCLUSIVE: u32 = 0;

const VK_MEMORY_PROPERTY_HOST_VISIBLE_BIT: VkFlags = 0x2;
const VK_MEMORY_PROPERTY_HOST_COHERENT_BIT: VkFlags = 0x4;

const VK_SHADER_STAGE_COMPUTE_BIT: VkFlags = 0x20;
const VK_DESCRIPTOR_TYPE_STORAGE_BUFFER: u32 = 7;
const VK_DESCRIPTOR_POOL_CREATE_FREE_DESCRIPTOR_SET_BIT: VkFlags = 0x1;
const VK_PIPELINE_BIND_POINT_COMPUTE: u32 = 1;

const VK_COMMAND_POOL_CREATE_RESET_COMMAND_BUFFER_BIT: VkFlags = 0x2;
const VK_COMMAND_BUFFER_LEVEL_PRIMARY: u32 = 0;
const VK_COMMAND_BUFFER_USAGE_ONE_TIME_SUBMIT_BIT: VkFlags = 0x1;

const VK_ACCESS_SHADER_WRITE_BIT: VkFlags = 0x40;
const VK_ACCESS_HOST_READ_BIT: VkFlags = 0x2000;
const VK_PIPELINE_STAGE_COMPUTE_SHADER_BIT: VkFlags = 0x800;
const VK_PIPELINE_STAGE_HOST_BIT: VkFlags = 0x4000;

pub const VK_PHYSICAL_DEVICE_TYPE_DISCRETE_GPU: u32 = 2;
pub const VK_PHYSICAL_DEVICE_TYPE_INTEGRATED_GPU: u32 = 1;
pub const VK_PHYSICAL_DEVICE_TYPE_VIRTUAL_GPU: u32 = 3;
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
struct VkDescriptorBufferInfo {
    buffer: VkBuffer,
    offset: VkDeviceSize,
    range: VkDeviceSize,
}

#[repr(C)]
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

// Vulkan function pointer types.
type FnGetInstanceProcAddr = unsafe extern "C" fn(VkInstance, *const c_char) -> *mut c_void;
type FnCreateInstance =
    unsafe extern "C" fn(*const VkInstanceCreateInfo, *const c_void, *mut VkInstance) -> VkResult;
type FnDestroyInstance = unsafe extern "C" fn(VkInstance, *const c_void);
type FnEnumeratePhysicalDevices =
    unsafe extern "C" fn(VkInstance, *mut u32, *mut VkPhysicalDevice) -> VkResult;
type FnGetPhysicalDeviceProperties =
    unsafe extern "C" fn(VkPhysicalDevice, *mut VkPhysicalDevicePropertiesBuf);
type FnGetPhysicalDeviceMemoryProperties =
    unsafe extern "C" fn(VkPhysicalDevice, *mut VkPhysicalDeviceMemoryProperties);
type FnGetPhysicalDeviceQueueFamilyProperties =
    unsafe extern "C" fn(VkPhysicalDevice, *mut u32, *mut VkQueueFamilyProperties);
type FnCreateDevice = unsafe extern "C" fn(
    VkPhysicalDevice,
    *const VkDeviceCreateInfo,
    *const c_void,
    *mut VkDevice,
) -> VkResult;
type FnDestroyDevice = unsafe extern "C" fn(VkDevice, *const c_void);
type FnGetDeviceQueue = unsafe extern "C" fn(VkDevice, u32, u32, *mut VkQueue);
type FnDeviceWaitIdle = unsafe extern "C" fn(VkDevice) -> VkResult;
type FnCreateBuffer = unsafe extern "C" fn(
    VkDevice,
    *const VkBufferCreateInfo,
    *const c_void,
    *mut VkBuffer,
) -> VkResult;
type FnDestroyBuffer = unsafe extern "C" fn(VkDevice, VkBuffer, *const c_void);
type FnGetBufferMemoryRequirements =
    unsafe extern "C" fn(VkDevice, VkBuffer, *mut VkMemoryRequirements);
type FnAllocateMemory = unsafe extern "C" fn(
    VkDevice,
    *const VkMemoryAllocateInfo,
    *const c_void,
    *mut VkDeviceMemory,
) -> VkResult;
type FnFreeMemory = unsafe extern "C" fn(VkDevice, VkDeviceMemory, *const c_void);
type FnBindBufferMemory =
    unsafe extern "C" fn(VkDevice, VkBuffer, VkDeviceMemory, VkDeviceSize) -> VkResult;
type FnMapMemory = unsafe extern "C" fn(
    VkDevice,
    VkDeviceMemory,
    VkDeviceSize,
    VkDeviceSize,
    VkFlags,
    *mut *mut c_void,
) -> VkResult;
type FnUnmapMemory = unsafe extern "C" fn(VkDevice, VkDeviceMemory);
type FnCreateShaderModule = unsafe extern "C" fn(
    VkDevice,
    *const VkShaderModuleCreateInfo,
    *const c_void,
    *mut VkShaderModule,
) -> VkResult;
type FnDestroyShaderModule = unsafe extern "C" fn(VkDevice, VkShaderModule, *const c_void);
type FnCreateDescriptorSetLayout = unsafe extern "C" fn(
    VkDevice,
    *const VkDescriptorSetLayoutCreateInfo,
    *const c_void,
    *mut VkDescriptorSetLayout,
) -> VkResult;
type FnDestroyDescriptorSetLayout =
    unsafe extern "C" fn(VkDevice, VkDescriptorSetLayout, *const c_void);
type FnCreatePipelineLayout = unsafe extern "C" fn(
    VkDevice,
    *const VkPipelineLayoutCreateInfo,
    *const c_void,
    *mut VkPipelineLayout,
) -> VkResult;
type FnDestroyPipelineLayout = unsafe extern "C" fn(VkDevice, VkPipelineLayout, *const c_void);
type FnCreateComputePipelines = unsafe extern "C" fn(
    VkDevice,
    u64,
    u32,
    *const VkComputePipelineCreateInfo,
    *const c_void,
    *mut VkPipeline,
) -> VkResult;
type FnDestroyPipeline = unsafe extern "C" fn(VkDevice, VkPipeline, *const c_void);
type FnCreateDescriptorPool = unsafe extern "C" fn(
    VkDevice,
    *const VkDescriptorPoolCreateInfo,
    *const c_void,
    *mut VkDescriptorPool,
) -> VkResult;
type FnDestroyDescriptorPool = unsafe extern "C" fn(VkDevice, VkDescriptorPool, *const c_void);
type FnAllocateDescriptorSets = unsafe extern "C" fn(
    VkDevice,
    *const VkDescriptorSetAllocateInfo,
    *mut VkDescriptorSet,
) -> VkResult;
type FnFreeDescriptorSets =
    unsafe extern "C" fn(VkDevice, VkDescriptorPool, u32, *const VkDescriptorSet) -> VkResult;
type FnUpdateDescriptorSets =
    unsafe extern "C" fn(VkDevice, u32, *const VkWriteDescriptorSet, u32, *const c_void);
type FnCreateCommandPool = unsafe extern "C" fn(
    VkDevice,
    *const VkCommandPoolCreateInfo,
    *const c_void,
    *mut VkCommandPool,
) -> VkResult;
type FnDestroyCommandPool = unsafe extern "C" fn(VkDevice, VkCommandPool, *const c_void);
type FnAllocateCommandBuffers = unsafe extern "C" fn(
    VkDevice,
    *const VkCommandBufferAllocateInfo,
    *mut VkCommandBuffer,
) -> VkResult;
type FnFreeCommandBuffers =
    unsafe extern "C" fn(VkDevice, VkCommandPool, u32, *const VkCommandBuffer);
type FnBeginCommandBuffer =
    unsafe extern "C" fn(VkCommandBuffer, *const VkCommandBufferBeginInfo) -> VkResult;
type FnEndCommandBuffer = unsafe extern "C" fn(VkCommandBuffer) -> VkResult;
type FnResetCommandBuffer = unsafe extern "C" fn(VkCommandBuffer, VkFlags) -> VkResult;
type FnCmdBindPipeline = unsafe extern "C" fn(VkCommandBuffer, u32, VkPipeline);
type FnCmdBindDescriptorSets = unsafe extern "C" fn(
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
    unsafe extern "C" fn(VkCommandBuffer, VkPipelineLayout, VkFlags, u32, u32, *const c_void);
type FnCmdDispatch = unsafe extern "C" fn(VkCommandBuffer, u32, u32, u32);
type FnCmdPipelineBarrier = unsafe extern "C" fn(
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
type FnQueueSubmit = unsafe extern "C" fn(VkQueue, u32, *const VkSubmitInfo, VkFence) -> VkResult;
type FnQueueWaitIdle = unsafe extern "C" fn(VkQueue) -> VkResult;
type FnCreateFence = unsafe extern "C" fn(
    VkDevice,
    *const VkFenceCreateInfo,
    *const c_void,
    *mut VkFence,
) -> VkResult;
type FnDestroyFence = unsafe extern "C" fn(VkDevice, VkFence, *const c_void);
type FnWaitForFences =
    unsafe extern "C" fn(VkDevice, u32, *const VkFence, VkBool32, u64) -> VkResult;
type FnResetFences = unsafe extern "C" fn(VkDevice, u32, *const VkFence) -> VkResult;

/// Metadata for an enumerated Vulkan physical device.
#[derive(Clone, Debug)]
pub struct VulkanDeviceInfo {
    /// Human-readable Vulkan `deviceName`.
    pub name: String,
    /// Vulkan `VkPhysicalDeviceType`.
    pub device_type: u32,
    /// Total device-local (or host-visible fallback) memory in bytes.
    pub total_mem_bytes: u64,
    /// Selected compute queue family index.
    pub compute_queue_family: u32,
}

/// Allocated host-visible coherent Vulkan buffer backing a CUDA `CUdeviceptr`.
pub struct VulkanBuffer {
    pub buffer: VkBuffer,
    pub memory: VkDeviceMemory,
    pub size: u64,
    pub mapped: *mut u8,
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

/// Active Vulkan compute context owning the loader handle, device, queue, and
/// live allocations.
pub struct VulkanBackend {
    lib_handle: *mut c_void,
    instance: VkInstance,
    phys_devices: Vec<VkPhysicalDevice>,
    pub device_infos: Vec<VulkanDeviceInfo>,
    device: VkDevice,
    queue: VkQueue,
    mem_props: VkPhysicalDeviceMemoryProperties,
    cmd_pool: VkCommandPool,
    cmd_buf: VkCommandBuffer,
    desc_pool: VkDescriptorPool,
    fence: VkFence,
    fns: VkFns,
    pub buffers: BTreeMap<u64, VulkanBuffer>,
    pub pipelines: BTreeMap<u64, VulkanPipeline>,
    next_pipeline_id: u64,
}

// SAFETY: VulkanBackend is exclusively held inside a global Mutex.
unsafe impl Send for VulkanBackend {}

impl VulkanBackend {
    /// Initializes Vulkan via `dlopen("libvulkan.so.1")` with optional
    /// `ELYSIAN_CUDA_VK_DEVICE` selection and automatic Mesa Lavapipe fallback.
    pub fn init() -> Result<Self, String> {
        let lib_names = [
            "libvulkan.so.1",
            "libvulkan.so",
            "/run/opengl-driver/lib/libvulkan.so.1",
        ];
        let mut handle: *mut c_void = ptr::null_mut();
        for candidate in lib_names {
            let cname = CString::new(candidate).map_err(|_| "invalid library name")?;
            // SAFETY: NUL-terminated static string passed to POSIX dlopen.
            let h = unsafe { dlopen(cname.as_ptr(), RTLD_NOW | RTLD_LOCAL) };
            if !h.is_null() {
                handle = h;
                break;
            }
        }
        if handle.is_null() {
            return Err("libvulkan.so.1 not found".to_owned());
        }

        let gipa_name = c"vkGetInstanceProcAddr";
        // SAFETY: `handle` is a valid non-null dlopen handle and `gipa_name` is NUL-terminated.
        let gipa_raw = unsafe { dlsym(handle, gipa_name.as_ptr()) };
        if gipa_raw.is_null() {
            // SAFETY: `handle` is non-null and not yet closed.
            unsafe { dlclose(handle) };
            return Err("vkGetInstanceProcAddr not found in libvulkan".to_owned());
        }
        // SAFETY: `vkGetInstanceProcAddr` matches `FnGetInstanceProcAddr`.
        let get_proc: FnGetInstanceProcAddr = unsafe { core::mem::transmute_copy(&gipa_raw) };

        let create_instance: FnCreateInstance =
            unsafe { load_sym(get_proc, ptr::null_mut(), c"vkCreateInstance") }?;
        let app_name = c"elysian-cuda-vk";
        let app_info = VkApplicationInfo {
            s_type: VK_STRUCTURE_TYPE_APPLICATION_INFO,
            p_next: ptr::null(),
            p_application_name: app_name.as_ptr(),
            application_version: 1,
            p_engine_name: app_name.as_ptr(),
            engine_version: 1,
            api_version: VK_API_VERSION_1_2,
        };
        let inst_info = VkInstanceCreateInfo {
            s_type: VK_STRUCTURE_TYPE_INSTANCE_CREATE_INFO,
            p_next: ptr::null(),
            flags: 0,
            p_application_info: &app_info,
            enabled_layer_count: 0,
            pp_enabled_layer_names: ptr::null(),
            enabled_extension_count: 0,
            pp_enabled_extension_names: ptr::null(),
        };
        let mut instance: VkInstance = ptr::null_mut();
        // SAFETY: All pointers in `inst_info` stay valid for the duration of the call.
        let res = unsafe { create_instance(&inst_info, ptr::null(), &mut instance) };
        if res != VK_SUCCESS || instance.is_null() {
            // SAFETY: `handle` is non-null and valid.
            unsafe { dlclose(handle) };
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
        };

        let mut phys_count = 0u32;
        // SAFETY: Querying physical device count with null output pointer per Vulkan spec.
        let r1 = unsafe { enum_phys(instance, &mut phys_count, ptr::null_mut()) };
        if r1 != VK_SUCCESS || phys_count == 0 {
            // SAFETY: Valid instance & handle.
            unsafe {
                (fns.destroy_instance)(instance, ptr::null());
                dlclose(handle);
            }
            return Err("no Vulkan physical devices found (set VK_ICD_FILENAMES to lvp_icd.x86_64.json for Lavapipe)".to_owned());
        }
        let mut phys_devices = vec![ptr::null_mut(); phys_count as usize];
        // SAFETY: `phys_devices` has capacity `phys_count`.
        let r2 = unsafe { enum_phys(instance, &mut phys_count, phys_devices.as_mut_ptr()) };
        if r2 != VK_SUCCESS {
            unsafe {
                (fns.destroy_instance)(instance, ptr::null());
                dlclose(handle);
            }
            return Err(format!("vkEnumeratePhysicalDevices failed: {r2}"));
        }

        let mut device_infos = Vec::with_capacity(phys_devices.len());
        for &pd in &phys_devices {
            let mut props = VkPhysicalDevicePropertiesBuf { bytes: [0; 1024] };
            // SAFETY: `props` is 8-byte aligned and larger than VkPhysicalDeviceProperties.
            unsafe { (fns.get_phys_props)(pd, &mut props) };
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
            let compute_qf = qfs
                .iter()
                .position(|q| (q.queue_flags & VK_QUEUE_COMPUTE_BIT) != 0 && q.queue_count > 0)
                .unwrap_or(0) as u32;

            device_infos.push(VulkanDeviceInfo {
                name,
                device_type,
                total_mem_bytes,
                compute_queue_family: compute_qf,
            });
        }

        let active_device_idx = select_device_index(&device_infos);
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
        let d_info = VkDeviceCreateInfo {
            s_type: VK_STRUCTURE_TYPE_DEVICE_CREATE_INFO,
            p_next: ptr::null(),
            flags: 0,
            queue_create_info_count: 1,
            p_queue_create_infos: &q_info,
            enabled_layer_count: 0,
            pp_enabled_layer_names: ptr::null(),
            enabled_extension_count: 0,
            pp_enabled_extension_names: ptr::null(),
            p_enabled_features: ptr::null(),
        };
        let mut device: VkDevice = ptr::null_mut();
        // SAFETY: All pointers in `d_info` stay live across vkCreateDevice.
        let d_res = unsafe { (fns.create_device)(chosen_pd, &d_info, ptr::null(), &mut device) };
        if d_res != VK_SUCCESS || device.is_null() {
            unsafe {
                (fns.destroy_instance)(instance, ptr::null());
                dlclose(handle);
            }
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
                dlclose(handle);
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
                dlclose(handle);
            }
            return Err(format!("vkAllocateCommandBuffers failed: {cb_res}"));
        }

        let dp_sizes = [VkDescriptorPoolSize {
            ty: VK_DESCRIPTOR_TYPE_STORAGE_BUFFER,
            descriptor_count: 1024,
        }];
        let dp_info = VkDescriptorPoolCreateInfo {
            s_type: VK_STRUCTURE_TYPE_DESCRIPTOR_POOL_CREATE_INFO,
            p_next: ptr::null(),
            flags: VK_DESCRIPTOR_POOL_CREATE_FREE_DESCRIPTOR_SET_BIT,
            max_sets: 128,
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
                dlclose(handle);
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
                dlclose(handle);
            }
            return Err(format!("vkCreateFence failed: {f_res}"));
        }

        Ok(Self {
            lib_handle: handle,
            instance,
            phys_devices,
            device_infos,
            device,
            queue,
            mem_props,
            cmd_pool,
            cmd_buf,
            desc_pool,
            fence,
            fns,
            buffers: BTreeMap::new(),
            pipelines: BTreeMap::new(),
            next_pipeline_id: 1,
        })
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

    /// Allocates a host-visible, host-coherent storage buffer keyed by `id`.
    pub fn alloc_buffer(&mut self, id: u64, size: u64) -> Result<(), String> {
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
        let Some(mem_type) = self.find_memory_type(
            reqs.memory_type_bits,
            VK_MEMORY_PROPERTY_HOST_VISIBLE_BIT | VK_MEMORY_PROPERTY_HOST_COHERENT_BIT,
        ) else {
            unsafe { (self.fns.destroy_buffer)(self.device, buffer, ptr::null()) };
            return Err("no HOST_VISIBLE|HOST_COHERENT Vulkan memory type".to_owned());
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

        let mut mapped: *mut c_void = ptr::null_mut();
        // SAFETY: Memory is HOST_VISIBLE and not yet mapped.
        let mr =
            unsafe { (self.fns.map_memory)(self.device, memory, 0, VK_WHOLE_SIZE, 0, &mut mapped) };
        if mr != VK_SUCCESS || mapped.is_null() {
            unsafe {
                (self.fns.free_memory)(self.device, memory, ptr::null());
                (self.fns.destroy_buffer)(self.device, buffer, ptr::null());
            }
            return Err(format!("vkMapMemory failed: {mr}"));
        }

        self.buffers.insert(
            id,
            VulkanBuffer {
                buffer,
                memory,
                size: alloc_bytes,
                mapped: mapped.cast::<u8>(),
            },
        );
        Ok(())
    }

    pub fn free_buffer(&mut self, id: u64) {
        if let Some(buf) = self.buffers.remove(&id) {
            // SAFETY: Buffer is idle (or wait idle) and exclusively owned here.
            unsafe {
                let _ = (self.fns.device_wait_idle)(self.device);
                (self.fns.unmap_memory)(self.device, buf.memory);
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
        // SAFETY: `buf.mapped` is valid host-coherent mapping of `buf.size` bytes;
        // bounds checked above and `src` cannot alias a freshly mapped Vulkan buffer.
        unsafe { ptr::copy_nonoverlapping(src.as_ptr(), buf.mapped.add(offset), src.len()) };
        Ok(())
    }

    pub fn copy_dtoh(&self, id: u64, offset: usize, dst: &mut [u8]) -> Result<(), String> {
        let buf = self.buffers.get(&id).ok_or("unknown buffer id")?;
        let end = offset.checked_add(dst.len()).ok_or("copy overflow")?;
        if end > buf.size as usize {
            return Err("DtoH copy out of bounds".to_owned());
        }
        // SAFETY: `buf.mapped` is valid host-coherent mapping of `buf.size` bytes.
        unsafe { ptr::copy_nonoverlapping(buf.mapped.add(offset), dst.as_mut_ptr(), dst.len()) };
        Ok(())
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
        Ok(())
    }

    /// Fills `[offset, offset + count)` in buffer `id` with byte `value`.
    pub fn memset_d8(&self, id: u64, offset: usize, value: u8, count: usize) -> Result<(), String> {
        let buf = self.buffers.get(&id).ok_or("unknown buffer id")?;
        let end = offset.checked_add(count).ok_or("memset overflow")?;
        if end > buf.size as usize {
            return Err("memsetD8 out of bounds".to_owned());
        }
        // SAFETY: `buf.mapped` is a valid host-coherent mapping of `buf.size` bytes;
        // bounds checked above.
        unsafe { ptr::write_bytes(buf.mapped.add(offset), value, count) };
        Ok(())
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
        Ok(())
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
                0,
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
            },
        );
        Ok(id)
    }

    pub fn destroy_pipeline(&mut self, id: u64) {
        if let Some(p) = self.pipelines.remove(&id) {
            // SAFETY: Wait idle before destroying pipeline objects.
            unsafe {
                let _ = (self.fns.device_wait_idle)(self.device);
                (self.fns.destroy_pipeline)(self.device, p.pipeline, ptr::null());
                (self.fns.destroy_pipeline_layout)(self.device, p.layout, ptr::null());
                (self.fns.destroy_desc_set_layout)(self.device, p.set_layout, ptr::null());
                (self.fns.destroy_shader_module)(self.device, p.module, ptr::null());
            }
        }
    }

    /// Dispatches a compiled compute pipeline binding `(buf_id, offset, range)`
    /// descriptors and optional push constants, then waits for host visibility.
    pub fn dispatch(
        &self,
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

        // Validate and resolve all buffer bindings before allocating a descriptor set
        // so an unknown buffer ID cannot leak a set from `self.desc_pool`.
        let mut buf_infos = Vec::with_capacity(bindings.len());
        for &(id, off, range) in bindings {
            let b = self.buffers.get(&id).ok_or("unknown bound buffer id")?;
            let clamped = if range == 0 {
                VK_WHOLE_SIZE
            } else {
                range.min(b.size.saturating_sub(off))
            };
            buf_infos.push(VkDescriptorBufferInfo {
                buffer: b.buffer,
                offset: off,
                range: clamped,
            });
        }

        let ds_alloc = VkDescriptorSetAllocateInfo {
            s_type: VK_STRUCTURE_TYPE_DESCRIPTOR_SET_ALLOCATE_INFO,
            p_next: ptr::null(),
            descriptor_pool: self.desc_pool,
            descriptor_set_count: 1,
            p_set_layouts: &pipe.set_layout,
        };
        let mut desc_set: VkDescriptorSet = 0;
        // SAFETY: Valid descriptor pool and set layout.
        let r_ds = unsafe { (self.fns.alloc_desc_sets)(self.device, &ds_alloc, &mut desc_set) };
        if r_ds != VK_SUCCESS {
            return Err(format!("vkAllocateDescriptorSets failed: {r_ds}"));
        }
        let writes: Vec<VkWriteDescriptorSet> = buf_infos
            .iter()
            .enumerate()
            .map(|(idx, bi)| VkWriteDescriptorSet {
                s_type: VK_STRUCTURE_TYPE_WRITE_DESCRIPTOR_SET,
                p_next: ptr::null(),
                dst_set: desc_set,
                dst_binding: idx as u32,
                dst_array_element: 0,
                descriptor_count: 1,
                descriptor_type: VK_DESCRIPTOR_TYPE_STORAGE_BUFFER,
                p_image_info: ptr::null(),
                p_buffer_info: bi,
                p_texel_buffer_view: ptr::null(),
            })
            .collect();
        if !writes.is_empty() {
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
        }

        let begin = VkCommandBufferBeginInfo {
            s_type: VK_STRUCTURE_TYPE_COMMAND_BUFFER_BEGIN_INFO,
            p_next: ptr::null(),
            flags: VK_COMMAND_BUFFER_USAGE_ONE_TIME_SUBMIT_BIT,
            p_inheritance_info: ptr::null(),
        };
        let barrier = VkMemoryBarrier {
            s_type: VK_STRUCTURE_TYPE_MEMORY_BARRIER,
            p_next: ptr::null(),
            src_access_mask: VK_ACCESS_SHADER_WRITE_BIT,
            dst_access_mask: VK_ACCESS_HOST_READ_BIT,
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
                    pipe.pipeline,
                );
                (self.fns.cmd_bind_desc_sets)(
                    self.cmd_buf,
                    VK_PIPELINE_BIND_POINT_COMPUTE,
                    pipe.layout,
                    0,
                    1,
                    &desc_set,
                    0,
                    ptr::null(),
                );
                if pipe.push_constant_size > 0 && !push_constants.is_empty() {
                    let pc_len = push_constants.len().min(pipe.push_constant_size as usize) as u32;
                    (self.fns.cmd_push_constants)(
                        self.cmd_buf,
                        pipe.layout,
                        VK_SHADER_STAGE_COMPUTE_BIT,
                        0,
                        pc_len,
                        push_constants.as_ptr().cast::<c_void>(),
                    );
                }
                (self.fns.cmd_dispatch)(self.cmd_buf, grid[0], grid[1], grid[2]);
                (self.fns.cmd_pipeline_barrier)(
                    self.cmd_buf,
                    VK_PIPELINE_STAGE_COMPUTE_SHADER_BIT,
                    VK_PIPELINE_STAGE_HOST_BIT,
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

        // SAFETY: Fence wait completed (or submit failed), safe to free temp descriptor set.
        unsafe {
            let _ = (self.fns.free_desc_sets)(self.device, self.desc_pool, 1, &desc_set);
        }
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
                    (self.fns.destroy_pipeline)(self.device, p.pipeline, ptr::null());
                    (self.fns.destroy_pipeline_layout)(self.device, p.layout, ptr::null());
                    (self.fns.destroy_desc_set_layout)(self.device, p.set_layout, ptr::null());
                    (self.fns.destroy_shader_module)(self.device, p.module, ptr::null());
                }
            }
            let buf_ids: Vec<u64> = self.buffers.keys().copied().collect();
            for id in buf_ids {
                if let Some(b) = self.buffers.remove(&id) {
                    (self.fns.unmap_memory)(self.device, b.memory);
                    (self.fns.destroy_buffer)(self.device, b.buffer, ptr::null());
                    (self.fns.free_memory)(self.device, b.memory, ptr::null());
                }
            }
            (self.fns.destroy_fence)(self.device, self.fence, ptr::null());
            (self.fns.destroy_desc_pool)(self.device, self.desc_pool, ptr::null());
            (self.fns.free_cmd_bufs)(self.device, self.cmd_pool, 1, &self.cmd_buf);
            (self.fns.destroy_cmd_pool)(self.device, self.cmd_pool, ptr::null());
            (self.fns.destroy_device)(self.device, ptr::null());
            (self.fns.destroy_instance)(self.instance, ptr::null());
            dlclose(self.lib_handle);
        }
    }
}

fn select_device_index(devices: &[VulkanDeviceInfo]) -> usize {
    if let Ok(sel) = env::var("ELYSIAN_CUDA_VK_DEVICE") {
        if let Ok(idx) = sel.parse::<usize>()
            && idx < devices.len()
        {
            return idx;
        }
        let needle = sel.to_ascii_lowercase();
        if needle == "lavapipe" || needle == "cpu" {
            if let Some(i) = devices
                .iter()
                .position(|d| d.device_type == VK_PHYSICAL_DEVICE_TYPE_CPU)
            {
                return i;
            }
        } else if let Some(i) = devices
            .iter()
            .position(|d| d.name.to_ascii_lowercase().contains(&needle))
        {
            return i;
        }
    }
    // Prefer discrete GPU -> integrated GPU -> virtual GPU -> CPU (Lavapipe).
    for pref in [
        VK_PHYSICAL_DEVICE_TYPE_DISCRETE_GPU,
        VK_PHYSICAL_DEVICE_TYPE_INTEGRATED_GPU,
        VK_PHYSICAL_DEVICE_TYPE_VIRTUAL_GPU,
        VK_PHYSICAL_DEVICE_TYPE_CPU,
    ] {
        if let Some(i) = devices.iter().position(|d| d.device_type == pref) {
            return i;
        }
    }
    0
}
