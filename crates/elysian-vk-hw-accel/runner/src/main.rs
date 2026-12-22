//! Live Vulkan Tensor Core, Intel XMX, AMD WMMA, and Ray Tracing Core probe
//! and compute execution harness (`DAB-750`).
//!
//! Dynamically loads `libvulkan.so.1` via `dlopen` with zero external crate
//! dependencies. All extension closure logic, SPIR-V 1.6 shader emission, FP16
//! conversion, and CPU reference oracles come from `elysian-vk-hw-accel-core`.

use elysian_vk_hw_accel_core::coop_matrix::{
    ComponentType, CoopMatrixTile, Scope, compute_gemm_sizes, cpu_gemm_f16_to_f32,
    emit_coop_matrix_gemm_spirv, f32_to_f16,
};
use elysian_vk_hw_accel_core::extensions::{
    ALL_EXTENSIONS, HardwareCapabilities, names_to_mask, resolve_dependency_closure,
};
use elysian_vk_hw_accel_core::ray_query::{
    RayDesc, TriangleGeometry, compute_as_sizes, cpu_intersect_triangle, emit_ray_query_spirv,
};
use std::env;
use std::ffi::{CStr, CString, c_char, c_void};
use std::fs;
use std::path::Path;
use std::ptr;

#[allow(non_camel_case_types, non_snake_case, dead_code)]
mod vk {
    use std::ffi::{c_char, c_void};

    pub type VkResult = i32;
    pub type VkBool32 = u32;
    pub type VkFlags = u32;
    pub type VkDeviceSize = u64;
    pub type VkDeviceAddress = u64;
    pub type VkInstance = *mut c_void;
    pub type VkPhysicalDevice = *mut c_void;
    pub type VkDevice = *mut c_void;
    pub type VkQueue = *mut c_void;
    pub type VkBuffer = u64;
    pub type VkDeviceMemory = u64;
    pub type VkShaderModule = u64;
    pub type VkDescriptorSetLayout = u64;
    pub type VkPipelineLayout = u64;
    pub type VkPipeline = u64;
    pub type VkDescriptorPool = u64;
    pub type VkDescriptorSet = u64;
    pub type VkCommandPool = u64;
    pub type VkCommandBuffer = *mut c_void;
    pub type VkFence = u64;
    pub type VkAccelerationStructureKHR = u64;
    pub type PFN_vkVoidFunction = Option<unsafe extern "C" fn()>;

    pub const VK_SUCCESS: VkResult = 0;
    pub const VK_TRUE: VkBool32 = 1;
    pub const VK_API_VERSION_1_3: u32 = (1 << 22) | (3 << 12);

    pub const RTLD_NOW: i32 = 2;
    pub const RTLD_LOCAL: i32 = 0;

    // Structure types
    pub const STYPE_APPLICATION_INFO: u32 = 0;
    pub const STYPE_INSTANCE_CREATE_INFO: u32 = 1;
    pub const STYPE_DEVICE_QUEUE_CREATE_INFO: u32 = 2;
    pub const STYPE_DEVICE_CREATE_INFO: u32 = 3;
    pub const STYPE_SUBMIT_INFO: u32 = 4;
    pub const STYPE_MEMORY_ALLOCATE_INFO: u32 = 5;
    pub const STYPE_FENCE_CREATE_INFO: u32 = 8;
    pub const STYPE_BUFFER_CREATE_INFO: u32 = 12;
    pub const STYPE_SHADER_MODULE_CREATE_INFO: u32 = 16;
    pub const STYPE_PIPELINE_SHADER_STAGE_CREATE_INFO: u32 = 18;
    pub const STYPE_COMPUTE_PIPELINE_CREATE_INFO: u32 = 29;
    pub const STYPE_PIPELINE_LAYOUT_CREATE_INFO: u32 = 30;
    pub const STYPE_DESCRIPTOR_SET_LAYOUT_CREATE_INFO: u32 = 32;
    pub const STYPE_DESCRIPTOR_POOL_CREATE_INFO: u32 = 33;
    pub const STYPE_DESCRIPTOR_SET_ALLOCATE_INFO: u32 = 34;
    pub const STYPE_WRITE_DESCRIPTOR_SET: u32 = 35;
    pub const STYPE_COMMAND_POOL_CREATE_INFO: u32 = 39;
    pub const STYPE_COMMAND_BUFFER_ALLOCATE_INFO: u32 = 40;
    pub const STYPE_COMMAND_BUFFER_BEGIN_INFO: u32 = 42;
    pub const STYPE_MEMORY_BARRIER: u32 = 46;
    pub const STYPE_PHYSICAL_DEVICE_PROPERTIES_2: u32 = 1000059001;
    pub const STYPE_MEMORY_ALLOCATE_FLAGS_INFO: u32 = 1000060000;
    pub const STYPE_PHYSICAL_DEVICE_SHADER_FLOAT16_INT8_FEATURES: u32 = 1000082000;
    pub const STYPE_PHYSICAL_DEVICE_16BIT_STORAGE_FEATURES: u32 = 1000083000;
    pub const STYPE_PHYSICAL_DEVICE_SUBGROUP_PROPERTIES: u32 = 1000094000;
    pub const STYPE_PHYSICAL_DEVICE_DRIVER_PROPERTIES: u32 = 1000196000;
    pub const STYPE_PHYSICAL_DEVICE_VULKAN_MEMORY_MODEL_FEATURES: u32 = 1000211000;
    pub const STYPE_BUFFER_DEVICE_ADDRESS_INFO: u32 = 1000244000;
    pub const STYPE_PHYSICAL_DEVICE_BUFFER_DEVICE_ADDRESS_FEATURES: u32 = 1000257000;
    pub const STYPE_PHYSICAL_DEVICE_COOPERATIVE_MATRIX_FEATURES_KHR: u32 = 1000506000;
    pub const STYPE_COOPERATIVE_MATRIX_PROPERTIES_KHR: u32 = 1000506001;
    pub const STYPE_ACCELERATION_STRUCTURE_BUILD_GEOMETRY_INFO_KHR: u32 = 1000150000;
    pub const STYPE_ACCELERATION_STRUCTURE_DEVICE_ADDRESS_INFO_KHR: u32 = 1000150002;
    pub const STYPE_ACCELERATION_STRUCTURE_GEOMETRY_INSTANCES_DATA_KHR: u32 = 1000150004;
    pub const STYPE_ACCELERATION_STRUCTURE_GEOMETRY_TRIANGLES_DATA_KHR: u32 = 1000150005;
    pub const STYPE_ACCELERATION_STRUCTURE_GEOMETRY_KHR: u32 = 1000150006;
    pub const STYPE_WRITE_DESCRIPTOR_SET_ACCELERATION_STRUCTURE_KHR: u32 = 1000150007;
    pub const STYPE_ACCELERATION_STRUCTURE_BUILD_SIZES_INFO_KHR: u32 = 1000150020;
    pub const STYPE_PHYSICAL_DEVICE_ACCELERATION_STRUCTURE_FEATURES_KHR: u32 = 1000150013;
    pub const STYPE_PHYSICAL_DEVICE_ACCELERATION_STRUCTURE_PROPERTIES_KHR: u32 = 1000150014;
    pub const STYPE_ACCELERATION_STRUCTURE_CREATE_INFO_KHR: u32 = 1000150017;
    pub const STYPE_PHYSICAL_DEVICE_RAY_QUERY_FEATURES_KHR: u32 = 1000348013;

    // Enums / flags
    pub const QUEUE_COMPUTE_BIT: VkFlags = 0x2;
    pub const SHADER_STAGE_COMPUTE_BIT: VkFlags = 0x20;
    pub const DESCRIPTOR_TYPE_STORAGE_BUFFER: u32 = 7;
    pub const DESCRIPTOR_TYPE_ACCELERATION_STRUCTURE_KHR: u32 = 1000150000;
    pub const BUFFER_USAGE_STORAGE_BUFFER_BIT: VkFlags = 0x20;
    pub const BUFFER_USAGE_SHADER_DEVICE_ADDRESS_BIT: VkFlags = 0x0002_0000;
    pub const BUFFER_USAGE_AS_BUILD_INPUT_READ_ONLY_BIT_KHR: VkFlags = 0x0008_0000;
    pub const BUFFER_USAGE_AS_STORAGE_BIT_KHR: VkFlags = 0x0010_0000;
    pub const MEMORY_PROPERTY_HOST_VISIBLE_BIT: VkFlags = 0x2;
    pub const MEMORY_PROPERTY_HOST_COHERENT_BIT: VkFlags = 0x4;
    pub const MEMORY_ALLOCATE_DEVICE_ADDRESS_BIT: VkFlags = 0x2;
    pub const COMMAND_BUFFER_LEVEL_PRIMARY: u32 = 0;
    pub const COMMAND_BUFFER_USAGE_ONE_TIME_SUBMIT_BIT: VkFlags = 0x1;
    pub const PIPELINE_BIND_POINT_COMPUTE: u32 = 1;
    pub const PIPELINE_STAGE_COMPUTE_SHADER_BIT: VkFlags = 0x800;
    pub const PIPELINE_STAGE_AS_BUILD_BIT_KHR: VkFlags = 0x0200_0000;
    pub const ACCESS_SHADER_READ_BIT: VkFlags = 0x20;
    pub const ACCESS_AS_READ_BIT_KHR: VkFlags = 0x0020_0000;
    pub const ACCESS_AS_WRITE_BIT_KHR: VkFlags = 0x0040_0000;
    pub const WHOLE_SIZE: VkDeviceSize = u64::MAX;
    pub const FORMAT_R32G32B32_SFLOAT: u32 = 106;
    pub const INDEX_TYPE_NONE_KHR: u32 = 1000165000;
    pub const GEOMETRY_TYPE_TRIANGLES_KHR: u32 = 0;
    pub const GEOMETRY_TYPE_INSTANCES_KHR: u32 = 2;
    pub const GEOMETRY_OPAQUE_BIT_KHR: VkFlags = 1;
    pub const AS_TYPE_TOP_LEVEL_KHR: u32 = 0;
    pub const AS_TYPE_BOTTOM_LEVEL_KHR: u32 = 1;
    pub const AS_BUILD_TYPE_DEVICE_KHR: u32 = 1;
    pub const BUILD_AS_MODE_BUILD_KHR: u32 = 0;
    pub const BUILD_AS_PREFER_FAST_TRACE_BIT_KHR: VkFlags = 0x4;
    pub const COMPONENT_TYPE_FLOAT16_KHR: u32 = 0;
    pub const COMPONENT_TYPE_FLOAT32_KHR: u32 = 1;
    pub const SCOPE_SUBGROUP_KHR: u32 = 3;

    #[link(name = "dl")]
    unsafe extern "C" {
        pub fn dlopen(filename: *const c_char, flag: i32) -> *mut c_void;
        pub fn dlsym(handle: *mut c_void, symbol: *const c_char) -> *mut c_void;
        pub fn dlclose(handle: *mut c_void) -> i32;
    }

    #[repr(C)]
    pub struct VkApplicationInfo {
        pub sType: u32,
        pub pNext: *const c_void,
        pub pApplicationName: *const c_char,
        pub applicationVersion: u32,
        pub pEngineName: *const c_char,
        pub engineVersion: u32,
        pub apiVersion: u32,
    }

    #[repr(C)]
    pub struct VkInstanceCreateInfo {
        pub sType: u32,
        pub pNext: *const c_void,
        pub flags: VkFlags,
        pub pApplicationInfo: *const VkApplicationInfo,
        pub enabledLayerCount: u32,
        pub ppEnabledLayerNames: *const *const c_char,
        pub enabledExtensionCount: u32,
        pub ppEnabledExtensionNames: *const *const c_char,
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    pub struct VkExtensionProperties {
        pub extensionName: [c_char; 256],
        pub specVersion: u32,
    }

    #[repr(C)]
    pub struct VkPhysicalDeviceLimits {
        pub _raw: [u8; 504],
    }

    #[repr(C)]
    pub struct VkPhysicalDeviceSparseProperties {
        pub _raw: [u8; 20],
    }

    #[repr(C)]
    pub struct VkPhysicalDeviceProperties {
        pub apiVersion: u32,
        pub driverVersion: u32,
        pub vendorID: u32,
        pub deviceID: u32,
        pub deviceType: u32,
        pub deviceName: [c_char; 256],
        pub pipelineCacheUUID: [u8; 16],
        pub limits: VkPhysicalDeviceLimits,
        pub sparseProperties: VkPhysicalDeviceSparseProperties,
    }

    #[repr(C)]
    pub struct VkPhysicalDeviceProperties2 {
        pub sType: u32,
        pub pNext: *mut c_void,
        pub properties: VkPhysicalDeviceProperties,
    }

    #[repr(C)]
    pub struct VkPhysicalDeviceDriverProperties {
        pub sType: u32,
        pub pNext: *mut c_void,
        pub driverID: u32,
        pub driverName: [c_char; 256],
        pub driverInfo: [c_char; 256],
        pub conformanceVersion: [u8; 4],
    }

    #[repr(C)]
    pub struct VkPhysicalDeviceSubgroupProperties {
        pub sType: u32,
        pub pNext: *mut c_void,
        pub subgroupSize: u32,
        pub supportedStages: VkFlags,
        pub supportedOperations: VkFlags,
        pub quadOperationsInAllStages: VkBool32,
    }

    #[repr(C)]
    #[derive(Clone, Copy, Default)]
    pub struct VkCooperativeMatrixPropertiesKHR {
        pub sType: u32,
        pub pNext: *mut c_void,
        pub MSize: u32,
        pub NSize: u32,
        pub KSize: u32,
        pub AType: u32,
        pub BType: u32,
        pub CType: u32,
        pub ResultType: u32,
        pub saturatingAccumulation: VkBool32,
        pub scope: u32,
    }

    #[repr(C)]
    pub struct VkPhysicalDeviceAccelerationStructurePropertiesKHR {
        pub sType: u32,
        pub pNext: *mut c_void,
        pub maxGeometryCount: u64,
        pub maxInstanceCount: u64,
        pub maxPrimitiveCount: u64,
        pub maxPerStageDescriptorAccelerationStructures: u32,
        pub maxPerStageDescriptorUpdateAfterBindAccelerationStructures: u32,
        pub maxDescriptorSetAccelerationStructures: u32,
        pub maxDescriptorSetUpdateAfterBindAccelerationStructures: u32,
        pub minAccelerationStructureScratchOffsetAlignment: u32,
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    pub struct VkQueueFamilyProperties {
        pub queueFlags: VkFlags,
        pub queueCount: u32,
        pub timestampValidBits: u32,
        pub minImageTransferGranularity: [u32; 3],
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    pub struct VkMemoryType {
        pub propertyFlags: VkFlags,
        pub heapIndex: u32,
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    pub struct VkMemoryHeap {
        pub size: VkDeviceSize,
        pub flags: VkFlags,
    }

    #[repr(C)]
    pub struct VkPhysicalDeviceMemoryProperties {
        pub memoryTypeCount: u32,
        pub memoryTypes: [VkMemoryType; 32],
        pub memoryHeapCount: u32,
        pub memoryHeaps: [VkMemoryHeap; 16],
    }

    #[repr(C)]
    pub struct VkDeviceQueueCreateInfo {
        pub sType: u32,
        pub pNext: *const c_void,
        pub flags: VkFlags,
        pub queueFamilyIndex: u32,
        pub queueCount: u32,
        pub pQueuePriorities: *const f32,
    }

    #[repr(C)]
    pub struct VkDeviceCreateInfo {
        pub sType: u32,
        pub pNext: *const c_void,
        pub flags: VkFlags,
        pub queueCreateInfoCount: u32,
        pub pQueueCreateInfos: *const VkDeviceQueueCreateInfo,
        pub enabledLayerCount: u32,
        pub ppEnabledLayerNames: *const *const c_char,
        pub enabledExtensionCount: u32,
        pub ppEnabledExtensionNames: *const *const c_char,
        pub pEnabledFeatures: *const c_void,
    }

    #[repr(C)]
    pub struct VkPhysicalDevice16BitStorageFeatures {
        pub sType: u32,
        pub pNext: *mut c_void,
        pub storageBuffer16BitAccess: VkBool32,
        pub uniformAndStorageBuffer16BitAccess: VkBool32,
        pub storagePushConstant16: VkBool32,
        pub storageInputOutput16: VkBool32,
    }

    #[repr(C)]
    pub struct VkPhysicalDeviceShaderFloat16Int8Features {
        pub sType: u32,
        pub pNext: *mut c_void,
        pub shaderFloat16: VkBool32,
        pub shaderInt8: VkBool32,
    }

    #[repr(C)]
    pub struct VkPhysicalDeviceVulkanMemoryModelFeatures {
        pub sType: u32,
        pub pNext: *mut c_void,
        pub vulkanMemoryModel: VkBool32,
        pub vulkanMemoryModelDeviceScope: VkBool32,
        pub vulkanMemoryModelAvailabilityVisibilityChains: VkBool32,
    }

    #[repr(C)]
    pub struct VkPhysicalDeviceCooperativeMatrixFeaturesKHR {
        pub sType: u32,
        pub pNext: *mut c_void,
        pub cooperativeMatrix: VkBool32,
        pub cooperativeMatrixRobustBufferAccess: VkBool32,
    }

    #[repr(C)]
    pub struct VkPhysicalDeviceBufferDeviceAddressFeatures {
        pub sType: u32,
        pub pNext: *mut c_void,
        pub bufferDeviceAddress: VkBool32,
        pub bufferDeviceAddressCaptureReplay: VkBool32,
        pub bufferDeviceAddressMultiDevice: VkBool32,
    }

    #[repr(C)]
    pub struct VkPhysicalDeviceAccelerationStructureFeaturesKHR {
        pub sType: u32,
        pub pNext: *mut c_void,
        pub accelerationStructure: VkBool32,
        pub accelerationStructureCaptureReplay: VkBool32,
        pub accelerationStructureIndirectBuild: VkBool32,
        pub accelerationStructureHostCommands: VkBool32,
        pub descriptorBindingAccelerationStructureUpdateAfterBind: VkBool32,
    }

    #[repr(C)]
    pub struct VkPhysicalDeviceRayQueryFeaturesKHR {
        pub sType: u32,
        pub pNext: *mut c_void,
        pub rayQuery: VkBool32,
    }

    #[repr(C)]
    pub struct VkBufferCreateInfo {
        pub sType: u32,
        pub pNext: *const c_void,
        pub flags: VkFlags,
        pub size: VkDeviceSize,
        pub usage: VkFlags,
        pub sharingMode: u32,
        pub queueFamilyIndexCount: u32,
        pub pQueueFamilyIndices: *const u32,
    }

    #[repr(C)]
    pub struct VkMemoryRequirements {
        pub size: VkDeviceSize,
        pub alignment: VkDeviceSize,
        pub memoryTypeBits: u32,
    }

    #[repr(C)]
    pub struct VkMemoryAllocateFlagsInfo {
        pub sType: u32,
        pub pNext: *const c_void,
        pub flags: VkFlags,
        pub deviceMask: u32,
    }

    #[repr(C)]
    pub struct VkMemoryAllocateInfo {
        pub sType: u32,
        pub pNext: *const c_void,
        pub allocationSize: VkDeviceSize,
        pub memoryTypeIndex: u32,
    }

    #[repr(C)]
    pub struct VkBufferDeviceAddressInfo {
        pub sType: u32,
        pub pNext: *const c_void,
        pub buffer: VkBuffer,
    }

    #[repr(C)]
    pub struct VkShaderModuleCreateInfo {
        pub sType: u32,
        pub pNext: *const c_void,
        pub flags: VkFlags,
        pub codeSize: usize,
        pub pCode: *const u32,
    }

    #[repr(C)]
    pub struct VkDescriptorSetLayoutBinding {
        pub binding: u32,
        pub descriptorType: u32,
        pub descriptorCount: u32,
        pub stageFlags: VkFlags,
        pub pImmutableSamplers: *const c_void,
    }

    #[repr(C)]
    pub struct VkDescriptorSetLayoutCreateInfo {
        pub sType: u32,
        pub pNext: *const c_void,
        pub flags: VkFlags,
        pub bindingCount: u32,
        pub pBindings: *const VkDescriptorSetLayoutBinding,
    }

    #[repr(C)]
    pub struct VkPipelineLayoutCreateInfo {
        pub sType: u32,
        pub pNext: *const c_void,
        pub flags: VkFlags,
        pub setLayoutCount: u32,
        pub pSetLayouts: *const VkDescriptorSetLayout,
        pub pushConstantRangeCount: u32,
        pub pPushConstantRanges: *const c_void,
    }

    #[repr(C)]
    pub struct VkPipelineShaderStageCreateInfo {
        pub sType: u32,
        pub pNext: *const c_void,
        pub flags: VkFlags,
        pub stage: VkFlags,
        pub module: VkShaderModule,
        pub pName: *const c_char,
        pub pSpecializationInfo: *const c_void,
    }

    #[repr(C)]
    pub struct VkComputePipelineCreateInfo {
        pub sType: u32,
        pub pNext: *const c_void,
        pub flags: VkFlags,
        pub stage: VkPipelineShaderStageCreateInfo,
        pub layout: VkPipelineLayout,
        pub basePipelineHandle: VkPipeline,
        pub basePipelineIndex: i32,
    }

    #[repr(C)]
    pub struct VkDescriptorPoolSize {
        pub typ: u32,
        pub descriptorCount: u32,
    }

    #[repr(C)]
    pub struct VkDescriptorPoolCreateInfo {
        pub sType: u32,
        pub pNext: *const c_void,
        pub flags: VkFlags,
        pub maxSets: u32,
        pub poolSizeCount: u32,
        pub pPoolSizes: *const VkDescriptorPoolSize,
    }

    #[repr(C)]
    pub struct VkDescriptorSetAllocateInfo {
        pub sType: u32,
        pub pNext: *const c_void,
        pub descriptorPool: VkDescriptorPool,
        pub descriptorSetCount: u32,
        pub pSetLayouts: *const VkDescriptorSetLayout,
    }

    #[repr(C)]
    pub struct VkDescriptorBufferInfo {
        pub buffer: VkBuffer,
        pub offset: VkDeviceSize,
        pub range: VkDeviceSize,
    }

    #[repr(C)]
    pub struct VkWriteDescriptorSetAccelerationStructureKHR {
        pub sType: u32,
        pub pNext: *const c_void,
        pub accelerationStructureCount: u32,
        pub pAccelerationStructures: *const VkAccelerationStructureKHR,
    }

    #[repr(C)]
    pub struct VkWriteDescriptorSet {
        pub sType: u32,
        pub pNext: *const c_void,
        pub dstSet: VkDescriptorSet,
        pub dstBinding: u32,
        pub dstArrayElement: u32,
        pub descriptorCount: u32,
        pub descriptorType: u32,
        pub pImageInfo: *const c_void,
        pub pBufferInfo: *const VkDescriptorBufferInfo,
        pub pTexelBufferView: *const c_void,
    }

    #[repr(C)]
    pub struct VkCommandPoolCreateInfo {
        pub sType: u32,
        pub pNext: *const c_void,
        pub flags: VkFlags,
        pub queueFamilyIndex: u32,
    }

    #[repr(C)]
    pub struct VkCommandBufferAllocateInfo {
        pub sType: u32,
        pub pNext: *const c_void,
        pub commandPool: VkCommandPool,
        pub level: u32,
        pub commandBufferCount: u32,
    }

    #[repr(C)]
    pub struct VkCommandBufferBeginInfo {
        pub sType: u32,
        pub pNext: *const c_void,
        pub flags: VkFlags,
        pub pInheritanceInfo: *const c_void,
    }

    #[repr(C)]
    pub struct VkMemoryBarrier {
        pub sType: u32,
        pub pNext: *const c_void,
        pub srcAccessMask: VkFlags,
        pub dstAccessMask: VkFlags,
    }

    #[repr(C)]
    pub struct VkSubmitInfo {
        pub sType: u32,
        pub pNext: *const c_void,
        pub waitSemaphoreCount: u32,
        pub pWaitSemaphores: *const u64,
        pub pWaitDstStageMask: *const VkFlags,
        pub commandBufferCount: u32,
        pub pCommandBuffers: *const VkCommandBuffer,
        pub signalSemaphoreCount: u32,
        pub pSignalSemaphores: *const u64,
    }

    #[repr(C)]
    pub struct VkFenceCreateInfo {
        pub sType: u32,
        pub pNext: *const c_void,
        pub flags: VkFlags,
    }

    #[repr(C)]
    pub struct VkAccelerationStructureGeometryTrianglesDataKHR {
        pub sType: u32,
        pub pNext: *const c_void,
        pub vertexFormat: u32,
        pub vertexData: VkDeviceAddress,
        pub vertexStride: VkDeviceSize,
        pub maxVertex: u32,
        pub indexType: u32,
        pub indexData: VkDeviceAddress,
        pub transformData: VkDeviceAddress,
    }

    #[repr(C)]
    pub struct VkAccelerationStructureGeometryInstancesDataKHR {
        pub sType: u32,
        pub pNext: *const c_void,
        pub arrayOfPointers: VkBool32,
        pub data: VkDeviceAddress,
    }

    #[repr(C)]
    pub union VkAccelerationStructureGeometryDataKHR {
        pub triangles: std::mem::ManuallyDrop<VkAccelerationStructureGeometryTrianglesDataKHR>,
        pub instances: std::mem::ManuallyDrop<VkAccelerationStructureGeometryInstancesDataKHR>,
        pub _pad: [u64; 8],
    }

    #[repr(C)]
    pub struct VkAccelerationStructureGeometryKHR {
        pub sType: u32,
        pub pNext: *const c_void,
        pub geometryType: u32,
        pub geometry: VkAccelerationStructureGeometryDataKHR,
        pub flags: VkFlags,
    }

    #[repr(C)]
    pub struct VkAccelerationStructureBuildGeometryInfoKHR {
        pub sType: u32,
        pub pNext: *const c_void,
        pub typ: u32,
        pub flags: VkFlags,
        pub mode: u32,
        pub srcAccelerationStructure: VkAccelerationStructureKHR,
        pub dstAccelerationStructure: VkAccelerationStructureKHR,
        pub geometryCount: u32,
        pub pGeometries: *const VkAccelerationStructureGeometryKHR,
        pub ppGeometries: *const *const VkAccelerationStructureGeometryKHR,
        pub scratchData: VkDeviceAddress,
    }

    #[repr(C)]
    pub struct VkAccelerationStructureBuildSizesInfoKHR {
        pub sType: u32,
        pub pNext: *mut c_void,
        pub accelerationStructureSize: VkDeviceSize,
        pub updateScratchSize: VkDeviceSize,
        pub buildScratchSize: VkDeviceSize,
    }

    #[repr(C)]
    pub struct VkAccelerationStructureBuildRangeInfoKHR {
        pub primitiveCount: u32,
        pub primitiveOffset: u32,
        pub firstVertex: u32,
        pub transformOffset: u32,
    }

    #[repr(C)]
    pub struct VkAccelerationStructureCreateInfoKHR {
        pub sType: u32,
        pub pNext: *const c_void,
        pub createFlags: VkFlags,
        pub buffer: VkBuffer,
        pub offset: VkDeviceSize,
        pub size: VkDeviceSize,
        pub typ: u32,
        pub deviceAddress: VkDeviceAddress,
    }

    #[repr(C)]
    pub struct VkAccelerationStructureDeviceAddressInfoKHR {
        pub sType: u32,
        pub pNext: *const c_void,
        pub accelerationStructure: VkAccelerationStructureKHR,
    }

    #[repr(C)]
    pub struct VkAccelerationStructureInstanceKHR {
        pub transform: [[f32; 4]; 3],
        pub instance_custom_index_and_mask: u32,
        pub sbt_offset_and_flags: u32,
        pub acceleration_structure_reference: u64,
    }

    // Core function pointer typedefs
    pub type FnGetInstanceProcAddr =
        unsafe extern "C" fn(VkInstance, *const c_char) -> PFN_vkVoidFunction;
    pub type FnCreateInstance = unsafe extern "C" fn(
        *const VkInstanceCreateInfo,
        *const c_void,
        *mut VkInstance,
    ) -> VkResult;
    pub type FnDestroyInstance = unsafe extern "C" fn(VkInstance, *const c_void);
    pub type FnEnumeratePhysicalDevices =
        unsafe extern "C" fn(VkInstance, *mut u32, *mut VkPhysicalDevice) -> VkResult;
    pub type FnGetPhysicalDeviceProperties2 =
        unsafe extern "C" fn(VkPhysicalDevice, *mut VkPhysicalDeviceProperties2);
    pub type FnEnumerateDeviceExtensionProperties = unsafe extern "C" fn(
        VkPhysicalDevice,
        *const c_char,
        *mut u32,
        *mut VkExtensionProperties,
    ) -> VkResult;
    pub type FnGetPhysicalDeviceQueueFamilyProperties =
        unsafe extern "C" fn(VkPhysicalDevice, *mut u32, *mut VkQueueFamilyProperties);
    pub type FnGetPhysicalDeviceMemoryProperties =
        unsafe extern "C" fn(VkPhysicalDevice, *mut VkPhysicalDeviceMemoryProperties);
    pub type FnGetPhysicalDeviceCooperativeMatrixPropertiesKHR = unsafe extern "C" fn(
        VkPhysicalDevice,
        *mut u32,
        *mut VkCooperativeMatrixPropertiesKHR,
    )
        -> VkResult;
    pub type FnCreateDevice = unsafe extern "C" fn(
        VkPhysicalDevice,
        *const VkDeviceCreateInfo,
        *const c_void,
        *mut VkDevice,
    ) -> VkResult;
    pub type FnGetDeviceProcAddr =
        unsafe extern "C" fn(VkDevice, *const c_char) -> PFN_vkVoidFunction;
    pub type FnDestroyDevice = unsafe extern "C" fn(VkDevice, *const c_void);
    pub type FnGetDeviceQueue = unsafe extern "C" fn(VkDevice, u32, u32, *mut VkQueue);
    pub type FnCreateBuffer = unsafe extern "C" fn(
        VkDevice,
        *const VkBufferCreateInfo,
        *const c_void,
        *mut VkBuffer,
    ) -> VkResult;
    pub type FnDestroyBuffer = unsafe extern "C" fn(VkDevice, VkBuffer, *const c_void);
    pub type FnGetBufferMemoryRequirements =
        unsafe extern "C" fn(VkDevice, VkBuffer, *mut VkMemoryRequirements);
    pub type FnAllocateMemory = unsafe extern "C" fn(
        VkDevice,
        *const VkMemoryAllocateInfo,
        *const c_void,
        *mut VkDeviceMemory,
    ) -> VkResult;
    pub type FnFreeMemory = unsafe extern "C" fn(VkDevice, VkDeviceMemory, *const c_void);
    pub type FnBindBufferMemory =
        unsafe extern "C" fn(VkDevice, VkBuffer, VkDeviceMemory, VkDeviceSize) -> VkResult;
    pub type FnMapMemory = unsafe extern "C" fn(
        VkDevice,
        VkDeviceMemory,
        VkDeviceSize,
        VkDeviceSize,
        VkFlags,
        *mut *mut c_void,
    ) -> VkResult;
    pub type FnUnmapMemory = unsafe extern "C" fn(VkDevice, VkDeviceMemory);
    pub type FnGetBufferDeviceAddress =
        unsafe extern "C" fn(VkDevice, *const VkBufferDeviceAddressInfo) -> VkDeviceAddress;
    pub type FnCreateShaderModule = unsafe extern "C" fn(
        VkDevice,
        *const VkShaderModuleCreateInfo,
        *const c_void,
        *mut VkShaderModule,
    ) -> VkResult;
    pub type FnDestroyShaderModule = unsafe extern "C" fn(VkDevice, VkShaderModule, *const c_void);
    pub type FnCreateDescriptorSetLayout = unsafe extern "C" fn(
        VkDevice,
        *const VkDescriptorSetLayoutCreateInfo,
        *const c_void,
        *mut VkDescriptorSetLayout,
    ) -> VkResult;
    pub type FnDestroyDescriptorSetLayout =
        unsafe extern "C" fn(VkDevice, VkDescriptorSetLayout, *const c_void);
    pub type FnCreatePipelineLayout = unsafe extern "C" fn(
        VkDevice,
        *const VkPipelineLayoutCreateInfo,
        *const c_void,
        *mut VkPipelineLayout,
    ) -> VkResult;
    pub type FnDestroyPipelineLayout =
        unsafe extern "C" fn(VkDevice, VkPipelineLayout, *const c_void);
    pub type FnCreateComputePipelines = unsafe extern "C" fn(
        VkDevice,
        u64,
        u32,
        *const VkComputePipelineCreateInfo,
        *const c_void,
        *mut VkPipeline,
    ) -> VkResult;
    pub type FnDestroyPipeline = unsafe extern "C" fn(VkDevice, VkPipeline, *const c_void);
    pub type FnCreateDescriptorPool = unsafe extern "C" fn(
        VkDevice,
        *const VkDescriptorPoolCreateInfo,
        *const c_void,
        *mut VkDescriptorPool,
    ) -> VkResult;
    pub type FnDestroyDescriptorPool =
        unsafe extern "C" fn(VkDevice, VkDescriptorPool, *const c_void);
    pub type FnAllocateDescriptorSets = unsafe extern "C" fn(
        VkDevice,
        *const VkDescriptorSetAllocateInfo,
        *mut VkDescriptorSet,
    ) -> VkResult;
    pub type FnUpdateDescriptorSets =
        unsafe extern "C" fn(VkDevice, u32, *const VkWriteDescriptorSet, u32, *const c_void);
    pub type FnCreateCommandPool = unsafe extern "C" fn(
        VkDevice,
        *const VkCommandPoolCreateInfo,
        *const c_void,
        *mut VkCommandPool,
    ) -> VkResult;
    pub type FnDestroyCommandPool = unsafe extern "C" fn(VkDevice, VkCommandPool, *const c_void);
    pub type FnAllocateCommandBuffers = unsafe extern "C" fn(
        VkDevice,
        *const VkCommandBufferAllocateInfo,
        *mut VkCommandBuffer,
    ) -> VkResult;
    pub type FnBeginCommandBuffer =
        unsafe extern "C" fn(VkCommandBuffer, *const VkCommandBufferBeginInfo) -> VkResult;
    pub type FnEndCommandBuffer = unsafe extern "C" fn(VkCommandBuffer) -> VkResult;
    pub type FnCmdBindPipeline = unsafe extern "C" fn(VkCommandBuffer, u32, VkPipeline);
    pub type FnCmdBindDescriptorSets = unsafe extern "C" fn(
        VkCommandBuffer,
        u32,
        VkPipelineLayout,
        u32,
        u32,
        *const VkDescriptorSet,
        u32,
        *const u32,
    );
    pub type FnCmdDispatch = unsafe extern "C" fn(VkCommandBuffer, u32, u32, u32);
    pub type FnCmdPipelineBarrier = unsafe extern "C" fn(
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
    pub type FnCreateFence = unsafe extern "C" fn(
        VkDevice,
        *const VkFenceCreateInfo,
        *const c_void,
        *mut VkFence,
    ) -> VkResult;
    pub type FnDestroyFence = unsafe extern "C" fn(VkDevice, VkFence, *const c_void);
    pub type FnQueueSubmit =
        unsafe extern "C" fn(VkQueue, u32, *const VkSubmitInfo, VkFence) -> VkResult;
    pub type FnWaitForFences =
        unsafe extern "C" fn(VkDevice, u32, *const VkFence, VkBool32, u64) -> VkResult;

    pub type FnGetAccelerationStructureBuildSizesKHR = unsafe extern "C" fn(
        VkDevice,
        u32,
        *const VkAccelerationStructureBuildGeometryInfoKHR,
        *const u32,
        *mut VkAccelerationStructureBuildSizesInfoKHR,
    );
    pub type FnCreateAccelerationStructureKHR = unsafe extern "C" fn(
        VkDevice,
        *const VkAccelerationStructureCreateInfoKHR,
        *const c_void,
        *mut VkAccelerationStructureKHR,
    ) -> VkResult;
    pub type FnDestroyAccelerationStructureKHR =
        unsafe extern "C" fn(VkDevice, VkAccelerationStructureKHR, *const c_void);
    pub type FnCmdBuildAccelerationStructuresKHR = unsafe extern "C" fn(
        VkCommandBuffer,
        u32,
        *const VkAccelerationStructureBuildGeometryInfoKHR,
        *const *const VkAccelerationStructureBuildRangeInfoKHR,
    );
    pub type FnGetAccelerationStructureDeviceAddressKHR = unsafe extern "C" fn(
        VkDevice,
        *const VkAccelerationStructureDeviceAddressInfoKHR,
    )
        -> VkDeviceAddress;
}

struct VulkanLoader {
    lib: *mut c_void,
    instance: vk::VkInstance,
    gipa: vk::FnGetInstanceProcAddr,
}

impl VulkanLoader {
    fn new() -> Result<Self, String> {
        let soname = CString::new("libvulkan.so.1").unwrap();
        let lib = unsafe { vk::dlopen(soname.as_ptr(), vk::RTLD_NOW | vk::RTLD_LOCAL) };
        if lib.is_null() {
            return Err("dlopen(libvulkan.so.1) failed".into());
        }
        let sym = CString::new("vkGetInstanceProcAddr").unwrap();
        let gipa_raw = unsafe { vk::dlsym(lib, sym.as_ptr()) };
        if gipa_raw.is_null() {
            unsafe { vk::dlclose(lib) };
            return Err("dlsym(vkGetInstanceProcAddr) failed".into());
        }
        let gipa: vk::FnGetInstanceProcAddr = unsafe { std::mem::transmute(gipa_raw) };

        let create_inst_name = CString::new("vkCreateInstance").unwrap();
        let create_inst: vk::FnCreateInstance = unsafe {
            let p = gipa(ptr::null_mut(), create_inst_name.as_ptr())
                .ok_or("vkCreateInstance missing")?;
            std::mem::transmute(p)
        };

        let app_name = CString::new("elysian-vk-hw-accel-runner").unwrap();
        let app_info = vk::VkApplicationInfo {
            sType: vk::STYPE_APPLICATION_INFO,
            pNext: ptr::null(),
            pApplicationName: app_name.as_ptr(),
            applicationVersion: 1,
            pEngineName: app_name.as_ptr(),
            engineVersion: 1,
            apiVersion: vk::VK_API_VERSION_1_3,
        };
        let create_info = vk::VkInstanceCreateInfo {
            sType: vk::STYPE_INSTANCE_CREATE_INFO,
            pNext: ptr::null(),
            flags: 0,
            pApplicationInfo: &app_info,
            enabledLayerCount: 0,
            ppEnabledLayerNames: ptr::null(),
            enabledExtensionCount: 0,
            ppEnabledExtensionNames: ptr::null(),
        };
        let mut instance: vk::VkInstance = ptr::null_mut();
        let rc = unsafe { create_inst(&create_info, ptr::null(), &mut instance) };
        if rc != vk::VK_SUCCESS {
            unsafe { vk::dlclose(lib) };
            return Err(format!("vkCreateInstance failed: {rc}"));
        }
        Ok(Self {
            lib,
            instance,
            gipa,
        })
    }

    unsafe fn inst_proc<T: Copy>(&self, name: &str) -> Option<T> {
        let cname = CString::new(name).ok()?;
        let raw = unsafe { (self.gipa)(self.instance, cname.as_ptr())? };
        Some(unsafe { std::mem::transmute_copy(&raw) })
    }

    fn physical_devices(&self) -> Result<Vec<vk::VkPhysicalDevice>, String> {
        let f: vk::FnEnumeratePhysicalDevices = unsafe {
            self.inst_proc("vkEnumeratePhysicalDevices")
                .ok_or("vkEnumeratePhysicalDevices missing")?
        };
        let mut count = 0u32;
        let rc = unsafe { f(self.instance, &mut count, ptr::null_mut()) };
        if rc != vk::VK_SUCCESS {
            return Err(format!("vkEnumeratePhysicalDevices(count) failed: {rc}"));
        }
        let mut devs = vec![ptr::null_mut(); count as usize];
        let rc = unsafe { f(self.instance, &mut count, devs.as_mut_ptr()) };
        if rc != vk::VK_SUCCESS {
            return Err(format!("vkEnumeratePhysicalDevices(list) failed: {rc}"));
        }
        devs.truncate(count as usize);
        Ok(devs)
    }
}

impl Drop for VulkanLoader {
    fn drop(&mut self) {
        if let Some(destroy) =
            unsafe { self.inst_proc::<vk::FnDestroyInstance>("vkDestroyInstance") }
        {
            unsafe { destroy(self.instance, ptr::null()) };
        }
        unsafe { vk::dlclose(self.lib) };
    }
}

fn c_buf_to_string(buf: &[c_char]) -> String {
    unsafe { CStr::from_ptr(buf.as_ptr()).to_string_lossy().into_owned() }
}

fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out
}

fn device_type_str(t: u32) -> &'static str {
    match t {
        1 => "INTEGRATED_GPU",
        2 => "DISCRETE_GPU",
        3 => "VIRTUAL_GPU",
        4 => "CPU",
        _ => "OTHER",
    }
}

fn component_type_str(t: u32) -> &'static str {
    match t {
        0 => "f16",
        1 => "f32",
        2 => "f64",
        3 => "i8",
        4 => "i16",
        5 => "i32",
        6 => "i64",
        7 => "u8",
        8 => "u16",
        9 => "u32",
        10 => "u64",
        _ => "other",
    }
}

struct DeviceInfo {
    name: String,
    driver_name: String,
    driver_info: String,
    vendor_id: u32,
    device_id: u32,
    device_type: u32,
    api_version: u32,
    driver_version: u32,
    subgroup_size: u32,
    min_as_scratch_align: u32,
    avail_mask: u64,
    caps: HardwareCapabilities,
    coop_tiles: Vec<vk::VkCooperativeMatrixPropertiesKHR>,
    compute_queue_family: Option<u32>,
}

fn inspect_device(loader: &VulkanLoader, pdev: vk::VkPhysicalDevice) -> Result<DeviceInfo, String> {
    let get_props2: vk::FnGetPhysicalDeviceProperties2 = unsafe {
        loader
            .inst_proc("vkGetPhysicalDeviceProperties2")
            .ok_or("vkGetPhysicalDeviceProperties2 missing")?
    };
    let enum_ext: vk::FnEnumerateDeviceExtensionProperties = unsafe {
        loader
            .inst_proc("vkEnumerateDeviceExtensionProperties")
            .ok_or("vkEnumerateDeviceExtensionProperties missing")?
    };
    let get_qf: vk::FnGetPhysicalDeviceQueueFamilyProperties = unsafe {
        loader
            .inst_proc("vkGetPhysicalDeviceQueueFamilyProperties")
            .ok_or("vkGetPhysicalDeviceQueueFamilyProperties missing")?
    };

    // Enumerate extensions first so we only chain AS properties when advertised.
    let mut ext_count = 0u32;
    let rc = unsafe { enum_ext(pdev, ptr::null(), &mut ext_count, ptr::null_mut()) };
    if rc != vk::VK_SUCCESS {
        return Err(format!("vkEnumerateDeviceExtensionProperties(count): {rc}"));
    }
    let mut exts = vec![
        vk::VkExtensionProperties {
            extensionName: [0; 256],
            specVersion: 0,
        };
        ext_count as usize
    ];
    let rc = unsafe { enum_ext(pdev, ptr::null(), &mut ext_count, exts.as_mut_ptr()) };
    if rc != vk::VK_SUCCESS {
        return Err(format!("vkEnumerateDeviceExtensionProperties(list): {rc}"));
    }
    exts.truncate(ext_count as usize);

    let mut avail_mask = 0u64;
    for e in &exts {
        let ename = c_buf_to_string(&e.extensionName);
        for (idx, spec) in ALL_EXTENSIONS.iter().enumerate() {
            if spec.name == ename {
                avail_mask |= 1u64 << idx;
            }
        }
    }
    let caps = HardwareCapabilities::from_available_mask(avail_mask);

    let mut as_props = vk::VkPhysicalDeviceAccelerationStructurePropertiesKHR {
        sType: vk::STYPE_PHYSICAL_DEVICE_ACCELERATION_STRUCTURE_PROPERTIES_KHR,
        pNext: ptr::null_mut(),
        maxGeometryCount: 0,
        maxInstanceCount: 0,
        maxPrimitiveCount: 0,
        maxPerStageDescriptorAccelerationStructures: 0,
        maxPerStageDescriptorUpdateAfterBindAccelerationStructures: 0,
        maxDescriptorSetAccelerationStructures: 0,
        maxDescriptorSetUpdateAfterBindAccelerationStructures: 0,
        minAccelerationStructureScratchOffsetAlignment: 0,
    };
    let mut subgroup_props = vk::VkPhysicalDeviceSubgroupProperties {
        sType: vk::STYPE_PHYSICAL_DEVICE_SUBGROUP_PROPERTIES,
        pNext: if caps.ray_query_khr {
            &mut as_props as *mut _ as *mut c_void
        } else {
            ptr::null_mut()
        },
        subgroupSize: 32,
        supportedStages: 0,
        supportedOperations: 0,
        quadOperationsInAllStages: 0,
    };
    let mut driver_props = vk::VkPhysicalDeviceDriverProperties {
        sType: vk::STYPE_PHYSICAL_DEVICE_DRIVER_PROPERTIES,
        pNext: &mut subgroup_props as *mut _ as *mut c_void,
        driverID: 0,
        driverName: [0; 256],
        driverInfo: [0; 256],
        conformanceVersion: [0; 4],
    };
    let mut props2 = vk::VkPhysicalDeviceProperties2 {
        sType: vk::STYPE_PHYSICAL_DEVICE_PROPERTIES_2,
        pNext: &mut driver_props as *mut _ as *mut c_void,
        properties: unsafe { std::mem::zeroed() },
    };
    unsafe { get_props2(pdev, &mut props2) };

    let mut coop_tiles = Vec::new();
    if caps.coop_matrix_khr
        && let Some(get_cm) = unsafe {
            loader.inst_proc::<vk::FnGetPhysicalDeviceCooperativeMatrixPropertiesKHR>(
                "vkGetPhysicalDeviceCooperativeMatrixPropertiesKHR",
            )
        }
    {
        let mut count = 0u32;
        if unsafe { get_cm(pdev, &mut count, ptr::null_mut()) } == vk::VK_SUCCESS && count > 0 {
            coop_tiles.resize(
                count as usize,
                vk::VkCooperativeMatrixPropertiesKHR {
                    sType: vk::STYPE_COOPERATIVE_MATRIX_PROPERTIES_KHR,
                    ..Default::default()
                },
            );
            if unsafe { get_cm(pdev, &mut count, coop_tiles.as_mut_ptr()) } == vk::VK_SUCCESS {
                coop_tiles.truncate(count as usize);
            } else {
                coop_tiles.clear();
            }
        }
    }

    let mut qf_count = 0u32;
    unsafe { get_qf(pdev, &mut qf_count, ptr::null_mut()) };
    let mut qfs = vec![
        vk::VkQueueFamilyProperties {
            queueFlags: 0,
            queueCount: 0,
            timestampValidBits: 0,
            minImageTransferGranularity: [0; 3],
        };
        qf_count as usize
    ];
    unsafe { get_qf(pdev, &mut qf_count, qfs.as_mut_ptr()) };
    let compute_queue_family = qfs
        .iter()
        .position(|q| q.queueCount > 0 && (q.queueFlags & vk::QUEUE_COMPUTE_BIT) != 0)
        .map(|i| i as u32);

    Ok(DeviceInfo {
        name: c_buf_to_string(&props2.properties.deviceName),
        driver_name: c_buf_to_string(&driver_props.driverName),
        driver_info: c_buf_to_string(&driver_props.driverInfo),
        vendor_id: props2.properties.vendorID,
        device_id: props2.properties.deviceID,
        device_type: props2.properties.deviceType,
        api_version: props2.properties.apiVersion,
        driver_version: props2.properties.driverVersion,
        subgroup_size: subgroup_props.subgroupSize.max(1),
        min_as_scratch_align: as_props.minAccelerationStructureScratchOffsetAlignment,
        avail_mask,
        caps,
        coop_tiles,
        compute_queue_family,
    })
}

struct DevFns {
    destroy_device: vk::FnDestroyDevice,
    get_queue: vk::FnGetDeviceQueue,
    create_buffer: vk::FnCreateBuffer,
    destroy_buffer: vk::FnDestroyBuffer,
    get_buf_mem_req: vk::FnGetBufferMemoryRequirements,
    alloc_mem: vk::FnAllocateMemory,
    free_mem: vk::FnFreeMemory,
    bind_buf_mem: vk::FnBindBufferMemory,
    map_mem: vk::FnMapMemory,
    unmap_mem: vk::FnUnmapMemory,
    create_shader: vk::FnCreateShaderModule,
    destroy_shader: vk::FnDestroyShaderModule,
    create_dsl: vk::FnCreateDescriptorSetLayout,
    destroy_dsl: vk::FnDestroyDescriptorSetLayout,
    create_pl: vk::FnCreatePipelineLayout,
    destroy_pl: vk::FnDestroyPipelineLayout,
    create_pipe: vk::FnCreateComputePipelines,
    destroy_pipe: vk::FnDestroyPipeline,
    create_dpool: vk::FnCreateDescriptorPool,
    destroy_dpool: vk::FnDestroyDescriptorPool,
    alloc_ds: vk::FnAllocateDescriptorSets,
    update_ds: vk::FnUpdateDescriptorSets,
    create_cpool: vk::FnCreateCommandPool,
    destroy_cpool: vk::FnDestroyCommandPool,
    alloc_cb: vk::FnAllocateCommandBuffers,
    begin_cb: vk::FnBeginCommandBuffer,
    end_cb: vk::FnEndCommandBuffer,
    cmd_bind_pipe: vk::FnCmdBindPipeline,
    cmd_bind_ds: vk::FnCmdBindDescriptorSets,
    cmd_dispatch: vk::FnCmdDispatch,
    cmd_barrier: vk::FnCmdPipelineBarrier,
    create_fence: vk::FnCreateFence,
    destroy_fence: vk::FnDestroyFence,
    queue_submit: vk::FnQueueSubmit,
    wait_fences: vk::FnWaitForFences,
    get_buf_addr: Option<vk::FnGetBufferDeviceAddress>,
    as_build_sizes: Option<vk::FnGetAccelerationStructureBuildSizesKHR>,
    create_as: Option<vk::FnCreateAccelerationStructureKHR>,
    destroy_as: Option<vk::FnDestroyAccelerationStructureKHR>,
    cmd_build_as: Option<vk::FnCmdBuildAccelerationStructuresKHR>,
    get_as_addr: Option<vk::FnGetAccelerationStructureDeviceAddressKHR>,
}

unsafe fn load_dev_proc<T: Copy>(
    gdpa: vk::FnGetDeviceProcAddr,
    dev: vk::VkDevice,
    name: &str,
) -> Option<T> {
    let cname = CString::new(name).ok()?;
    let raw = unsafe { gdpa(dev, cname.as_ptr())? };
    Some(unsafe { std::mem::transmute_copy(&raw) })
}

impl DevFns {
    unsafe fn load(gdpa: vk::FnGetDeviceProcAddr, dev: vk::VkDevice) -> Result<Self, String> {
        macro_rules! req {
            ($name:literal) => {
                unsafe { load_dev_proc(gdpa, dev, $name) }
                    .ok_or_else(|| format!("missing device proc {}", $name))?
            };
        }
        Ok(Self {
            destroy_device: req!("vkDestroyDevice"),
            get_queue: req!("vkGetDeviceQueue"),
            create_buffer: req!("vkCreateBuffer"),
            destroy_buffer: req!("vkDestroyBuffer"),
            get_buf_mem_req: req!("vkGetBufferMemoryRequirements"),
            alloc_mem: req!("vkAllocateMemory"),
            free_mem: req!("vkFreeMemory"),
            bind_buf_mem: req!("vkBindBufferMemory"),
            map_mem: req!("vkMapMemory"),
            unmap_mem: req!("vkUnmapMemory"),
            create_shader: req!("vkCreateShaderModule"),
            destroy_shader: req!("vkDestroyShaderModule"),
            create_dsl: req!("vkCreateDescriptorSetLayout"),
            destroy_dsl: req!("vkDestroyDescriptorSetLayout"),
            create_pl: req!("vkCreatePipelineLayout"),
            destroy_pl: req!("vkDestroyPipelineLayout"),
            create_pipe: req!("vkCreateComputePipelines"),
            destroy_pipe: req!("vkDestroyPipeline"),
            create_dpool: req!("vkCreateDescriptorPool"),
            destroy_dpool: req!("vkDestroyDescriptorPool"),
            alloc_ds: req!("vkAllocateDescriptorSets"),
            update_ds: req!("vkUpdateDescriptorSets"),
            create_cpool: req!("vkCreateCommandPool"),
            destroy_cpool: req!("vkDestroyCommandPool"),
            alloc_cb: req!("vkAllocateCommandBuffers"),
            begin_cb: req!("vkBeginCommandBuffer"),
            end_cb: req!("vkEndCommandBuffer"),
            cmd_bind_pipe: req!("vkCmdBindPipeline"),
            cmd_bind_ds: req!("vkCmdBindDescriptorSets"),
            cmd_dispatch: req!("vkCmdDispatch"),
            cmd_barrier: req!("vkCmdPipelineBarrier"),
            create_fence: req!("vkCreateFence"),
            destroy_fence: req!("vkDestroyFence"),
            queue_submit: req!("vkQueueSubmit"),
            wait_fences: req!("vkWaitForFences"),
            get_buf_addr: unsafe { load_dev_proc(gdpa, dev, "vkGetBufferDeviceAddress") },
            as_build_sizes: unsafe {
                load_dev_proc(gdpa, dev, "vkGetAccelerationStructureBuildSizesKHR")
            },
            create_as: unsafe { load_dev_proc(gdpa, dev, "vkCreateAccelerationStructureKHR") },
            destroy_as: unsafe { load_dev_proc(gdpa, dev, "vkDestroyAccelerationStructureKHR") },
            cmd_build_as: unsafe {
                load_dev_proc(gdpa, dev, "vkCmdBuildAccelerationStructuresKHR")
            },
            get_as_addr: unsafe {
                load_dev_proc(gdpa, dev, "vkGetAccelerationStructureDeviceAddressKHR")
            },
        })
    }
}

struct GpuBuf {
    buf: vk::VkBuffer,
    mem: vk::VkDeviceMemory,
}

fn find_mem_type(
    mem_props: &vk::VkPhysicalDeviceMemoryProperties,
    type_bits: u32,
    required_flags: vk::VkFlags,
) -> Option<u32> {
    (0..mem_props.memoryTypeCount).find(|&i| {
        (type_bits & (1u32 << i)) != 0
            && (mem_props.memoryTypes[i as usize].propertyFlags & required_flags) == required_flags
    })
}

unsafe fn alloc_buffer(
    dev: vk::VkDevice,
    fns: &DevFns,
    mem_props: &vk::VkPhysicalDeviceMemoryProperties,
    size: u64,
    usage: vk::VkFlags,
    device_addr: bool,
) -> Result<GpuBuf, String> {
    let ci = vk::VkBufferCreateInfo {
        sType: vk::STYPE_BUFFER_CREATE_INFO,
        pNext: ptr::null(),
        flags: 0,
        size,
        usage,
        sharingMode: 0,
        queueFamilyIndexCount: 0,
        pQueueFamilyIndices: ptr::null(),
    };
    let mut buf = 0u64;
    let rc = unsafe { (fns.create_buffer)(dev, &ci, ptr::null(), &mut buf) };
    if rc != vk::VK_SUCCESS {
        return Err(format!("vkCreateBuffer failed: {rc}"));
    }
    let mut req = vk::VkMemoryRequirements {
        size: 0,
        alignment: 0,
        memoryTypeBits: 0,
    };
    unsafe { (fns.get_buf_mem_req)(dev, buf, &mut req) };
    let mem_idx = find_mem_type(
        mem_props,
        req.memoryTypeBits,
        vk::MEMORY_PROPERTY_HOST_VISIBLE_BIT | vk::MEMORY_PROPERTY_HOST_COHERENT_BIT,
    )
    .ok_or("no HOST_VISIBLE|HOST_COHERENT memory type")?;
    let flags_info = vk::VkMemoryAllocateFlagsInfo {
        sType: vk::STYPE_MEMORY_ALLOCATE_FLAGS_INFO,
        pNext: ptr::null(),
        flags: vk::MEMORY_ALLOCATE_DEVICE_ADDRESS_BIT,
        deviceMask: 0,
    };
    let ai = vk::VkMemoryAllocateInfo {
        sType: vk::STYPE_MEMORY_ALLOCATE_INFO,
        pNext: if device_addr {
            &flags_info as *const _ as *const c_void
        } else {
            ptr::null()
        },
        allocationSize: req.size,
        memoryTypeIndex: mem_idx,
    };
    let mut mem = 0u64;
    let rc = unsafe { (fns.alloc_mem)(dev, &ai, ptr::null(), &mut mem) };
    if rc != vk::VK_SUCCESS {
        unsafe { (fns.destroy_buffer)(dev, buf, ptr::null()) };
        return Err(format!("vkAllocateMemory failed: {rc}"));
    }
    let rc = unsafe { (fns.bind_buf_mem)(dev, buf, mem, 0) };
    if rc != vk::VK_SUCCESS {
        unsafe { (fns.free_mem)(dev, mem, ptr::null()) };
        unsafe { (fns.destroy_buffer)(dev, buf, ptr::null()) };
        return Err(format!("vkBindBufferMemory failed: {rc}"));
    }
    Ok(GpuBuf { buf, mem })
}

unsafe fn upload_bytes(
    dev: vk::VkDevice,
    fns: &DevFns,
    buf: &GpuBuf,
    data: &[u8],
) -> Result<(), String> {
    let mut mapped: *mut c_void = ptr::null_mut();
    let rc = unsafe { (fns.map_mem)(dev, buf.mem, 0, data.len() as u64, 0, &mut mapped) };
    if rc != vk::VK_SUCCESS {
        return Err(format!("vkMapMemory(upload) failed: {rc}"));
    }
    unsafe { ptr::copy_nonoverlapping(data.as_ptr(), mapped.cast::<u8>(), data.len()) };
    unsafe { (fns.unmap_mem)(dev, buf.mem) };
    Ok(())
}

unsafe fn read_bytes(
    dev: vk::VkDevice,
    fns: &DevFns,
    buf: &GpuBuf,
    len: usize,
) -> Result<Vec<u8>, String> {
    let mut mapped: *mut c_void = ptr::null_mut();
    let rc = unsafe { (fns.map_mem)(dev, buf.mem, 0, len as u64, 0, &mut mapped) };
    if rc != vk::VK_SUCCESS {
        return Err(format!("vkMapMemory(read) failed: {rc}"));
    }
    let mut out = vec![0u8; len];
    unsafe { ptr::copy_nonoverlapping(mapped.cast::<u8>(), out.as_mut_ptr(), len) };
    unsafe { (fns.unmap_mem)(dev, buf.mem) };
    Ok(out)
}

unsafe fn free_buffer(dev: vk::VkDevice, fns: &DevFns, buf: &GpuBuf) {
    unsafe { (fns.destroy_buffer)(dev, buf.buf, ptr::null()) };
    unsafe { (fns.free_mem)(dev, buf.mem, ptr::null()) };
}

fn find_fp16_tile(tiles: &[vk::VkCooperativeMatrixPropertiesKHR]) -> Option<CoopMatrixTile> {
    // Prefer canonical 16x16x16 FP16->FP32 Subgroup tile; otherwise first valid FP16->FP32 power-of-two tile.
    let pick = |t: &vk::VkCooperativeMatrixPropertiesKHR| {
        t.AType == vk::COMPONENT_TYPE_FLOAT16_KHR
            && t.BType == vk::COMPONENT_TYPE_FLOAT16_KHR
            && t.CType == vk::COMPONENT_TYPE_FLOAT32_KHR
            && t.ResultType == vk::COMPONENT_TYPE_FLOAT32_KHR
            && t.scope == vk::SCOPE_SUBGROUP_KHR
            && t.MSize.is_power_of_two()
            && t.NSize.is_power_of_two()
            && t.KSize.is_power_of_two()
            && t.MSize <= 64
            && t.NSize <= 64
            && t.KSize <= 64
    };
    let chosen = tiles
        .iter()
        .find(|t| pick(t) && t.MSize == 16 && t.NSize == 16 && t.KSize == 16)
        .or_else(|| tiles.iter().find(|t| pick(t)))?;
    Some(CoopMatrixTile {
        m: chosen.MSize,
        n: chosen.NSize,
        k: chosen.KSize,
        a_type: ComponentType::Float16,
        b_type: ComponentType::Float16,
        c_type: ComponentType::Float32,
        scope: Scope::Subgroup,
    })
}

fn run_coop_matrix_gemm(
    loader: &VulkanLoader,
    pdev: vk::VkPhysicalDevice,
    info: &DeviceInfo,
) -> String {
    if !info.caps.coop_matrix_khr {
        return "{\"status\":\"unsupported\",\"reason\":\"missing VK_KHR_cooperative_matrix closure\"}".into();
    }
    let Some(tile) = find_fp16_tile(&info.coop_tiles) else {
        return "{\"status\":\"unsupported\",\"reason\":\"no FP16->FP32 subgroup cooperative matrix tile\"}".into();
    };
    let Some(qf) = info.compute_queue_family else {
        return "{\"status\":\"unsupported\",\"reason\":\"no compute queue family\"}".into();
    };
    let req_mask = match names_to_mask(&["VK_KHR_cooperative_matrix"]) {
        Ok(m) => m,
        Err(e) => return format!("{{\"status\":\"error\",\"reason\":\"{e:?}\"}}"),
    };
    let closure = match resolve_dependency_closure(req_mask, info.avail_mask) {
        Ok(c) => c,
        Err(e) => return format!("{{\"status\":\"error\",\"reason\":\"{e:?}\"}}"),
    };
    let ext_cstrings: Vec<CString> = closure
        .names()
        .into_iter()
        .map(|s| CString::new(s).unwrap())
        .collect();
    let ext_ptrs: Vec<*const c_char> = ext_cstrings.iter().map(|s| s.as_ptr()).collect();

    let create_dev: vk::FnCreateDevice = unsafe { loader.inst_proc("vkCreateDevice").unwrap() };
    let gdpa: vk::FnGetDeviceProcAddr = unsafe { loader.inst_proc("vkGetDeviceProcAddr").unwrap() };
    let get_mp: vk::FnGetPhysicalDeviceMemoryProperties = unsafe {
        loader
            .inst_proc("vkGetPhysicalDeviceMemoryProperties")
            .unwrap()
    };
    let mut mem_props: vk::VkPhysicalDeviceMemoryProperties = unsafe { std::mem::zeroed() };
    unsafe { get_mp(pdev, &mut mem_props) };

    let mut feat_cm = vk::VkPhysicalDeviceCooperativeMatrixFeaturesKHR {
        sType: vk::STYPE_PHYSICAL_DEVICE_COOPERATIVE_MATRIX_FEATURES_KHR,
        pNext: ptr::null_mut(),
        cooperativeMatrix: vk::VK_TRUE,
        cooperativeMatrixRobustBufferAccess: 0,
    };
    let mut feat_vmm = vk::VkPhysicalDeviceVulkanMemoryModelFeatures {
        sType: vk::STYPE_PHYSICAL_DEVICE_VULKAN_MEMORY_MODEL_FEATURES,
        pNext: &mut feat_cm as *mut _ as *mut c_void,
        vulkanMemoryModel: vk::VK_TRUE,
        vulkanMemoryModelDeviceScope: 0,
        vulkanMemoryModelAvailabilityVisibilityChains: 0,
    };
    let mut feat_f16 = vk::VkPhysicalDeviceShaderFloat16Int8Features {
        sType: vk::STYPE_PHYSICAL_DEVICE_SHADER_FLOAT16_INT8_FEATURES,
        pNext: &mut feat_vmm as *mut _ as *mut c_void,
        shaderFloat16: vk::VK_TRUE,
        shaderInt8: 0,
    };
    let mut feat_16b = vk::VkPhysicalDevice16BitStorageFeatures {
        sType: vk::STYPE_PHYSICAL_DEVICE_16BIT_STORAGE_FEATURES,
        pNext: &mut feat_f16 as *mut _ as *mut c_void,
        storageBuffer16BitAccess: vk::VK_TRUE,
        uniformAndStorageBuffer16BitAccess: 0,
        storagePushConstant16: 0,
        storageInputOutput16: 0,
    };
    let prio = 1.0f32;
    let qci = vk::VkDeviceQueueCreateInfo {
        sType: vk::STYPE_DEVICE_QUEUE_CREATE_INFO,
        pNext: ptr::null(),
        flags: 0,
        queueFamilyIndex: qf,
        queueCount: 1,
        pQueuePriorities: &prio,
    };
    let dci = vk::VkDeviceCreateInfo {
        sType: vk::STYPE_DEVICE_CREATE_INFO,
        pNext: &mut feat_16b as *mut _ as *mut c_void,
        flags: 0,
        queueCreateInfoCount: 1,
        pQueueCreateInfos: &qci,
        enabledLayerCount: 0,
        ppEnabledLayerNames: ptr::null(),
        enabledExtensionCount: ext_ptrs.len() as u32,
        ppEnabledExtensionNames: ext_ptrs.as_ptr(),
        pEnabledFeatures: ptr::null(),
    };
    let mut dev: vk::VkDevice = ptr::null_mut();
    let rc = unsafe { create_dev(pdev, &dci, ptr::null(), &mut dev) };
    if rc != vk::VK_SUCCESS {
        return format!("{{\"status\":\"error\",\"reason\":\"vkCreateDevice failed: {rc}\"}}");
    }

    let result = (|| -> Result<String, String> {
        let fns = unsafe { DevFns::load(gdpa, dev)? };
        let res = run_coop_matrix_inner(dev, &fns, &mem_props, qf, tile, info.subgroup_size);
        unsafe { (fns.destroy_device)(dev, ptr::null()) };
        res
    })();
    match result {
        Ok(s) => s,
        Err(e) => format!(
            "{{\"status\":\"error\",\"reason\":\"{}\"}}",
            json_escape(&e)
        ),
    }
}

fn run_coop_matrix_inner(
    dev: vk::VkDevice,
    fns: &DevFns,
    mem_props: &vk::VkPhysicalDeviceMemoryProperties,
    qf: u32,
    tile: CoopMatrixTile,
    subgroup_size: u32,
) -> Result<String, String> {
    let sizes = compute_gemm_sizes(tile, tile.k as usize, tile.n as usize, tile.n as usize)
        .map_err(|e| format!("compute_gemm_sizes: {e:?}"))?;
    let m = tile.m as usize;
    let n = tile.n as usize;
    let k = tile.k as usize;

    let mut a_f16 = vec![0u16; m * k];
    let mut b_f16 = vec![0u16; k * n];
    let mut c_f32 = vec![0.0f32; m * n];
    for i in 0..m {
        for l in 0..k {
            a_f16[i * k + l] = f32_to_f16((((i * 3 + l) % 7) as f32) * 0.25 - 0.5);
        }
    }
    for l in 0..k {
        for j in 0..n {
            b_f16[l * n + j] = f32_to_f16((((l * 5 + j * 2) % 9) as f32) * 0.25 - 1.0);
        }
    }
    for i in 0..m {
        for j in 0..n {
            c_f32[i * n + j] = ((i + j) as f32) * 0.125;
        }
    }
    let mut d_ref = vec![0.0f32; m * n];
    cpu_gemm_f16_to_f32(tile, &a_f16, &b_f16, &c_f32, &mut d_ref)
        .map_err(|e| format!("cpu_gemm: {e:?}"))?;

    let spv = emit_coop_matrix_gemm_spirv(tile, subgroup_size);
    let buf_a = unsafe {
        alloc_buffer(
            dev,
            fns,
            mem_props,
            sizes.a_bytes as u64,
            vk::BUFFER_USAGE_STORAGE_BUFFER_BIT,
            false,
        )?
    };
    let buf_b = unsafe {
        alloc_buffer(
            dev,
            fns,
            mem_props,
            sizes.b_bytes as u64,
            vk::BUFFER_USAGE_STORAGE_BUFFER_BIT,
            false,
        )?
    };
    let buf_c = unsafe {
        alloc_buffer(
            dev,
            fns,
            mem_props,
            sizes.c_bytes as u64,
            vk::BUFFER_USAGE_STORAGE_BUFFER_BIT,
            false,
        )?
    };
    let a_bytes: Vec<u8> = a_f16.iter().flat_map(|v| v.to_le_bytes()).collect();
    let b_bytes: Vec<u8> = b_f16.iter().flat_map(|v| v.to_le_bytes()).collect();
    let c_bytes: Vec<u8> = c_f32.iter().flat_map(|v| v.to_le_bytes()).collect();
    unsafe {
        upload_bytes(dev, fns, &buf_a, &a_bytes)?;
        upload_bytes(dev, fns, &buf_b, &b_bytes)?;
        upload_bytes(dev, fns, &buf_c, &c_bytes)?;
    }

    let bindings = [
        vk::VkDescriptorSetLayoutBinding {
            binding: 0,
            descriptorType: vk::DESCRIPTOR_TYPE_STORAGE_BUFFER,
            descriptorCount: 1,
            stageFlags: vk::SHADER_STAGE_COMPUTE_BIT,
            pImmutableSamplers: ptr::null(),
        },
        vk::VkDescriptorSetLayoutBinding {
            binding: 1,
            descriptorType: vk::DESCRIPTOR_TYPE_STORAGE_BUFFER,
            descriptorCount: 1,
            stageFlags: vk::SHADER_STAGE_COMPUTE_BIT,
            pImmutableSamplers: ptr::null(),
        },
        vk::VkDescriptorSetLayoutBinding {
            binding: 2,
            descriptorType: vk::DESCRIPTOR_TYPE_STORAGE_BUFFER,
            descriptorCount: 1,
            stageFlags: vk::SHADER_STAGE_COMPUTE_BIT,
            pImmutableSamplers: ptr::null(),
        },
    ];
    let dsl_ci = vk::VkDescriptorSetLayoutCreateInfo {
        sType: vk::STYPE_DESCRIPTOR_SET_LAYOUT_CREATE_INFO,
        pNext: ptr::null(),
        flags: 0,
        bindingCount: 3,
        pBindings: bindings.as_ptr(),
    };
    let mut dsl = 0u64;
    let rc = unsafe { (fns.create_dsl)(dev, &dsl_ci, ptr::null(), &mut dsl) };
    if rc != vk::VK_SUCCESS {
        return Err(format!("vkCreateDescriptorSetLayout: {rc}"));
    }
    let pl_ci = vk::VkPipelineLayoutCreateInfo {
        sType: vk::STYPE_PIPELINE_LAYOUT_CREATE_INFO,
        pNext: ptr::null(),
        flags: 0,
        setLayoutCount: 1,
        pSetLayouts: &dsl,
        pushConstantRangeCount: 0,
        pPushConstantRanges: ptr::null(),
    };
    let mut pl = 0u64;
    let rc = unsafe { (fns.create_pl)(dev, &pl_ci, ptr::null(), &mut pl) };
    if rc != vk::VK_SUCCESS {
        return Err(format!("vkCreatePipelineLayout: {rc}"));
    }
    let sm_ci = vk::VkShaderModuleCreateInfo {
        sType: vk::STYPE_SHADER_MODULE_CREATE_INFO,
        pNext: ptr::null(),
        flags: 0,
        codeSize: spv.len() * 4,
        pCode: spv.as_ptr(),
    };
    let mut sm = 0u64;
    let rc = unsafe { (fns.create_shader)(dev, &sm_ci, ptr::null(), &mut sm) };
    if rc != vk::VK_SUCCESS {
        return Err(format!("vkCreateShaderModule: {rc}"));
    }
    let entry = CString::new("main").unwrap();
    let pipe_ci = vk::VkComputePipelineCreateInfo {
        sType: vk::STYPE_COMPUTE_PIPELINE_CREATE_INFO,
        pNext: ptr::null(),
        flags: 0,
        stage: vk::VkPipelineShaderStageCreateInfo {
            sType: vk::STYPE_PIPELINE_SHADER_STAGE_CREATE_INFO,
            pNext: ptr::null(),
            flags: 0,
            stage: vk::SHADER_STAGE_COMPUTE_BIT,
            module: sm,
            pName: entry.as_ptr(),
            pSpecializationInfo: ptr::null(),
        },
        layout: pl,
        basePipelineHandle: 0,
        basePipelineIndex: -1,
    };
    let mut pipe = 0u64;
    let rc = unsafe { (fns.create_pipe)(dev, 0, 1, &pipe_ci, ptr::null(), &mut pipe) };
    if rc != vk::VK_SUCCESS {
        return Err(format!("vkCreateComputePipelines: {rc}"));
    }
    let pool_size = vk::VkDescriptorPoolSize {
        typ: vk::DESCRIPTOR_TYPE_STORAGE_BUFFER,
        descriptorCount: 3,
    };
    let dp_ci = vk::VkDescriptorPoolCreateInfo {
        sType: vk::STYPE_DESCRIPTOR_POOL_CREATE_INFO,
        pNext: ptr::null(),
        flags: 0,
        maxSets: 1,
        poolSizeCount: 1,
        pPoolSizes: &pool_size,
    };
    let mut dpool = 0u64;
    let rc = unsafe { (fns.create_dpool)(dev, &dp_ci, ptr::null(), &mut dpool) };
    if rc != vk::VK_SUCCESS {
        return Err(format!("vkCreateDescriptorPool: {rc}"));
    }
    let ds_ai = vk::VkDescriptorSetAllocateInfo {
        sType: vk::STYPE_DESCRIPTOR_SET_ALLOCATE_INFO,
        pNext: ptr::null(),
        descriptorPool: dpool,
        descriptorSetCount: 1,
        pSetLayouts: &dsl,
    };
    let mut dset = 0u64;
    let rc = unsafe { (fns.alloc_ds)(dev, &ds_ai, &mut dset) };
    if rc != vk::VK_SUCCESS {
        return Err(format!("vkAllocateDescriptorSets: {rc}"));
    }
    let bi = [
        vk::VkDescriptorBufferInfo {
            buffer: buf_a.buf,
            offset: 0,
            range: vk::WHOLE_SIZE,
        },
        vk::VkDescriptorBufferInfo {
            buffer: buf_b.buf,
            offset: 0,
            range: vk::WHOLE_SIZE,
        },
        vk::VkDescriptorBufferInfo {
            buffer: buf_c.buf,
            offset: 0,
            range: vk::WHOLE_SIZE,
        },
    ];
    let writes = [0u32, 1, 2].map(|idx| vk::VkWriteDescriptorSet {
        sType: vk::STYPE_WRITE_DESCRIPTOR_SET,
        pNext: ptr::null(),
        dstSet: dset,
        dstBinding: idx,
        dstArrayElement: 0,
        descriptorCount: 1,
        descriptorType: vk::DESCRIPTOR_TYPE_STORAGE_BUFFER,
        pImageInfo: ptr::null(),
        pBufferInfo: &bi[idx as usize],
        pTexelBufferView: ptr::null(),
    });
    unsafe { (fns.update_ds)(dev, 3, writes.as_ptr(), 0, ptr::null()) };

    let cp_ci = vk::VkCommandPoolCreateInfo {
        sType: vk::STYPE_COMMAND_POOL_CREATE_INFO,
        pNext: ptr::null(),
        flags: 0,
        queueFamilyIndex: qf,
    };
    let mut cpool = 0u64;
    let rc = unsafe { (fns.create_cpool)(dev, &cp_ci, ptr::null(), &mut cpool) };
    if rc != vk::VK_SUCCESS {
        return Err(format!("vkCreateCommandPool: {rc}"));
    }
    let cb_ai = vk::VkCommandBufferAllocateInfo {
        sType: vk::STYPE_COMMAND_BUFFER_ALLOCATE_INFO,
        pNext: ptr::null(),
        commandPool: cpool,
        level: vk::COMMAND_BUFFER_LEVEL_PRIMARY,
        commandBufferCount: 1,
    };
    let mut cb: vk::VkCommandBuffer = ptr::null_mut();
    let rc = unsafe { (fns.alloc_cb)(dev, &cb_ai, &mut cb) };
    if rc != vk::VK_SUCCESS {
        return Err(format!("vkAllocateCommandBuffers: {rc}"));
    }
    let begin = vk::VkCommandBufferBeginInfo {
        sType: vk::STYPE_COMMAND_BUFFER_BEGIN_INFO,
        pNext: ptr::null(),
        flags: vk::COMMAND_BUFFER_USAGE_ONE_TIME_SUBMIT_BIT,
        pInheritanceInfo: ptr::null(),
    };
    let mut queue: vk::VkQueue = ptr::null_mut();
    unsafe { (fns.get_queue)(dev, qf, 0, &mut queue) };
    let fci = vk::VkFenceCreateInfo {
        sType: vk::STYPE_FENCE_CREATE_INFO,
        pNext: ptr::null(),
        flags: 0,
    };
    let mut fence = 0u64;
    unsafe { (fns.create_fence)(dev, &fci, ptr::null(), &mut fence) };

    unsafe {
        (fns.begin_cb)(cb, &begin);
        (fns.cmd_bind_pipe)(cb, vk::PIPELINE_BIND_POINT_COMPUTE, pipe);
        (fns.cmd_bind_ds)(
            cb,
            vk::PIPELINE_BIND_POINT_COMPUTE,
            pl,
            0,
            1,
            &dset,
            0,
            ptr::null(),
        );
        (fns.cmd_dispatch)(cb, 1, 1, 1);
        (fns.end_cb)(cb);
    }
    let submit = vk::VkSubmitInfo {
        sType: vk::STYPE_SUBMIT_INFO,
        pNext: ptr::null(),
        waitSemaphoreCount: 0,
        pWaitSemaphores: ptr::null(),
        pWaitDstStageMask: ptr::null(),
        commandBufferCount: 1,
        pCommandBuffers: &cb,
        signalSemaphoreCount: 0,
        pSignalSemaphores: ptr::null(),
    };
    let rc = unsafe { (fns.queue_submit)(queue, 1, &submit, fence) };
    if rc != vk::VK_SUCCESS {
        return Err(format!("vkQueueSubmit: {rc}"));
    }
    let rc = unsafe { (fns.wait_fences)(dev, 1, &fence, vk::VK_TRUE, 10_000_000_000) };
    if rc != vk::VK_SUCCESS {
        return Err(format!("vkWaitForFences: {rc}"));
    }

    let out_bytes = unsafe { read_bytes(dev, fns, &buf_c, sizes.c_bytes)? };
    let mut max_err = 0.0f32;
    let mut gpu0 = 0.0f32;
    for i in 0..(m * n) {
        let g = f32::from_le_bytes(out_bytes[i * 4..i * 4 + 4].try_into().unwrap());
        if i == 0 {
            gpu0 = g;
        }
        let err = (g - d_ref[i]).abs();
        if err > max_err {
            max_err = err;
        }
    }

    unsafe {
        (fns.destroy_fence)(dev, fence, ptr::null());
        (fns.destroy_cpool)(dev, cpool, ptr::null());
        (fns.destroy_dpool)(dev, dpool, ptr::null());
        (fns.destroy_pipe)(dev, pipe, ptr::null());
        (fns.destroy_shader)(dev, sm, ptr::null());
        (fns.destroy_pl)(dev, pl, ptr::null());
        (fns.destroy_dsl)(dev, dsl, ptr::null());
        free_buffer(dev, fns, &buf_a);
        free_buffer(dev, fns, &buf_b);
        free_buffer(dev, fns, &buf_c);
    }

    let passed = max_err <= 1e-2 && max_err.is_finite();
    Ok(format!(
        "{{\"status\":\"{}\",\"tile\":\"{}x{}x{}\",\"subgroup_size\":{},\"gpu_d0\":{gpu0:.6},\"ref_d0\":{:.6},\"max_err\":{max_err:.6}}}",
        if passed { "ok" } else { "mismatch" },
        tile.m,
        tile.n,
        tile.k,
        subgroup_size,
        d_ref[0],
    ))
}

fn run_ray_query_trace(
    loader: &VulkanLoader,
    pdev: vk::VkPhysicalDevice,
    info: &DeviceInfo,
) -> String {
    if !info.caps.ray_query_khr {
        return "{\"status\":\"unsupported\",\"reason\":\"missing VK_KHR_ray_query / AS closure\"}"
            .into();
    }
    let Some(qf) = info.compute_queue_family else {
        return "{\"status\":\"unsupported\",\"reason\":\"no compute queue family\"}".into();
    };
    let req_mask = match names_to_mask(&["VK_KHR_ray_query"]) {
        Ok(m) => m,
        Err(e) => return format!("{{\"status\":\"error\",\"reason\":\"{e:?}\"}}"),
    };
    let closure = match resolve_dependency_closure(req_mask, info.avail_mask) {
        Ok(c) => c,
        Err(e) => return format!("{{\"status\":\"error\",\"reason\":\"{e:?}\"}}"),
    };
    let ext_cstrings: Vec<CString> = closure
        .names()
        .into_iter()
        .map(|s| CString::new(s).unwrap())
        .collect();
    let ext_ptrs: Vec<*const c_char> = ext_cstrings.iter().map(|s| s.as_ptr()).collect();

    let create_dev: vk::FnCreateDevice = unsafe { loader.inst_proc("vkCreateDevice").unwrap() };
    let gdpa: vk::FnGetDeviceProcAddr = unsafe { loader.inst_proc("vkGetDeviceProcAddr").unwrap() };
    let get_mp: vk::FnGetPhysicalDeviceMemoryProperties = unsafe {
        loader
            .inst_proc("vkGetPhysicalDeviceMemoryProperties")
            .unwrap()
    };
    let mut mem_props: vk::VkPhysicalDeviceMemoryProperties = unsafe { std::mem::zeroed() };
    unsafe { get_mp(pdev, &mut mem_props) };

    let mut feat_rq = vk::VkPhysicalDeviceRayQueryFeaturesKHR {
        sType: vk::STYPE_PHYSICAL_DEVICE_RAY_QUERY_FEATURES_KHR,
        pNext: ptr::null_mut(),
        rayQuery: vk::VK_TRUE,
    };
    let mut feat_as = vk::VkPhysicalDeviceAccelerationStructureFeaturesKHR {
        sType: vk::STYPE_PHYSICAL_DEVICE_ACCELERATION_STRUCTURE_FEATURES_KHR,
        pNext: &mut feat_rq as *mut _ as *mut c_void,
        accelerationStructure: vk::VK_TRUE,
        accelerationStructureCaptureReplay: 0,
        accelerationStructureIndirectBuild: 0,
        accelerationStructureHostCommands: 0,
        descriptorBindingAccelerationStructureUpdateAfterBind: 0,
    };
    let mut feat_bda = vk::VkPhysicalDeviceBufferDeviceAddressFeatures {
        sType: vk::STYPE_PHYSICAL_DEVICE_BUFFER_DEVICE_ADDRESS_FEATURES,
        pNext: &mut feat_as as *mut _ as *mut c_void,
        bufferDeviceAddress: vk::VK_TRUE,
        bufferDeviceAddressCaptureReplay: 0,
        bufferDeviceAddressMultiDevice: 0,
    };
    let prio = 1.0f32;
    let qci = vk::VkDeviceQueueCreateInfo {
        sType: vk::STYPE_DEVICE_QUEUE_CREATE_INFO,
        pNext: ptr::null(),
        flags: 0,
        queueFamilyIndex: qf,
        queueCount: 1,
        pQueuePriorities: &prio,
    };
    let dci = vk::VkDeviceCreateInfo {
        sType: vk::STYPE_DEVICE_CREATE_INFO,
        pNext: &mut feat_bda as *mut _ as *mut c_void,
        flags: 0,
        queueCreateInfoCount: 1,
        pQueueCreateInfos: &qci,
        enabledLayerCount: 0,
        ppEnabledLayerNames: ptr::null(),
        enabledExtensionCount: ext_ptrs.len() as u32,
        ppEnabledExtensionNames: ext_ptrs.as_ptr(),
        pEnabledFeatures: ptr::null(),
    };
    let mut dev: vk::VkDevice = ptr::null_mut();
    let rc = unsafe { create_dev(pdev, &dci, ptr::null(), &mut dev) };
    if rc != vk::VK_SUCCESS {
        return format!("{{\"status\":\"error\",\"reason\":\"vkCreateDevice failed: {rc}\"}}");
    }

    let scratch_align = info.min_as_scratch_align.max(1) as u64;
    let result = (|| -> Result<String, String> {
        let fns = unsafe { DevFns::load(gdpa, dev)? };
        let res = run_ray_query_inner(dev, &fns, &mem_props, qf, scratch_align);
        unsafe { (fns.destroy_device)(dev, ptr::null()) };
        res
    })();
    match result {
        Ok(s) => s,
        Err(e) => format!(
            "{{\"status\":\"error\",\"reason\":\"{}\"}}",
            json_escape(&e)
        ),
    }
}

fn run_ray_query_inner(
    dev: vk::VkDevice,
    fns: &DevFns,
    mem_props: &vk::VkPhysicalDeviceMemoryProperties,
    qf: u32,
    scratch_align: u64,
) -> Result<String, String> {
    let get_buf_addr = fns.get_buf_addr.ok_or("vkGetBufferDeviceAddress missing")?;
    let as_build_sizes = fns
        .as_build_sizes
        .ok_or("vkGetAccelerationStructureBuildSizesKHR missing")?;
    let create_as = fns
        .create_as
        .ok_or("vkCreateAccelerationStructureKHR missing")?;
    let destroy_as = fns
        .destroy_as
        .ok_or("vkDestroyAccelerationStructureKHR missing")?;
    let cmd_build_as = fns
        .cmd_build_as
        .ok_or("vkCmdBuildAccelerationStructuresKHR missing")?;
    let get_as_addr = fns
        .get_as_addr
        .ok_or("vkGetAccelerationStructureDeviceAddressKHR missing")?;

    let tri = TriangleGeometry {
        v0: [-1.0, -1.0, -5.0],
        v1: [1.0, -1.0, -5.0],
        v2: [0.0, 1.0, -5.0],
    };
    let hit_ray = RayDesc {
        origin: [0.0, 0.0, 0.0],
        direction: [0.0, 0.0, -1.0],
        tmin: 0.01,
        tmax: 100.0,
    };
    let miss_ray = RayDesc {
        origin: [10.0, 10.0, 0.0],
        direction: [0.0, 0.0, -1.0],
        tmin: 0.01,
        tmax: 100.0,
    };
    let ref_hit = cpu_intersect_triangle(&hit_ray, &tri)
        .map_err(|e| format!("cpu_intersect_triangle: {e:?}"))?
        .ok_or("reference hit ray unexpectedly missed")?;
    let ref_miss = cpu_intersect_triangle(&miss_ray, &tri)
        .map_err(|e| format!("cpu_intersect_triangle: {e:?}"))?;
    if ref_miss.is_some() {
        return Err("reference miss ray unexpectedly hit".into());
    }

    let verts: [f32; 9] = [
        tri.v0[0], tri.v0[1], tri.v0[2], tri.v1[0], tri.v1[1], tri.v1[2], tri.v2[0], tri.v2[1],
        tri.v2[2],
    ];
    let vbuf = unsafe {
        alloc_buffer(
            dev,
            fns,
            mem_props,
            36,
            vk::BUFFER_USAGE_AS_BUILD_INPUT_READ_ONLY_BIT_KHR
                | vk::BUFFER_USAGE_SHADER_DEVICE_ADDRESS_BIT,
            true,
        )?
    };
    let vbytes: Vec<u8> = verts.iter().flat_map(|f| f.to_le_bytes()).collect();
    unsafe { upload_bytes(dev, fns, &vbuf, &vbytes)? };
    let vaddr = unsafe {
        get_buf_addr(
            dev,
            &vk::VkBufferDeviceAddressInfo {
                sType: vk::STYPE_BUFFER_DEVICE_ADDRESS_INFO,
                pNext: ptr::null(),
                buffer: vbuf.buf,
            },
        )
    };

    // BLAS sizing & creation.
    let blas_geom = vk::VkAccelerationStructureGeometryKHR {
        sType: vk::STYPE_ACCELERATION_STRUCTURE_GEOMETRY_KHR,
        pNext: ptr::null(),
        geometryType: vk::GEOMETRY_TYPE_TRIANGLES_KHR,
        geometry: vk::VkAccelerationStructureGeometryDataKHR {
            triangles: std::mem::ManuallyDrop::new(
                vk::VkAccelerationStructureGeometryTrianglesDataKHR {
                    sType: vk::STYPE_ACCELERATION_STRUCTURE_GEOMETRY_TRIANGLES_DATA_KHR,
                    pNext: ptr::null(),
                    vertexFormat: vk::FORMAT_R32G32B32_SFLOAT,
                    vertexData: vaddr,
                    vertexStride: 12,
                    maxVertex: 2,
                    indexType: vk::INDEX_TYPE_NONE_KHR,
                    indexData: 0,
                    transformData: 0,
                },
            ),
        },
        flags: vk::GEOMETRY_OPAQUE_BIT_KHR,
    };
    let mut blas_info = vk::VkAccelerationStructureBuildGeometryInfoKHR {
        sType: vk::STYPE_ACCELERATION_STRUCTURE_BUILD_GEOMETRY_INFO_KHR,
        pNext: ptr::null(),
        typ: vk::AS_TYPE_BOTTOM_LEVEL_KHR,
        flags: vk::BUILD_AS_PREFER_FAST_TRACE_BIT_KHR,
        mode: vk::BUILD_AS_MODE_BUILD_KHR,
        srcAccelerationStructure: 0,
        dstAccelerationStructure: 0,
        geometryCount: 1,
        pGeometries: &blas_geom,
        ppGeometries: ptr::null(),
        scratchData: 0,
    };
    let mut blas_sizes = vk::VkAccelerationStructureBuildSizesInfoKHR {
        sType: vk::STYPE_ACCELERATION_STRUCTURE_BUILD_SIZES_INFO_KHR,
        pNext: ptr::null_mut(),
        accelerationStructureSize: 0,
        updateScratchSize: 0,
        buildScratchSize: 0,
    };
    let prim_count = 1u32;
    unsafe {
        as_build_sizes(
            dev,
            vk::AS_BUILD_TYPE_DEVICE_KHR,
            &blas_info,
            &prim_count,
            &mut blas_sizes,
        );
    };
    let blas_aligned = compute_as_sizes(
        blas_sizes.accelerationStructureSize,
        blas_sizes.buildScratchSize,
        scratch_align,
    )
    .map_err(|e| format!("compute_as_sizes(blas): {e:?}"))?;
    let blas_buf = unsafe {
        alloc_buffer(
            dev,
            fns,
            mem_props,
            blas_aligned.as_bytes,
            vk::BUFFER_USAGE_AS_STORAGE_BIT_KHR | vk::BUFFER_USAGE_SHADER_DEVICE_ADDRESS_BIT,
            true,
        )?
    };
    let blas_scratch = unsafe {
        alloc_buffer(
            dev,
            fns,
            mem_props,
            blas_aligned.scratch_bytes,
            vk::BUFFER_USAGE_STORAGE_BUFFER_BIT | vk::BUFFER_USAGE_SHADER_DEVICE_ADDRESS_BIT,
            true,
        )?
    };
    let mut blas = 0u64;
    let rc = unsafe {
        create_as(
            dev,
            &vk::VkAccelerationStructureCreateInfoKHR {
                sType: vk::STYPE_ACCELERATION_STRUCTURE_CREATE_INFO_KHR,
                pNext: ptr::null(),
                createFlags: 0,
                buffer: blas_buf.buf,
                offset: 0,
                size: blas_aligned.as_bytes,
                typ: vk::AS_TYPE_BOTTOM_LEVEL_KHR,
                deviceAddress: 0,
            },
            ptr::null(),
            &mut blas,
        )
    };
    if rc != vk::VK_SUCCESS {
        return Err(format!("vkCreateAccelerationStructureKHR(BLAS): {rc}"));
    }
    let blas_addr = unsafe {
        get_as_addr(
            dev,
            &vk::VkAccelerationStructureDeviceAddressInfoKHR {
                sType: vk::STYPE_ACCELERATION_STRUCTURE_DEVICE_ADDRESS_INFO_KHR,
                pNext: ptr::null(),
                accelerationStructure: blas,
            },
        )
    };
    let blas_scratch_addr = unsafe {
        get_buf_addr(
            dev,
            &vk::VkBufferDeviceAddressInfo {
                sType: vk::STYPE_BUFFER_DEVICE_ADDRESS_INFO,
                pNext: ptr::null(),
                buffer: blas_scratch.buf,
            },
        )
    };
    blas_info.dstAccelerationStructure = blas;
    blas_info.scratchData = blas_scratch_addr;

    // TLAS instance & creation.
    let inst = vk::VkAccelerationStructureInstanceKHR {
        transform: [
            [1.0, 0.0, 0.0, 0.0],
            [0.0, 1.0, 0.0, 0.0],
            [0.0, 0.0, 1.0, 0.0],
        ],
        instance_custom_index_and_mask: 0xFFu32 << 24,
        sbt_offset_and_flags: 0x1u32 << 24, // TRIANGLE_FACING_CULL_DISABLE
        acceleration_structure_reference: blas_addr,
    };
    let inst_buf = unsafe {
        alloc_buffer(
            dev,
            fns,
            mem_props,
            std::mem::size_of::<vk::VkAccelerationStructureInstanceKHR>() as u64,
            vk::BUFFER_USAGE_AS_BUILD_INPUT_READ_ONLY_BIT_KHR
                | vk::BUFFER_USAGE_SHADER_DEVICE_ADDRESS_BIT,
            true,
        )?
    };
    let inst_bytes = unsafe {
        std::slice::from_raw_parts(
            (&inst as *const vk::VkAccelerationStructureInstanceKHR).cast::<u8>(),
            std::mem::size_of::<vk::VkAccelerationStructureInstanceKHR>(),
        )
    };
    unsafe { upload_bytes(dev, fns, &inst_buf, inst_bytes)? };
    let inst_addr = unsafe {
        get_buf_addr(
            dev,
            &vk::VkBufferDeviceAddressInfo {
                sType: vk::STYPE_BUFFER_DEVICE_ADDRESS_INFO,
                pNext: ptr::null(),
                buffer: inst_buf.buf,
            },
        )
    };

    let tlas_geom = vk::VkAccelerationStructureGeometryKHR {
        sType: vk::STYPE_ACCELERATION_STRUCTURE_GEOMETRY_KHR,
        pNext: ptr::null(),
        geometryType: vk::GEOMETRY_TYPE_INSTANCES_KHR,
        geometry: vk::VkAccelerationStructureGeometryDataKHR {
            instances: std::mem::ManuallyDrop::new(
                vk::VkAccelerationStructureGeometryInstancesDataKHR {
                    sType: vk::STYPE_ACCELERATION_STRUCTURE_GEOMETRY_INSTANCES_DATA_KHR,
                    pNext: ptr::null(),
                    arrayOfPointers: 0,
                    data: inst_addr,
                },
            ),
        },
        flags: vk::GEOMETRY_OPAQUE_BIT_KHR,
    };
    let mut tlas_info = vk::VkAccelerationStructureBuildGeometryInfoKHR {
        sType: vk::STYPE_ACCELERATION_STRUCTURE_BUILD_GEOMETRY_INFO_KHR,
        pNext: ptr::null(),
        typ: vk::AS_TYPE_TOP_LEVEL_KHR,
        flags: vk::BUILD_AS_PREFER_FAST_TRACE_BIT_KHR,
        mode: vk::BUILD_AS_MODE_BUILD_KHR,
        srcAccelerationStructure: 0,
        dstAccelerationStructure: 0,
        geometryCount: 1,
        pGeometries: &tlas_geom,
        ppGeometries: ptr::null(),
        scratchData: 0,
    };
    let mut tlas_sizes = vk::VkAccelerationStructureBuildSizesInfoKHR {
        sType: vk::STYPE_ACCELERATION_STRUCTURE_BUILD_SIZES_INFO_KHR,
        pNext: ptr::null_mut(),
        accelerationStructureSize: 0,
        updateScratchSize: 0,
        buildScratchSize: 0,
    };
    unsafe {
        as_build_sizes(
            dev,
            vk::AS_BUILD_TYPE_DEVICE_KHR,
            &tlas_info,
            &prim_count,
            &mut tlas_sizes,
        );
    };
    let tlas_aligned = compute_as_sizes(
        tlas_sizes.accelerationStructureSize,
        tlas_sizes.buildScratchSize,
        scratch_align,
    )
    .map_err(|e| format!("compute_as_sizes(tlas): {e:?}"))?;
    let tlas_buf = unsafe {
        alloc_buffer(
            dev,
            fns,
            mem_props,
            tlas_aligned.as_bytes,
            vk::BUFFER_USAGE_AS_STORAGE_BIT_KHR | vk::BUFFER_USAGE_SHADER_DEVICE_ADDRESS_BIT,
            true,
        )?
    };
    let tlas_scratch = unsafe {
        alloc_buffer(
            dev,
            fns,
            mem_props,
            tlas_aligned.scratch_bytes,
            vk::BUFFER_USAGE_STORAGE_BUFFER_BIT | vk::BUFFER_USAGE_SHADER_DEVICE_ADDRESS_BIT,
            true,
        )?
    };
    let mut tlas = 0u64;
    let rc = unsafe {
        create_as(
            dev,
            &vk::VkAccelerationStructureCreateInfoKHR {
                sType: vk::STYPE_ACCELERATION_STRUCTURE_CREATE_INFO_KHR,
                pNext: ptr::null(),
                createFlags: 0,
                buffer: tlas_buf.buf,
                offset: 0,
                size: tlas_aligned.as_bytes,
                typ: vk::AS_TYPE_TOP_LEVEL_KHR,
                deviceAddress: 0,
            },
            ptr::null(),
            &mut tlas,
        )
    };
    if rc != vk::VK_SUCCESS {
        return Err(format!("vkCreateAccelerationStructureKHR(TLAS): {rc}"));
    }
    let tlas_scratch_addr = unsafe {
        get_buf_addr(
            dev,
            &vk::VkBufferDeviceAddressInfo {
                sType: vk::STYPE_BUFFER_DEVICE_ADDRESS_INFO,
                pNext: ptr::null(),
                buffer: tlas_scratch.buf,
            },
        )
    };
    tlas_info.dstAccelerationStructure = tlas;
    tlas_info.scratchData = tlas_scratch_addr;

    // Ray input (2 rays * 32B) and hit output (2 hits * 8B).
    let rays_f32: [f32; 16] = [
        hit_ray.origin[0],
        hit_ray.origin[1],
        hit_ray.origin[2],
        hit_ray.tmin,
        hit_ray.direction[0],
        hit_ray.direction[1],
        hit_ray.direction[2],
        hit_ray.tmax,
        miss_ray.origin[0],
        miss_ray.origin[1],
        miss_ray.origin[2],
        miss_ray.tmin,
        miss_ray.direction[0],
        miss_ray.direction[1],
        miss_ray.direction[2],
        miss_ray.tmax,
    ];
    let ray_buf = unsafe {
        alloc_buffer(
            dev,
            fns,
            mem_props,
            64,
            vk::BUFFER_USAGE_STORAGE_BUFFER_BIT,
            false,
        )?
    };
    let hit_buf = unsafe {
        alloc_buffer(
            dev,
            fns,
            mem_props,
            16,
            vk::BUFFER_USAGE_STORAGE_BUFFER_BIT,
            false,
        )?
    };
    let rbytes: Vec<u8> = rays_f32.iter().flat_map(|f| f.to_le_bytes()).collect();
    unsafe {
        upload_bytes(dev, fns, &ray_buf, &rbytes)?;
        upload_bytes(dev, fns, &hit_buf, &[0u8; 16])?;
    }

    let bindings = [
        vk::VkDescriptorSetLayoutBinding {
            binding: 0,
            descriptorType: vk::DESCRIPTOR_TYPE_ACCELERATION_STRUCTURE_KHR,
            descriptorCount: 1,
            stageFlags: vk::SHADER_STAGE_COMPUTE_BIT,
            pImmutableSamplers: ptr::null(),
        },
        vk::VkDescriptorSetLayoutBinding {
            binding: 1,
            descriptorType: vk::DESCRIPTOR_TYPE_STORAGE_BUFFER,
            descriptorCount: 1,
            stageFlags: vk::SHADER_STAGE_COMPUTE_BIT,
            pImmutableSamplers: ptr::null(),
        },
        vk::VkDescriptorSetLayoutBinding {
            binding: 2,
            descriptorType: vk::DESCRIPTOR_TYPE_STORAGE_BUFFER,
            descriptorCount: 1,
            stageFlags: vk::SHADER_STAGE_COMPUTE_BIT,
            pImmutableSamplers: ptr::null(),
        },
    ];
    let mut dsl = 0u64;
    let rc = unsafe {
        (fns.create_dsl)(
            dev,
            &vk::VkDescriptorSetLayoutCreateInfo {
                sType: vk::STYPE_DESCRIPTOR_SET_LAYOUT_CREATE_INFO,
                pNext: ptr::null(),
                flags: 0,
                bindingCount: 3,
                pBindings: bindings.as_ptr(),
            },
            ptr::null(),
            &mut dsl,
        )
    };
    if rc != vk::VK_SUCCESS {
        return Err(format!("vkCreateDescriptorSetLayout: {rc}"));
    }
    let mut pl = 0u64;
    let rc = unsafe {
        (fns.create_pl)(
            dev,
            &vk::VkPipelineLayoutCreateInfo {
                sType: vk::STYPE_PIPELINE_LAYOUT_CREATE_INFO,
                pNext: ptr::null(),
                flags: 0,
                setLayoutCount: 1,
                pSetLayouts: &dsl,
                pushConstantRangeCount: 0,
                pPushConstantRanges: ptr::null(),
            },
            ptr::null(),
            &mut pl,
        )
    };
    if rc != vk::VK_SUCCESS {
        return Err(format!("vkCreatePipelineLayout: {rc}"));
    }
    let spv = emit_ray_query_spirv();
    let mut sm = 0u64;
    let rc = unsafe {
        (fns.create_shader)(
            dev,
            &vk::VkShaderModuleCreateInfo {
                sType: vk::STYPE_SHADER_MODULE_CREATE_INFO,
                pNext: ptr::null(),
                flags: 0,
                codeSize: spv.len() * 4,
                pCode: spv.as_ptr(),
            },
            ptr::null(),
            &mut sm,
        )
    };
    if rc != vk::VK_SUCCESS {
        return Err(format!("vkCreateShaderModule(rq): {rc}"));
    }
    let entry = CString::new("main").unwrap();
    let mut pipe = 0u64;
    let rc = unsafe {
        (fns.create_pipe)(
            dev,
            0,
            1,
            &vk::VkComputePipelineCreateInfo {
                sType: vk::STYPE_COMPUTE_PIPELINE_CREATE_INFO,
                pNext: ptr::null(),
                flags: 0,
                stage: vk::VkPipelineShaderStageCreateInfo {
                    sType: vk::STYPE_PIPELINE_SHADER_STAGE_CREATE_INFO,
                    pNext: ptr::null(),
                    flags: 0,
                    stage: vk::SHADER_STAGE_COMPUTE_BIT,
                    module: sm,
                    pName: entry.as_ptr(),
                    pSpecializationInfo: ptr::null(),
                },
                layout: pl,
                basePipelineHandle: 0,
                basePipelineIndex: -1,
            },
            ptr::null(),
            &mut pipe,
        )
    };
    if rc != vk::VK_SUCCESS {
        return Err(format!("vkCreateComputePipelines(rq): {rc}"));
    }
    let pool_sizes = [
        vk::VkDescriptorPoolSize {
            typ: vk::DESCRIPTOR_TYPE_ACCELERATION_STRUCTURE_KHR,
            descriptorCount: 1,
        },
        vk::VkDescriptorPoolSize {
            typ: vk::DESCRIPTOR_TYPE_STORAGE_BUFFER,
            descriptorCount: 2,
        },
    ];
    let mut dpool = 0u64;
    let rc = unsafe {
        (fns.create_dpool)(
            dev,
            &vk::VkDescriptorPoolCreateInfo {
                sType: vk::STYPE_DESCRIPTOR_POOL_CREATE_INFO,
                pNext: ptr::null(),
                flags: 0,
                maxSets: 1,
                poolSizeCount: 2,
                pPoolSizes: pool_sizes.as_ptr(),
            },
            ptr::null(),
            &mut dpool,
        )
    };
    if rc != vk::VK_SUCCESS {
        return Err(format!("vkCreateDescriptorPool(rq): {rc}"));
    }
    let mut dset = 0u64;
    let rc = unsafe {
        (fns.alloc_ds)(
            dev,
            &vk::VkDescriptorSetAllocateInfo {
                sType: vk::STYPE_DESCRIPTOR_SET_ALLOCATE_INFO,
                pNext: ptr::null(),
                descriptorPool: dpool,
                descriptorSetCount: 1,
                pSetLayouts: &dsl,
            },
            &mut dset,
        )
    };
    if rc != vk::VK_SUCCESS {
        return Err(format!("vkAllocateDescriptorSets(rq): {rc}"));
    }
    let write_as = vk::VkWriteDescriptorSetAccelerationStructureKHR {
        sType: vk::STYPE_WRITE_DESCRIPTOR_SET_ACCELERATION_STRUCTURE_KHR,
        pNext: ptr::null(),
        accelerationStructureCount: 1,
        pAccelerationStructures: &tlas,
    };
    let bi_ray = vk::VkDescriptorBufferInfo {
        buffer: ray_buf.buf,
        offset: 0,
        range: vk::WHOLE_SIZE,
    };
    let bi_hit = vk::VkDescriptorBufferInfo {
        buffer: hit_buf.buf,
        offset: 0,
        range: vk::WHOLE_SIZE,
    };
    let writes = [
        vk::VkWriteDescriptorSet {
            sType: vk::STYPE_WRITE_DESCRIPTOR_SET,
            pNext: &write_as as *const _ as *const c_void,
            dstSet: dset,
            dstBinding: 0,
            dstArrayElement: 0,
            descriptorCount: 1,
            descriptorType: vk::DESCRIPTOR_TYPE_ACCELERATION_STRUCTURE_KHR,
            pImageInfo: ptr::null(),
            pBufferInfo: ptr::null(),
            pTexelBufferView: ptr::null(),
        },
        vk::VkWriteDescriptorSet {
            sType: vk::STYPE_WRITE_DESCRIPTOR_SET,
            pNext: ptr::null(),
            dstSet: dset,
            dstBinding: 1,
            dstArrayElement: 0,
            descriptorCount: 1,
            descriptorType: vk::DESCRIPTOR_TYPE_STORAGE_BUFFER,
            pImageInfo: ptr::null(),
            pBufferInfo: &bi_ray,
            pTexelBufferView: ptr::null(),
        },
        vk::VkWriteDescriptorSet {
            sType: vk::STYPE_WRITE_DESCRIPTOR_SET,
            pNext: ptr::null(),
            dstSet: dset,
            dstBinding: 2,
            dstArrayElement: 0,
            descriptorCount: 1,
            descriptorType: vk::DESCRIPTOR_TYPE_STORAGE_BUFFER,
            pImageInfo: ptr::null(),
            pBufferInfo: &bi_hit,
            pTexelBufferView: ptr::null(),
        },
    ];
    unsafe { (fns.update_ds)(dev, 3, writes.as_ptr(), 0, ptr::null()) };

    let mut cpool = 0u64;
    unsafe {
        (fns.create_cpool)(
            dev,
            &vk::VkCommandPoolCreateInfo {
                sType: vk::STYPE_COMMAND_POOL_CREATE_INFO,
                pNext: ptr::null(),
                flags: 0,
                queueFamilyIndex: qf,
            },
            ptr::null(),
            &mut cpool,
        )
    };
    let mut cb: vk::VkCommandBuffer = ptr::null_mut();
    unsafe {
        (fns.alloc_cb)(
            dev,
            &vk::VkCommandBufferAllocateInfo {
                sType: vk::STYPE_COMMAND_BUFFER_ALLOCATE_INFO,
                pNext: ptr::null(),
                commandPool: cpool,
                level: vk::COMMAND_BUFFER_LEVEL_PRIMARY,
                commandBufferCount: 1,
            },
            &mut cb,
        )
    };
    let range = vk::VkAccelerationStructureBuildRangeInfoKHR {
        primitiveCount: 1,
        primitiveOffset: 0,
        firstVertex: 0,
        transformOffset: 0,
    };
    let range_ptr: *const vk::VkAccelerationStructureBuildRangeInfoKHR = &range;
    let as_to_as_barrier = vk::VkMemoryBarrier {
        sType: vk::STYPE_MEMORY_BARRIER,
        pNext: ptr::null(),
        srcAccessMask: vk::ACCESS_AS_WRITE_BIT_KHR,
        dstAccessMask: vk::ACCESS_AS_READ_BIT_KHR | vk::ACCESS_AS_WRITE_BIT_KHR,
    };
    let as_to_cs_barrier = vk::VkMemoryBarrier {
        sType: vk::STYPE_MEMORY_BARRIER,
        pNext: ptr::null(),
        srcAccessMask: vk::ACCESS_AS_WRITE_BIT_KHR,
        dstAccessMask: vk::ACCESS_AS_READ_BIT_KHR | vk::ACCESS_SHADER_READ_BIT,
    };

    unsafe {
        (fns.begin_cb)(
            cb,
            &vk::VkCommandBufferBeginInfo {
                sType: vk::STYPE_COMMAND_BUFFER_BEGIN_INFO,
                pNext: ptr::null(),
                flags: vk::COMMAND_BUFFER_USAGE_ONE_TIME_SUBMIT_BIT,
                pInheritanceInfo: ptr::null(),
            },
        );
        cmd_build_as(cb, 1, &blas_info, &range_ptr);
        (fns.cmd_barrier)(
            cb,
            vk::PIPELINE_STAGE_AS_BUILD_BIT_KHR,
            vk::PIPELINE_STAGE_AS_BUILD_BIT_KHR,
            0,
            1,
            &as_to_as_barrier,
            0,
            ptr::null(),
            0,
            ptr::null(),
        );
        cmd_build_as(cb, 1, &tlas_info, &range_ptr);
        (fns.cmd_barrier)(
            cb,
            vk::PIPELINE_STAGE_AS_BUILD_BIT_KHR,
            vk::PIPELINE_STAGE_COMPUTE_SHADER_BIT,
            0,
            1,
            &as_to_cs_barrier,
            0,
            ptr::null(),
            0,
            ptr::null(),
        );
        (fns.cmd_bind_pipe)(cb, vk::PIPELINE_BIND_POINT_COMPUTE, pipe);
        (fns.cmd_bind_ds)(
            cb,
            vk::PIPELINE_BIND_POINT_COMPUTE,
            pl,
            0,
            1,
            &dset,
            0,
            ptr::null(),
        );
        (fns.cmd_dispatch)(cb, 2, 1, 1);
        (fns.end_cb)(cb);
    }
    let mut queue: vk::VkQueue = ptr::null_mut();
    unsafe { (fns.get_queue)(dev, qf, 0, &mut queue) };
    let mut fence = 0u64;
    unsafe {
        (fns.create_fence)(
            dev,
            &vk::VkFenceCreateInfo {
                sType: vk::STYPE_FENCE_CREATE_INFO,
                pNext: ptr::null(),
                flags: 0,
            },
            ptr::null(),
            &mut fence,
        )
    };
    let rc = unsafe {
        (fns.queue_submit)(
            queue,
            1,
            &vk::VkSubmitInfo {
                sType: vk::STYPE_SUBMIT_INFO,
                pNext: ptr::null(),
                waitSemaphoreCount: 0,
                pWaitSemaphores: ptr::null(),
                pWaitDstStageMask: ptr::null(),
                commandBufferCount: 1,
                pCommandBuffers: &cb,
                signalSemaphoreCount: 0,
                pSignalSemaphores: ptr::null(),
            },
            fence,
        )
    };
    if rc != vk::VK_SUCCESS {
        return Err(format!("vkQueueSubmit(rq): {rc}"));
    }
    let rc = unsafe { (fns.wait_fences)(dev, 1, &fence, vk::VK_TRUE, 10_000_000_000) };
    if rc != vk::VK_SUCCESS {
        return Err(format!("vkWaitForFences(rq): {rc}"));
    }

    let out = unsafe { read_bytes(dev, fns, &hit_buf, 16)? };
    let hit0_type = u32::from_le_bytes(out[0..4].try_into().unwrap());
    let hit0_t = f32::from_le_bytes(out[4..8].try_into().unwrap());
    let hit1_type = u32::from_le_bytes(out[8..12].try_into().unwrap());
    let hit1_t = f32::from_le_bytes(out[12..16].try_into().unwrap());

    unsafe {
        (fns.destroy_fence)(dev, fence, ptr::null());
        (fns.destroy_cpool)(dev, cpool, ptr::null());
        (fns.destroy_dpool)(dev, dpool, ptr::null());
        (fns.destroy_pipe)(dev, pipe, ptr::null());
        (fns.destroy_shader)(dev, sm, ptr::null());
        (fns.destroy_pl)(dev, pl, ptr::null());
        (fns.destroy_dsl)(dev, dsl, ptr::null());
        destroy_as(dev, tlas, ptr::null());
        destroy_as(dev, blas, ptr::null());
        free_buffer(dev, fns, &hit_buf);
        free_buffer(dev, fns, &ray_buf);
        free_buffer(dev, fns, &tlas_scratch);
        free_buffer(dev, fns, &tlas_buf);
        free_buffer(dev, fns, &inst_buf);
        free_buffer(dev, fns, &blas_scratch);
        free_buffer(dev, fns, &blas_buf);
        free_buffer(dev, fns, &vbuf);
    }

    let t_err = (hit0_t - ref_hit).abs();
    let passed = hit0_type == 1 && t_err < 1e-3 && hit1_type == 0;
    Ok(format!(
        "{{\"status\":\"{}\",\"hit0_type\":{hit0_type},\"hit0_t\":{hit0_t:.6},\"ref_t\":{ref_hit:.6},\"t_err\":{t_err:.6},\"hit1_type\":{hit1_type},\"hit1_t\":{hit1_t:.6}}}",
        if passed { "ok" } else { "mismatch" }
    ))
}

fn format_device_json(info: &DeviceInfo, extra: Option<(&str, &str)>) -> String {
    let ext_names: Vec<String> = ALL_EXTENSIONS
        .iter()
        .enumerate()
        .filter(|(idx, _)| (info.avail_mask & (1u64 << idx)) != 0)
        .map(|(_, spec)| format!("\"{}\"", spec.name))
        .collect();
    let tiles: Vec<String> = info
        .coop_tiles
        .iter()
        .map(|t| {
            format!(
                "{{\"m\":{},\"n\":{},\"k\":{},\"a\":\"{}\",\"b\":\"{}\",\"c\":\"{}\",\"res\":\"{}\",\"scope\":{}}}",
                t.MSize,
                t.NSize,
                t.KSize,
                component_type_str(t.AType),
                component_type_str(t.BType),
                component_type_str(t.CType),
                component_type_str(t.ResultType),
                t.scope
            )
        })
        .collect();
    let api_maj = info.api_version >> 22;
    let api_min = (info.api_version >> 12) & 0x3FF;
    let api_pat = info.api_version & 0xFFF;
    let mut s = format!(
        "{{\"name\":\"{}\",\"driver_name\":\"{}\",\"driver_info\":\"{}\",\"vendor_id\":\"0x{:04x}\",\"device_id\":\"0x{:04x}\",\"device_type\":\"{}\",\"api_version\":\"{api_maj}.{api_min}.{api_pat}\",\"driver_version_raw\":{},\"subgroup_size\":{},\"min_as_scratch_align\":{},\"supported_ext_count\":{},\"supported_extensions\":[{}],\"capabilities\":{{\"coop_matrix_khr\":{},\"nvidia_coop_matrix_v2\":{},\"low_precision_ml\":{},\"ray_query_khr\":{},\"rt_pipeline_khr\":{},\"nvidia_ser\":{},\"mesh_shaders\":{},\"opacity_micromap\":{},\"intel_xmx_companion\":{},\"amd_wmma_companion\":{}}},\"coop_matrix_tiles\":[{}]",
        json_escape(&info.name),
        json_escape(&info.driver_name),
        json_escape(&info.driver_info),
        info.vendor_id,
        info.device_id,
        device_type_str(info.device_type),
        info.driver_version,
        info.subgroup_size,
        info.min_as_scratch_align,
        ext_names.len(),
        ext_names.join(","),
        info.caps.coop_matrix_khr,
        info.caps.nvidia_coop_matrix_v2,
        info.caps.low_precision_ml,
        info.caps.ray_query_khr,
        info.caps.rt_pipeline_khr,
        info.caps.nvidia_ser,
        info.caps.mesh_shaders,
        info.caps.opacity_micromap,
        info.caps.intel_xmx_companion,
        info.caps.amd_wmma_companion,
        tiles.join(",")
    );
    if let Some((cm, rq)) = extra {
        s.push_str(&format!(
            ",\"coop_matrix_gemm\":{cm},\"ray_query_trace\":{rq}"
        ));
    }
    s.push('}');
    s
}

fn dump_spv(dir: &str) -> Result<(), String> {
    let out = Path::new(dir);
    fs::create_dir_all(out).map_err(|e| format!("create_dir_all: {e}"))?;
    let cm = emit_coop_matrix_gemm_spirv(CoopMatrixTile::NV_FP16_16X16X16, 32);
    let cm_bytes: Vec<u8> = cm.iter().flat_map(|w| w.to_le_bytes()).collect();
    fs::write(out.join("coop_matrix_gemm.spv"), &cm_bytes).map_err(|e| format!("write cm: {e}"))?;
    let rq = emit_ray_query_spirv();
    let rq_bytes: Vec<u8> = rq.iter().flat_map(|w| w.to_le_bytes()).collect();
    fs::write(out.join("ray_query_trace.spv"), &rq_bytes).map_err(|e| format!("write rq: {e}"))?;
    println!(
        "{{\"coop_matrix_gemm_bytes\":{},\"ray_query_trace_bytes\":{}}}",
        cm_bytes.len(),
        rq_bytes.len()
    );
    Ok(())
}

fn main() {
    let args: Vec<String> = env::args().collect();
    let cmd = args.get(1).map(String::as_str).unwrap_or("probe");

    if cmd == "dump-spv" {
        let dir = args.get(2).map(String::as_str).unwrap_or(".");
        if let Err(e) = dump_spv(dir) {
            eprintln!("error: {e}");
            std::process::exit(1);
        }
        return;
    }

    let filter_idx: Option<usize> = args
        .windows(2)
        .find(|w| w[0] == "--device-index")
        .and_then(|w| w[1].parse().ok());

    let loader = match VulkanLoader::new() {
        Ok(l) => l,
        Err(e) => {
            eprintln!("error: {e}");
            std::process::exit(1);
        }
    };
    let devs = match loader.physical_devices() {
        Ok(d) => d,
        Err(e) => {
            eprintln!("error: {e}");
            std::process::exit(1);
        }
    };

    let mut entries = Vec::new();
    for (idx, pdev) in devs.into_iter().enumerate() {
        if let Some(want) = filter_idx
            && idx != want
        {
            continue;
        }
        let info = match inspect_device(&loader, pdev) {
            Ok(i) => i,
            Err(e) => {
                entries.push(format!("{{\"error\":\"{}\"}}", json_escape(&e)));
                continue;
            }
        };
        if cmd == "run-live" {
            let cm = run_coop_matrix_gemm(&loader, pdev, &info);
            let rq = run_ray_query_trace(&loader, pdev, &info);
            entries.push(format_device_json(&info, Some((&cm, &rq))));
        } else {
            entries.push(format_device_json(&info, None));
        }
    }
    println!("{{\"devices\":[{}]}}", entries.join(","));
}
