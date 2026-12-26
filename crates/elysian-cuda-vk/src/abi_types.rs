//! Pinned CUDA 12.x C ABI `#[repr(C)]` structures, constants, and pure-safe
//! state helpers for the Driver and Runtime ABI layers.

use core::ffi::{c_char, c_int, c_uint, c_void};
use std::alloc::{Layout, alloc_zeroed, dealloc};
use std::collections::BTreeMap;

use crate::{CUDA_ERROR_INVALID_VALUE, CUDA_ERROR_OUT_OF_MEMORY, CUcontext, CUresult};

/// Additional CUDA 12.x Driver/Runtime error codes.
pub const CUDA_ERROR_INVALID_PTX: CUresult = 218;
pub const CUDA_ERROR_NOT_SUPPORTED: CUresult = 801;
pub const CUDA_ERROR_STREAM_CAPTURE_UNSUPPORTED: CUresult = 900;
pub const CUDA_ERROR_STREAM_CAPTURE_INVALIDATED: CUresult = 901;

/// `CUdriverProcAddressQueryResult` status codes returned by `cuGetProcAddress_v2`.
pub const CU_GET_PROC_ADDRESS_SUCCESS: c_int = 0;
pub const CU_GET_PROC_ADDRESS_SYMBOL_NOT_FOUND: c_int = 1;
pub const CU_GET_PROC_ADDRESS_VERSION_NOT_SUFFICIENT: c_int = 2;

/// `CUstreamCaptureStatus` enum values.
pub const CU_STREAM_CAPTURE_STATUS_NONE: c_int = 0;
pub const CU_STREAM_CAPTURE_STATUS_ACTIVE: c_int = 1;
pub const CU_STREAM_CAPTURE_STATUS_INVALIDATED: c_int = 2;

/// `CUmemorytype` enum values.
pub const CU_MEMORYTYPE_HOST: c_int = 1;
pub const CU_MEMORYTYPE_DEVICE: c_int = 2;
pub const CU_MEMORYTYPE_ARRAY: c_int = 3;
pub const CU_MEMORYTYPE_UNIFIED: c_int = 4;

/// `cudaMemoryType` enum values used in `CudaPointerAttributes`.
pub const CUDA_MEMORY_TYPE_UNREGISTERED: c_int = 0;
pub const CUDA_MEMORY_TYPE_HOST: c_int = 1;
pub const CUDA_MEMORY_TYPE_DEVICE: c_int = 2;
pub const CUDA_MEMORY_TYPE_MANAGED: c_int = 3;

/// `CUpointer_attribute` enum values.
pub const CU_POINTER_ATTRIBUTE_CONTEXT: c_int = 1;
pub const CU_POINTER_ATTRIBUTE_MEMORY_TYPE: c_int = 2;
pub const CU_POINTER_ATTRIBUTE_DEVICE_POINTER: c_int = 3;
pub const CU_POINTER_ATTRIBUTE_HOST_POINTER: c_int = 4;
pub const CU_POINTER_ATTRIBUTE_BUFFER_ID: c_int = 7;
pub const CU_POINTER_ATTRIBUTE_IS_MANAGED: c_int = 8;
pub const CU_POINTER_ATTRIBUTE_DEVICE_ORDINAL: c_int = 9;
pub const CU_POINTER_ATTRIBUTE_RANGE_START_ADDR: c_int = 12;
pub const CU_POINTER_ATTRIBUTE_RANGE_SIZE: c_int = 13;

/// `CUfunction_attribute` enum values.
pub const CU_FUNC_ATTRIBUTE_MAX_THREADS_PER_BLOCK: c_int = 0;
pub const CU_FUNC_ATTRIBUTE_SHARED_SIZE_BYTES: c_int = 1;
pub const CU_FUNC_ATTRIBUTE_CONST_SIZE_BYTES: c_int = 2;
pub const CU_FUNC_ATTRIBUTE_LOCAL_SIZE_BYTES: c_int = 3;
pub const CU_FUNC_ATTRIBUTE_NUM_REGS: c_int = 4;
pub const CU_FUNC_ATTRIBUTE_PTX_VERSION: c_int = 5;
pub const CU_FUNC_ATTRIBUTE_BINARY_VERSION: c_int = 6;
pub const CU_FUNC_ATTRIBUTE_CACHE_MODE_CA: c_int = 7;
pub const CU_FUNC_ATTRIBUTE_MAX_DYNAMIC_SHARED_SIZE_BYTES: c_int = 8;
pub const CU_FUNC_ATTRIBUTE_PREFERRED_SHARED_MEMORY_CARVEOUT: c_int = 9;

/// Length of `CudaDeviceProp::name`.
pub const CUDA_DEVICE_PROP_NAME_LEN: usize = 256;
/// Byte offset of `CudaDeviceProp::uuid`.
pub const CUDA_DEVICE_PROP_OFF_UUID: usize = 256;
/// Byte offset of `CudaDeviceProp::total_global_mem`.
pub const CUDA_DEVICE_PROP_OFF_TOTAL_GLOBAL_MEM: usize = 288;
/// Byte offset of `CudaDeviceProp::shared_mem_per_block`.
pub const CUDA_DEVICE_PROP_OFF_SHARED_MEM_PER_BLOCK: usize = 296;
/// Byte offset of `CudaDeviceProp::regs_per_block`.
pub const CUDA_DEVICE_PROP_OFF_REGS_PER_BLOCK: usize = 304;
/// Byte offset of `CudaDeviceProp::warp_size`.
pub const CUDA_DEVICE_PROP_OFF_WARP_SIZE: usize = 308;
/// Byte offset of `CudaDeviceProp::mem_pitch`.
pub const CUDA_DEVICE_PROP_OFF_MEM_PITCH: usize = 312;
/// Byte offset of `CudaDeviceProp::max_threads_per_block`.
pub const CUDA_DEVICE_PROP_OFF_MAX_THREADS_PER_BLOCK: usize = 320;
/// Byte offset of `CudaDeviceProp::max_threads_dim`.
pub const CUDA_DEVICE_PROP_OFF_MAX_THREADS_DIM: usize = 324;
/// Byte offset of `CudaDeviceProp::max_grid_size`.
pub const CUDA_DEVICE_PROP_OFF_MAX_GRID_SIZE: usize = 336;
/// Safe prefix size written by `cudaGetDeviceProperties` (fits CUDA 11/12/13 structs).
pub const CUDA_DEVICE_PROP_SAFE_PREFIX_BYTES: usize = 348;

/// Maximum bounded depth for the per-runtime context push/pop stack.
pub const MAX_CTX_STACK_DEPTH: usize = 64;

/// Maximum total size accepted by the PTX linker (`cuLinkAddData_v2`).
pub const MAX_LINKED_PTX_BYTES: usize = 64 * 1024 * 1024;

/// Pinned 16-byte CUDA UUID (`CUuuid` / `cudaUUID_t`).
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub struct CUuuid {
    pub bytes: [u8; 16],
}

/// Pinned CUDA 12.x `cudaDeviceProp` ABI prefix and core compute descriptor.
///
/// The first 348 bytes match CUDA 11/12/13 `cudaDeviceProp` field-for-field;
/// subsequent fields match the CUDA 12.x LP64 layout.
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct CudaDeviceProp {
    pub name: [u8; CUDA_DEVICE_PROP_NAME_LEN],          // 0
    pub uuid: CUuuid,                                   // 256
    pub luid: [c_char; 8],                              // 272
    pub luid_device_node_mask: c_uint,                  // 280
    pub total_global_mem: usize,                        // 288
    pub shared_mem_per_block: usize,                    // 296
    pub regs_per_block: c_int,                          // 304
    pub warp_size: c_int,                               // 308
    pub mem_pitch: usize,                               // 312
    pub max_threads_per_block: c_int,                   // 320
    pub max_threads_dim: [c_int; 3],                    // 324
    pub max_grid_size: [c_int; 3],                      // 336
    pub clock_rate: c_int,                              // 348
    pub total_const_mem: usize,                         // 352
    pub major: c_int,                                   // 360
    pub minor: c_int,                                   // 364
    pub texture_alignment: usize,                       // 368
    pub texture_pitch_alignment: usize,                 // 376
    pub device_overlap: c_int,                          // 384
    pub multi_processor_count: c_int,                   // 388
    pub kernel_exec_timeout_enabled: c_int,             // 392
    pub integrated: c_int,                              // 396
    pub can_map_host_memory: c_int,                     // 400
    pub compute_mode: c_int,                            // 404
    pub max_texture_1d: c_int,                          // 408
    pub max_texture_1d_mipmap: c_int,                   // 412
    pub max_texture_1d_linear: c_int,                   // 416
    pub max_texture_2d: [c_int; 2],                     // 420
    pub max_texture_2d_mipmap: [c_int; 2],              // 428
    pub max_texture_2d_linear: [c_int; 3],              // 436
    pub max_texture_2d_gather: [c_int; 2],              // 448
    pub max_texture_3d: [c_int; 3],                     // 456
    pub max_texture_3d_alt: [c_int; 3],                 // 468
    pub max_texture_cubemap: c_int,                     // 480
    pub max_texture_1d_layered: [c_int; 2],             // 484
    pub max_texture_2d_layered: [c_int; 3],             // 492
    pub max_texture_cubemap_layered: [c_int; 2],        // 504
    pub max_surface_1d: c_int,                          // 512
    pub max_surface_2d: [c_int; 2],                     // 516
    pub max_surface_3d: [c_int; 3],                     // 524
    pub max_surface_1d_layered: [c_int; 2],             // 536
    pub max_surface_2d_layered: [c_int; 3],             // 544
    pub max_surface_cubemap: c_int,                     // 556
    pub max_surface_cubemap_layered: [c_int; 2],        // 560
    pub surface_alignment: usize,                       // 568
    pub concurrent_kernels: c_int,                      // 576
    pub ecc_enabled: c_int,                             // 580
    pub pci_bus_id: c_int,                              // 584
    pub pci_device_id: c_int,                           // 588
    pub pci_domain_id: c_int,                           // 592
    pub tcc_driver: c_int,                              // 596
    pub async_engine_count: c_int,                      // 600
    pub unified_addressing: c_int,                      // 604
    pub memory_clock_rate: c_int,                       // 608
    pub memory_bus_width: c_int,                        // 612
    pub l2_cache_size: c_int,                           // 616
    pub persisting_l2_cache_max_size: c_int,            // 620
    pub max_threads_per_multi_processor: c_int,         // 624
    pub stream_priorities_supported: c_int,             // 628
    pub global_l1_cache_supported: c_int,               // 632
    pub local_l1_cache_supported: c_int,                // 636
    pub shared_mem_per_multiprocessor: usize,           // 640
    pub regs_per_multiprocessor: c_int,                 // 648
    pub managed_memory: c_int,                          // 652
    pub is_multi_gpu_board: c_int,                      // 656
    pub multi_gpu_board_group_id: c_int,                // 660
    pub host_native_atomic_supported: c_int,            // 664
    pub single_to_double_precision_perf_ratio: c_int,   // 668
    pub pageable_memory_access: c_int,                  // 672
    pub concurrent_managed_access: c_int,               // 676
    pub compute_preemption_supported: c_int,            // 680
    pub can_use_host_pointer_for_registered_mem: c_int, // 684
    pub cooperative_launch: c_int,                      // 688
    pub cooperative_multi_device_launch: c_int,         // 692
    pub shared_mem_per_block_optin: usize,              // 696
    pub pageable_memory_access_uses_host_page_tables: c_int, // 704
    pub direct_managed_mem_access_from_host: c_int,     // 708
    pub max_blocks_per_multi_processor: c_int,          // 712
    pub access_policy_window_max_size: c_int,           // 716
    pub reserved_shared_mem_per_block: usize,           // 720
    pub host_register_supported: c_int,                 // 728
    pub sparse_cuda_array_supported: c_int,             // 732
    pub host_register_read_only_supported: c_int,       // 736
    pub timeline_semaphore_interop_supported: c_int,    // 740
    pub memory_pools_supported: c_int,                  // 744
    pub gpu_direct_rdma_supported: c_int,               // 748
    pub gpu_direct_rdma_flush_writes_options: c_uint,   // 752
    pub gpu_direct_rdma_writes_ordering: c_int,         // 756
    pub memory_pool_supported_handle_types: c_uint,     // 760
    pub deferred_mapping_cuda_array_supported: c_int,   // 764
    pub ipc_event_supported: c_int,                     // 768
    pub cluster_launch: c_int,                          // 772
    pub unified_function_pointers: c_int,               // 776
    pub reserved2: [c_int; 2],                          // 780
    pub reserved1: [c_int; 1],                          // 788
    pub reserved: [c_int; 60],                          // 792
}

impl Default for CudaDeviceProp {
    fn default() -> Self {
        Self {
            name: [0; CUDA_DEVICE_PROP_NAME_LEN],
            uuid: CUuuid::default(),
            luid: [0; 8],
            luid_device_node_mask: 0,
            total_global_mem: 0,
            shared_mem_per_block: 0,
            regs_per_block: 0,
            warp_size: 32,
            mem_pitch: usize::MAX,
            max_threads_per_block: 1024,
            max_threads_dim: [1024, 1024, 64],
            max_grid_size: [65535, 65535, 65535],
            clock_rate: 1_500_000,
            total_const_mem: 65536,
            major: 8,
            minor: 0,
            texture_alignment: 512,
            texture_pitch_alignment: 32,
            device_overlap: 1,
            multi_processor_count: 8,
            kernel_exec_timeout_enabled: 0,
            integrated: 0,
            can_map_host_memory: 1,
            compute_mode: 0,
            max_texture_1d: 0,
            max_texture_1d_mipmap: 0,
            max_texture_1d_linear: 0,
            max_texture_2d: [0; 2],
            max_texture_2d_mipmap: [0; 2],
            max_texture_2d_linear: [0; 3],
            max_texture_2d_gather: [0; 2],
            max_texture_3d: [0; 3],
            max_texture_3d_alt: [0; 3],
            max_texture_cubemap: 0,
            max_texture_1d_layered: [0; 2],
            max_texture_2d_layered: [0; 3],
            max_texture_cubemap_layered: [0; 2],
            max_surface_1d: 0,
            max_surface_2d: [0; 2],
            max_surface_3d: [0; 3],
            max_surface_1d_layered: [0; 2],
            max_surface_2d_layered: [0; 3],
            max_surface_cubemap: 0,
            max_surface_cubemap_layered: [0; 2],
            surface_alignment: 512,
            concurrent_kernels: 1,
            ecc_enabled: 0,
            pci_bus_id: 0,
            pci_device_id: 0,
            pci_domain_id: 0,
            tcc_driver: 0,
            async_engine_count: 1,
            unified_addressing: 1,
            memory_clock_rate: 1_000_000,
            memory_bus_width: 256,
            l2_cache_size: 4 * 1024 * 1024,
            persisting_l2_cache_max_size: 0,
            max_threads_per_multi_processor: 2048,
            stream_priorities_supported: 1,
            global_l1_cache_supported: 1,
            local_l1_cache_supported: 1,
            shared_mem_per_multiprocessor: 65536,
            regs_per_multiprocessor: 65536,
            managed_memory: 1,
            is_multi_gpu_board: 0,
            multi_gpu_board_group_id: 0,
            host_native_atomic_supported: 1,
            single_to_double_precision_perf_ratio: 1,
            pageable_memory_access: 1,
            concurrent_managed_access: 1,
            compute_preemption_supported: 1,
            can_use_host_pointer_for_registered_mem: 1,
            cooperative_launch: 0,
            cooperative_multi_device_launch: 0,
            shared_mem_per_block_optin: 65536,
            pageable_memory_access_uses_host_page_tables: 0,
            direct_managed_mem_access_from_host: 1,
            max_blocks_per_multi_processor: 16,
            access_policy_window_max_size: 0,
            reserved_shared_mem_per_block: 0,
            host_register_supported: 1,
            sparse_cuda_array_supported: 0,
            host_register_read_only_supported: 1,
            timeline_semaphore_interop_supported: 0,
            memory_pools_supported: 0,
            gpu_direct_rdma_supported: 0,
            gpu_direct_rdma_flush_writes_options: 0,
            gpu_direct_rdma_writes_ordering: 0,
            memory_pool_supported_handle_types: 0,
            deferred_mapping_cuda_array_supported: 0,
            ipc_event_supported: 0,
            cluster_launch: 0,
            unified_function_pointers: 1,
            reserved2: [0; 2],
            reserved1: [0; 1],
            reserved: [0; 60],
        }
    }
}

/// Pinned CUDA `cudaPointerAttributes` struct (CUDA 10+/12.x layout).
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct CudaPointerAttributes {
    pub memory_type: c_int,
    pub device: c_int,
    pub device_pointer: *mut c_void,
    pub host_pointer: *mut c_void,
}

impl Default for CudaPointerAttributes {
    fn default() -> Self {
        Self {
            memory_type: CUDA_MEMORY_TYPE_UNREGISTERED,
            device: 0,
            device_pointer: core::ptr::null_mut(),
            host_pointer: core::ptr::null_mut(),
        }
    }
}

/// Pinned CUDA `CUmemLocation` descriptor.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub struct CUmemLocation {
    pub location_type: c_int,
    pub id: c_int,
}

/// Pinned CUDA `CUmemAccessDesc` descriptor.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub struct CUmemAccessDesc {
    pub location: CUmemLocation,
    pub flags: c_int,
}

/// Deterministic 16-byte device UUID derived from ordinal and Vulkan vendor ID.
pub const fn compute_device_uuid(dev_ordinal: i32, vendor_id: u32) -> CUuuid {
    let ord = (dev_ordinal as u32).to_le_bytes();
    let ven = vendor_id.to_le_bytes();
    CUuuid {
        bytes: [
            b'E', b'L', b'Y', b'S', ven[0], ven[1], ven[2], ven[3], ord[0], ord[1], ord[2], ord[3],
            0xCA, 0xFE, 0x12, 0x04,
        ],
    }
}

/// Formats a synthetic PCI bus ID `"DDDD:BB:DD.0"` for `dev_ordinal`.
pub fn format_pci_bus_id(dev_ordinal: i32) -> String {
    let bus = ((dev_ordinal as u32).saturating_add(1)) & 0xFF;
    format!("0000:{bus:02x}:00.0")
}

/// Parses `"DDDD:BB:DD.F"` (or `"BB:DD.F"`) back to the synthetic device ordinal.
pub fn parse_pci_bus_id(s: &str) -> Option<i32> {
    let trimmed = s.trim();
    let mut parts = trimmed.split(':');
    let first = parts.next()?;
    let second = parts.next()?;
    let (bus_str, dev_fn_str) = match parts.next() {
        Some(third) => {
            if parts.next().is_some() {
                return None;
            }
            let _domain = u32::from_str_radix(first, 16).ok()?;
            (second, third)
        }
        None => (first, second),
    };
    let bus = u32::from_str_radix(bus_str, 16).ok()?;
    let mut df = dev_fn_str.split('.');
    let dev = u32::from_str_radix(df.next()?, 16).ok()?;
    let func = u32::from_str_radix(df.next()?, 16).ok()?;
    if df.next().is_some() || dev != 0 || func != 0 || bus == 0 {
        return None;
    }
    Some((bus - 1) as i32)
}

/// Pure-safe bounded context stack backing `cuCtxPushCurrent_v2` / `cuCtxPopCurrent_v2`.
#[derive(Clone, Debug, Default)]
pub struct CtxStack {
    items: Vec<u64>,
}

impl CtxStack {
    pub const fn new() -> Self {
        Self { items: Vec::new() }
    }

    pub fn push(&mut self, ctx_id: u64) -> Result<(), CUresult> {
        if self.items.len() >= MAX_CTX_STACK_DEPTH {
            return Err(CUDA_ERROR_OUT_OF_MEMORY);
        }
        self.items.push(ctx_id);
        Ok(())
    }

    pub fn pop(&mut self) -> Option<u64> {
        self.items.pop()
    }

    pub fn top(&self) -> Option<u64> {
        self.items.last().copied()
    }

    pub fn len(&self) -> usize {
        self.items.len()
    }

    pub fn is_empty(&self) -> bool {
        self.items.is_empty()
    }
}

/// Host-pinned allocation record freed strictly with its original `Layout`.
struct HostAllocRecord {
    ptr: *mut u8,
    layout: Layout,
    flags: u32,
}

// SAFETY: Managed strictly inside the runtime `Mutex`; pointers are valid heap
// allocations until `free` deallocates them with their exact `Layout`.
unsafe impl Send for HostAllocRecord {}

/// Registry of host-pinned allocations created by `cuMemAllocHost_v2` /
/// `cuMemHostAlloc` / `cudaMallocHost` / `cudaHostAlloc`.
#[derive(Default)]
pub struct HostAllocTable {
    allocs: BTreeMap<usize, HostAllocRecord>,
}

impl HostAllocTable {
    pub const fn new() -> Self {
        Self {
            allocs: BTreeMap::new(),
        }
    }

    /// Allocates zeroed page-aligned (or 16-byte aligned for small buffers) host memory.
    pub fn alloc(&mut self, size: usize, flags: u32) -> Result<*mut c_void, CUresult> {
        if size == 0 {
            return Err(CUDA_ERROR_INVALID_VALUE);
        }
        let align = if size >= 4096 { 4096 } else { 16 };
        let layout = Layout::from_size_align(size, align).map_err(|_| CUDA_ERROR_OUT_OF_MEMORY)?;
        // SAFETY: `layout.size() > 0` and alignment is a power of two.
        let ptr = unsafe { alloc_zeroed(layout) };
        if ptr.is_null() {
            return Err(CUDA_ERROR_OUT_OF_MEMORY);
        }
        self.allocs
            .insert(ptr as usize, HostAllocRecord { ptr, layout, flags });
        Ok(ptr.cast::<c_void>())
    }

    /// Frees a previously registered host allocation.
    pub fn free(&mut self, ptr: *mut c_void) -> Result<(), CUresult> {
        if ptr.is_null() {
            return Ok(());
        }
        let key = ptr as usize;
        let rec = self.allocs.remove(&key).ok_or(CUDA_ERROR_INVALID_VALUE)?;
        // SAFETY: `rec.ptr` was allocated by `alloc_zeroed(rec.layout)` and removed once.
        unsafe { dealloc(rec.ptr, rec.layout) };
        Ok(())
    }

    /// Returns whether `addr` falls within any live host-pinned allocation.
    pub fn lookup(&self, addr: usize) -> Option<(usize, usize, u32)> {
        for (&base, rec) in &self.allocs {
            let end = base.saturating_add(rec.layout.size());
            if addr >= base && addr < end {
                return Some((base, rec.layout.size(), rec.flags));
            }
        }
        None
    }

    pub fn len(&self) -> usize {
        self.allocs.len()
    }

    pub fn is_empty(&self) -> bool {
        self.allocs.is_empty()
    }
}

impl Drop for HostAllocTable {
    fn drop(&mut self) {
        let keys: Vec<usize> = self.allocs.keys().copied().collect();
        for key in keys {
            if let Some(rec) = self.allocs.remove(&key) {
                // SAFETY: Each live allocation is freed exactly once with its original Layout.
                unsafe { dealloc(rec.ptr, rec.layout) };
            }
        }
    }
}

/// Pure-safe PTX linker state backing `cuLinkCreate_v2` / `cuLinkAddData_v2` /
/// `cuLinkComplete` / `cuLinkDestroy`.
#[derive(Debug, Default)]
pub struct LinkerState {
    ptx_chunks: Vec<Vec<u8>>,
    total_bytes: usize,
    completed: Option<Vec<u8>>,
}

impl LinkerState {
    pub const fn new() -> Self {
        Self {
            ptx_chunks: Vec::new(),
            total_bytes: 0,
            completed: None,
        }
    }

    pub fn add_ptx_bytes(&mut self, data: &[u8]) -> Result<(), CUresult> {
        if data.is_empty() {
            return Err(CUDA_ERROR_INVALID_VALUE);
        }
        let next = self
            .total_bytes
            .checked_add(data.len())
            .ok_or(CUDA_ERROR_OUT_OF_MEMORY)?;
        if next > MAX_LINKED_PTX_BYTES {
            return Err(CUDA_ERROR_OUT_OF_MEMORY);
        }
        let stripped = data.strip_suffix(&[0]).unwrap_or(data);
        if stripped.is_empty() {
            return Err(CUDA_ERROR_INVALID_PTX);
        }
        self.ptx_chunks.push(stripped.to_vec());
        self.total_bytes = next;
        self.completed = None;
        Ok(())
    }

    pub fn complete(&mut self) -> Result<&[u8], CUresult> {
        if self.ptx_chunks.is_empty() {
            return Err(CUDA_ERROR_INVALID_PTX);
        }
        let mut out =
            Vec::with_capacity(self.total_bytes.saturating_add(self.ptx_chunks.len() + 1));
        for (i, chunk) in self.ptx_chunks.iter().enumerate() {
            if i > 0 {
                out.push(b'\n');
            }
            out.extend_from_slice(chunk);
        }
        out.push(0); // NUL-terminated for downstream `cuModuleLoadData`.
        self.completed = Some(out);
        Ok(self.completed.as_deref().unwrap_or(&[]))
    }
}

/// Pure-safe version check backing `cuGetProcAddress` / `cuGetProcAddress_v2`.
pub const fn proc_version_status(requested_version: c_int, min_version: c_int) -> c_int {
    if requested_version < min_version {
        CU_GET_PROC_ADDRESS_VERSION_NOT_SUFFICIENT
    } else {
        CU_GET_PROC_ADDRESS_SUCCESS
    }
}

/// Computes bounded occupancy (active blocks per SM) for a given block size
/// and dynamic shared memory requirement.
pub const fn occupancy_max_active_blocks(block_size: i32, dynamic_smem_bytes: usize) -> i32 {
    const MAX_THREADS_PER_SM: i32 = 2048;
    const MAX_BLOCKS_PER_SM: i32 = 16;
    const MAX_SMEM_PER_SM: usize = 65536;
    if block_size <= 0 || block_size > 1024 {
        return 0;
    }
    let by_threads = MAX_THREADS_PER_SM / block_size;
    let by_smem = if dynamic_smem_bytes == 0 {
        MAX_BLOCKS_PER_SM
    } else if dynamic_smem_bytes > MAX_SMEM_PER_SM {
        0
    } else {
        (MAX_SMEM_PER_SM / dynamic_smem_bytes) as i32
    };
    let mut best = if by_threads < by_smem {
        by_threads
    } else {
        by_smem
    };
    if best > MAX_BLOCKS_PER_SM {
        best = MAX_BLOCKS_PER_SM;
    }
    if best < 0 { 0 } else { best }
}

/// Helper converting `CUcontext` handle to/from `u64`.
#[inline]
pub fn ctx_ptr_to_id(ctx: CUcontext) -> u64 {
    ctx as usize as u64
}

pub use elysian_cuda_vk_core::cuda_types::{
    CudaLaunchConfig, CudaMajorVersion, CudaVersionInfo, is_valid_launch_config,
};

// Compile-time offset guard verifying CudaDeviceProp matches pinned CUDA 11-13 prefix.
const _: () = assert!(core::mem::offset_of!(CudaDeviceProp, uuid) == CUDA_DEVICE_PROP_OFF_UUID);
const _: () = assert!(
    core::mem::offset_of!(CudaDeviceProp, total_global_mem)
        == CUDA_DEVICE_PROP_OFF_TOTAL_GLOBAL_MEM
);
const _: () =
    assert!(core::mem::offset_of!(CudaDeviceProp, warp_size) == CUDA_DEVICE_PROP_OFF_WARP_SIZE);
const _: () = assert!(
    core::mem::offset_of!(CudaDeviceProp, max_threads_per_block)
        == CUDA_DEVICE_PROP_OFF_MAX_THREADS_PER_BLOCK
);
const _: () = assert!(
    core::mem::offset_of!(CudaDeviceProp, max_grid_size) == CUDA_DEVICE_PROP_OFF_MAX_GRID_SIZE
);

#[cfg(test)]
mod tests {
    use super::*;
    use core::mem::{offset_of, size_of};

    #[test]
    fn cuda_12_abi_struct_sizes_and_offsets() {
        assert_eq!(size_of::<CUuuid>(), 16);
        assert_eq!(size_of::<CudaPointerAttributes>(), 24);
        assert_eq!(offset_of!(CudaPointerAttributes, memory_type), 0);
        assert_eq!(offset_of!(CudaPointerAttributes, device), 4);
        assert_eq!(offset_of!(CudaPointerAttributes, device_pointer), 8);
        assert_eq!(offset_of!(CudaPointerAttributes, host_pointer), 16);

        assert_eq!(offset_of!(CudaDeviceProp, name), 0);
        assert_eq!(offset_of!(CudaDeviceProp, uuid), CUDA_DEVICE_PROP_OFF_UUID);
        assert_eq!(offset_of!(CudaDeviceProp, luid), 272);
        assert_eq!(offset_of!(CudaDeviceProp, luid_device_node_mask), 280);
        assert_eq!(
            offset_of!(CudaDeviceProp, total_global_mem),
            CUDA_DEVICE_PROP_OFF_TOTAL_GLOBAL_MEM
        );
        assert_eq!(
            offset_of!(CudaDeviceProp, shared_mem_per_block),
            CUDA_DEVICE_PROP_OFF_SHARED_MEM_PER_BLOCK
        );
        assert_eq!(
            offset_of!(CudaDeviceProp, regs_per_block),
            CUDA_DEVICE_PROP_OFF_REGS_PER_BLOCK
        );
        assert_eq!(
            offset_of!(CudaDeviceProp, warp_size),
            CUDA_DEVICE_PROP_OFF_WARP_SIZE
        );
        assert_eq!(
            offset_of!(CudaDeviceProp, mem_pitch),
            CUDA_DEVICE_PROP_OFF_MEM_PITCH
        );
        assert_eq!(
            offset_of!(CudaDeviceProp, max_threads_per_block),
            CUDA_DEVICE_PROP_OFF_MAX_THREADS_PER_BLOCK
        );
        assert_eq!(
            offset_of!(CudaDeviceProp, max_threads_dim),
            CUDA_DEVICE_PROP_OFF_MAX_THREADS_DIM
        );
        assert_eq!(
            offset_of!(CudaDeviceProp, max_grid_size),
            CUDA_DEVICE_PROP_OFF_MAX_GRID_SIZE
        );
        assert_eq!(offset_of!(CudaDeviceProp, clock_rate), 348);
        assert_eq!(offset_of!(CudaDeviceProp, total_const_mem), 352);
        assert_eq!(offset_of!(CudaDeviceProp, major), 360);
        assert_eq!(offset_of!(CudaDeviceProp, minor), 364);
        assert_eq!(offset_of!(CudaDeviceProp, multi_processor_count), 388);
        assert_eq!(offset_of!(CudaDeviceProp, compute_mode), 404);
        assert_eq!(offset_of!(CudaDeviceProp, concurrent_kernels), 576);
        assert_eq!(offset_of!(CudaDeviceProp, unified_addressing), 604);
        assert_eq!(offset_of!(CudaDeviceProp, memory_clock_rate), 608);
        assert_eq!(offset_of!(CudaDeviceProp, memory_bus_width), 612);
        assert_eq!(
            offset_of!(CudaDeviceProp, max_threads_per_multi_processor),
            624
        );
        assert_eq!(offset_of!(CudaDeviceProp, managed_memory), 652);
        assert_eq!(offset_of!(CudaDeviceProp, shared_mem_per_block_optin), 696);
        assert_eq!(size_of::<CudaDeviceProp>(), 1032);
        assert_eq!(size_of::<CUmemLocation>(), 8);
        assert_eq!(size_of::<CUmemAccessDesc>(), 12);
    }

    #[test]
    fn pci_bus_id_and_uuid_roundtrip() {
        for ord in 0..8 {
            let bus_id = format_pci_bus_id(ord);
            assert_eq!(parse_pci_bus_id(&bus_id), Some(ord));
            let uuid = compute_device_uuid(ord, 0x10DE);
            assert_eq!(&uuid.bytes[0..4], b"ELYS");
            assert_ne!(uuid, compute_device_uuid(ord + 1, 0x10DE));
        }
        assert_eq!(parse_pci_bus_id("bad"), None);
        assert_eq!(parse_pci_bus_id("0000:00:00.0"), None);
        assert_eq!(parse_pci_bus_id("0000:01:02.0"), None);
    }

    #[test]
    fn ctx_stack_push_pop_and_bound() {
        let mut s = CtxStack::new();
        for i in 1..=MAX_CTX_STACK_DEPTH {
            assert_eq!(s.push(i as u64), Ok(()));
        }
        assert_eq!(s.push(999), Err(CUDA_ERROR_OUT_OF_MEMORY));
        assert_eq!(s.top(), Some(MAX_CTX_STACK_DEPTH as u64));
        for i in (1..=MAX_CTX_STACK_DEPTH).rev() {
            assert_eq!(s.pop(), Some(i as u64));
        }
        assert_eq!(s.pop(), None);
        assert!(s.is_empty());
    }

    #[test]
    fn host_alloc_table_miri_clean_roundtrip() {
        let mut t = HostAllocTable::new();
        let p = t.alloc(64, 0).unwrap();
        assert!(t.lookup(p as usize).is_some());
        assert!(t.lookup((p as usize) + 63).is_some());
        assert!(t.lookup((p as usize) + 64).is_none());
        assert_eq!(t.free(p), Ok(()));
        assert_eq!(t.free(p), Err(CUDA_ERROR_INVALID_VALUE));
        assert!(t.is_empty());
    }

    #[test]
    fn linker_state_concatenates_ptx() {
        let mut l = LinkerState::new();
        assert_eq!(l.complete(), Err(CUDA_ERROR_INVALID_PTX));
        l.add_ptx_bytes(b".version 8.0\0").unwrap();
        l.add_ptx_bytes(b".target sm_80").unwrap();
        let out = l.complete().unwrap();
        assert_eq!(out, b".version 8.0\n.target sm_80\0");
    }

    #[test]
    fn occupancy_bounds() {
        assert_eq!(occupancy_max_active_blocks(0, 0), 0);
        assert_eq!(occupancy_max_active_blocks(1025, 0), 0);
        assert_eq!(occupancy_max_active_blocks(256, 0), 8);
        assert_eq!(occupancy_max_active_blocks(128, 0), 16);
        assert_eq!(occupancy_max_active_blocks(64, 0), 16);
        assert_eq!(occupancy_max_active_blocks(256, 32768), 2);
        assert_eq!(occupancy_max_active_blocks(256, 128 * 1024), 0);
    }
}
