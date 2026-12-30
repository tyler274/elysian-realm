//! Version-aware CUDA ABI layout selector, driver version reporting
//! (`ELYSIAN_CUDA_VK_DRIVER_VERSION`), per-major SONAME/DLL mapping, and
//! pinned CUDA 13.x `cudaDeviceProp` (`1008` bytes) structure.

use core::ffi::{c_char, c_int, c_uint};
use core::sync::atomic::{AtomicI32, Ordering};

use crate::abi_types::{CUDA_DEVICE_PROP_NAME_LEN, CUuuid, compute_device_uuid};

/// Default advertised CUDA driver version (`13.5`).
pub const DEFAULT_REPORTED_DRIVER_VERSION: c_int = 13050;
/// Minimum supported CUDA version (`10.2`).
pub const MIN_SUPPORTED_DRIVER_VERSION: c_int = 10020;
/// Maximum supported CUDA version (`13.5`).
pub const MAX_SUPPORTED_DRIVER_VERSION: c_int = 13050;
/// Safe common prefix size shared across CUDA 10.2/11.x/12.x/13.x `cudaDeviceProp`.
pub const CUDA_DEVICE_PROP_COMMON_PREFIX_BYTES: usize = 348;
/// Exact `sizeof(struct cudaDeviceProp)` on LP64 Linux for CUDA 12.x.
pub const CUDA_DEVICE_PROP_SIZE_V12: usize = 1032;
/// Exact `sizeof(struct cudaDeviceProp)` on LP64 Linux for CUDA 13.x (`13.2`/`13.4`/`13.5`).
pub const CUDA_DEVICE_PROP_SIZE_V13: usize = 1008;

/// Coarse CUDA ABI compatibility family selected from a `CUDA_VERSION` integer.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum CudaAbiVersion {
    V10_2,
    V11_0,
    V11_8,
    V12,
    V13,
}

/// Maps a numeric CUDA version (e.g. `12090`, `13050`) to its ABI family.
pub const fn select_abi_version(driver_version: c_int) -> CudaAbiVersion {
    if driver_version < 11000 {
        CudaAbiVersion::V10_2
    } else if driver_version < 11080 {
        CudaAbiVersion::V11_0
    } else if driver_version < 12000 {
        CudaAbiVersion::V11_8
    } else if driver_version < 13000 {
        CudaAbiVersion::V12
    } else {
        CudaAbiVersion::V13
    }
}

/// Returns the expected `sizeof(struct cudaDeviceProp)` for `ver` on LP64 Linux.
pub const fn device_prop_size_for_abi(ver: CudaAbiVersion) -> usize {
    match ver {
        CudaAbiVersion::V10_2 | CudaAbiVersion::V11_0 | CudaAbiVersion::V11_8 => 728,
        CudaAbiVersion::V12 => CUDA_DEVICE_PROP_SIZE_V12,
        CudaAbiVersion::V13 => CUDA_DEVICE_PROP_SIZE_V13,
    }
}

/// Returns the expected `__fatBinC_Wrapper_t` version tag for `ver`.
pub const fn fatbinary_wrapper_version(ver: CudaAbiVersion) -> u32 {
    match ver {
        CudaAbiVersion::V10_2 | CudaAbiVersion::V11_0 | CudaAbiVersion::V11_8 => 1,
        CudaAbiVersion::V12 | CudaAbiVersion::V13 => 2,
    }
}

/// Returns the Linux runtime SONAME corresponding to `ver`.
pub const fn runtime_soname_linux(ver: CudaAbiVersion) -> &'static str {
    match ver {
        CudaAbiVersion::V10_2 => "libcudart.so.10.2",
        CudaAbiVersion::V11_0 | CudaAbiVersion::V11_8 => "libcudart.so.11.0",
        CudaAbiVersion::V12 => "libcudart.so.12",
        CudaAbiVersion::V13 => "libcudart.so.13",
    }
}

/// Returns the Linux cuBLAS SONAME corresponding to `ver`.
pub const fn cublas_soname_linux(ver: CudaAbiVersion) -> &'static str {
    match ver {
        CudaAbiVersion::V10_2 | CudaAbiVersion::V11_0 | CudaAbiVersion::V11_8 => "libcublas.so.11",
        CudaAbiVersion::V12 => "libcublas.so.12",
        CudaAbiVersion::V13 => "libcublas.so.13",
    }
}

/// Returns the Linux NVRTC SONAME corresponding to `ver`.
pub const fn nvrtc_soname_linux(ver: CudaAbiVersion) -> &'static str {
    match ver {
        CudaAbiVersion::V10_2 | CudaAbiVersion::V11_0 | CudaAbiVersion::V11_8 => "libnvrtc.so.11.2",
        CudaAbiVersion::V12 => "libnvrtc.so.12",
        CudaAbiVersion::V13 => "libnvrtc.so.13",
    }
}

/// Returns the Windows runtime DLL name corresponding to `ver`.
pub const fn runtime_dll_windows(ver: CudaAbiVersion) -> &'static str {
    match ver {
        CudaAbiVersion::V10_2 | CudaAbiVersion::V11_0 | CudaAbiVersion::V11_8 => "cudart64_110.dll",
        CudaAbiVersion::V12 => "cudart64_12.dll",
        CudaAbiVersion::V13 => "cudart64_13.dll",
    }
}

/// Parses an optional `ELYSIAN_CUDA_VK_DRIVER_VERSION` string, clamping to
/// `[min_floor, MAX_SUPPORTED_DRIVER_VERSION]`, falling back to `default_ver`
/// when unset or invalid.
pub fn parse_driver_version_override(
    raw: Option<&str>,
    min_floor: c_int,
    default_ver: c_int,
) -> c_int {
    let floor = min_floor.clamp(MIN_SUPPORTED_DRIVER_VERSION, MAX_SUPPORTED_DRIVER_VERSION);
    let Some(s) = raw else {
        return default_ver;
    };
    let Ok(parsed) = s.trim().parse::<c_int>() else {
        return default_ver;
    };
    parsed.clamp(floor, MAX_SUPPORTED_DRIVER_VERSION)
}

static CACHED_DRIVER_VERSION: AtomicI32 = AtomicI32::new(0);

/// Returns the configured CUDA driver version (default `13050`, overridable
/// via `ELYSIAN_CUDA_VK_DRIVER_VERSION`).
pub fn configured_driver_version() -> c_int {
    let cached = CACHED_DRIVER_VERSION.load(Ordering::Acquire);
    if cached != 0 {
        return cached;
    }
    let env_val = std::env::var("ELYSIAN_CUDA_VK_DRIVER_VERSION").ok();
    let computed = parse_driver_version_override(
        env_val.as_deref(),
        MIN_SUPPORTED_DRIVER_VERSION,
        DEFAULT_REPORTED_DRIVER_VERSION,
    );
    CACHED_DRIVER_VERSION.store(computed, Ordering::Release);
    computed
}

/// Pinned CUDA 13.x `cudaDeviceProp` (`1008` bytes on LP64 Linux).
///
/// Field offsets match `crates/gpu/elysian-cuda-vk/abi/snapshots/cuda-13.{2,4,5}/layouts.json`
/// extracted from `cudaPackages_13_{2,4,5}` headers.
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct CudaDevicePropV13 {
    pub name: [u8; CUDA_DEVICE_PROP_NAME_LEN], // 0
    pub uuid: CUuuid,                          // 256
    pub luid: [c_char; 8],                     // 272
    pub luid_device_node_mask: c_uint,         // 280
    pub total_global_mem: usize,               // 288
    pub shared_mem_per_block: usize,           // 296
    pub regs_per_block: c_int,                 // 304
    pub warp_size: c_int,                      // 308
    pub mem_pitch: usize,                      // 312
    pub max_threads_per_block: c_int,          // 320
    pub max_threads_dim: [c_int; 3],           // 324
    pub max_grid_size: [c_int; 3],             // 336
    pub total_const_mem: usize,                // 352
    pub major: c_int,                          // 360
    pub minor: c_int,                          // 364
    pub texture_alignment: usize,              // 368
    pub texture_pitch_alignment: usize,        // 376
    pub multi_processor_count: c_int,          // 384
    pub integrated: c_int,                     // 388
    pub can_map_host_memory: c_int,            // 392
    pub max_texture_1d: c_int,                 // 396
    pub max_texture_1d_mipmap: c_int,          // 400
    pub max_texture_2d: [c_int; 2],
    pub max_texture_2d_mipmap: [c_int; 2],
    pub max_texture_2d_linear: [c_int; 3],
    pub max_texture_2d_gather: [c_int; 2],
    pub max_texture_3d: [c_int; 3],
    pub max_texture_3d_alt: [c_int; 3],
    pub max_texture_cubemap: c_int,
    pub max_texture_1d_layered: [c_int; 2],
    pub max_texture_2d_layered: [c_int; 3],
    pub max_texture_cubemap_layered: [c_int; 2],
    pub max_surface_1d: c_int,
    pub max_surface_2d: [c_int; 2],
    pub max_surface_3d: [c_int; 3],
    pub max_surface_1d_layered: [c_int; 2],
    pub max_surface_2d_layered: [c_int; 3],
    pub max_surface_cubemap: c_int,
    pub max_surface_cubemap_layered: [c_int; 2],
    pub surface_alignment: usize,
    pub concurrent_kernels: c_int,
    pub ecc_enabled: c_int,
    pub pci_bus_id: c_int,
    pub pci_device_id: c_int,
    pub pci_domain_id: c_int,
    pub tcc_driver: c_int,
    pub async_engine_count: c_int,
    pub unified_addressing: c_int,
    pub memory_bus_width: c_int,
    pub l2_cache_size: c_int,
    pub persisting_l2_cache_max_size: c_int,
    pub max_threads_per_multi_processor: c_int,
    pub stream_priorities_supported: c_int,
    pub global_l1_cache_supported: c_int,
    pub local_l1_cache_supported: c_int,
    pub shared_mem_per_multiprocessor: usize,
    pub regs_per_multiprocessor: c_int,
    pub managed_memory: c_int,
    pub is_multi_gpu_board: c_int,
    pub multi_gpu_board_group_id: c_int,
    pub host_native_atomic_supported: c_int,
    pub pageable_memory_access: c_int,
    pub concurrent_managed_access: c_int,
    pub compute_preemption_supported: c_int,
    pub can_use_host_pointer_for_registered_mem: c_int,
    pub cooperative_launch: c_int,
    pub shared_mem_per_block_optin: usize,
    pub pageable_memory_access_uses_host_page_tables: c_int,
    pub direct_managed_mem_access_from_host: c_int,
    pub max_blocks_per_multi_processor: c_int,
    pub access_policy_max_window_size: c_int,
    pub reserved_shared_mem_per_block: usize,
    pub host_register_supported: c_int,
    pub sparse_cuda_array_supported: c_int,
    pub host_register_read_only_supported: c_int,
    pub timeline_semaphore_interop_supported: c_int,
    pub memory_pools_supported: c_int,
    pub gpu_direct_rdma_supported: c_int,
    pub gpu_direct_rdma_flush_writes_options: c_uint,
    pub gpu_direct_rdma_writes_ordering: c_int,
    pub memory_pool_supported_handle_types: c_uint,
    pub deferred_mapping_cuda_array_supported: c_int,
    pub ipc_event_supported: c_int,
    pub cluster_launch: c_int,
    pub unified_function_pointers: c_int,
    pub device_numa_config: c_int,
    pub device_numa_id: c_int,
    pub mps_enabled: c_int,
    pub host_numa_id: c_int,
    pub gpu_pci_device_id: c_uint,
    pub gpu_pci_subsystem_id: c_uint,
    pub host_numa_multinode_ipc_supported: c_int,
    pub reserved: [c_int; 56],
}

impl Default for CudaDevicePropV13 {
    fn default() -> Self {
        Self {
            name: [0; CUDA_DEVICE_PROP_NAME_LEN],
            uuid: CUuuid::default(),
            luid: [0; 8],
            luid_device_node_mask: 0,
            total_global_mem: 0,
            shared_mem_per_block: 49152,
            regs_per_block: 65536,
            warp_size: 32,
            mem_pitch: usize::MAX,
            max_threads_per_block: 1024,
            max_threads_dim: [1024, 1024, 64],
            max_grid_size: [65535, 65535, 65535],
            total_const_mem: 65536,
            major: 8,
            minor: 0,
            texture_alignment: 512,
            texture_pitch_alignment: 32,
            multi_processor_count: 8,
            integrated: 0,
            can_map_host_memory: 1,
            max_texture_1d: 0,
            max_texture_1d_mipmap: 0,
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
            pageable_memory_access: 1,
            concurrent_managed_access: 1,
            compute_preemption_supported: 1,
            can_use_host_pointer_for_registered_mem: 1,
            cooperative_launch: 0,
            shared_mem_per_block_optin: 65536,
            pageable_memory_access_uses_host_page_tables: 0,
            direct_managed_mem_access_from_host: 1,
            max_blocks_per_multi_processor: 16,
            access_policy_max_window_size: 0,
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
            device_numa_config: 0,
            device_numa_id: -1,
            mps_enabled: 0,
            host_numa_id: -1,
            gpu_pci_device_id: 0,
            gpu_pci_subsystem_id: 0,
            host_numa_multinode_ipc_supported: 0,
            reserved: [0; 56],
        }
    }
}

/// Builds a populated [`CudaDevicePropV13`] for a Vulkan device entry.
pub fn populate_device_prop_v13(
    device: c_int,
    dev_name: &str,
    total_mem: usize,
    vendor_id: u32,
    warp_size: c_int,
) -> CudaDevicePropV13 {
    let mut prop = CudaDevicePropV13::default();
    let n = dev_name.len().min(CUDA_DEVICE_PROP_NAME_LEN - 1);
    prop.name[..n].copy_from_slice(&dev_name.as_bytes()[..n]);
    prop.uuid = compute_device_uuid(device, vendor_id);
    prop.total_global_mem = total_mem;
    prop.warp_size = warp_size.max(32);
    prop
}

#[cfg(test)]
mod tests {
    use super::*;
    use core::mem::{offset_of, size_of};

    #[test]
    fn cuda_13_device_prop_matches_snapshot_layout() {
        assert_eq!(size_of::<CudaDevicePropV13>(), CUDA_DEVICE_PROP_SIZE_V13);
        assert_eq!(offset_of!(CudaDevicePropV13, name), 0);
        assert_eq!(offset_of!(CudaDevicePropV13, uuid), 256);
        assert_eq!(offset_of!(CudaDevicePropV13, luid), 272);
        assert_eq!(offset_of!(CudaDevicePropV13, total_global_mem), 288);
        assert_eq!(offset_of!(CudaDevicePropV13, shared_mem_per_block), 296);
        assert_eq!(offset_of!(CudaDevicePropV13, regs_per_block), 304);
        assert_eq!(offset_of!(CudaDevicePropV13, warp_size), 308);
        assert_eq!(offset_of!(CudaDevicePropV13, mem_pitch), 312);
        assert_eq!(offset_of!(CudaDevicePropV13, max_threads_per_block), 320);
        assert_eq!(offset_of!(CudaDevicePropV13, max_threads_dim), 324);
        assert_eq!(offset_of!(CudaDevicePropV13, max_grid_size), 336);
        assert_eq!(offset_of!(CudaDevicePropV13, major), 360);
        assert_eq!(offset_of!(CudaDevicePropV13, minor), 364);
        assert_eq!(offset_of!(CudaDevicePropV13, multi_processor_count), 384);
        assert_eq!(offset_of!(CudaDevicePropV13, concurrent_kernels), 560);
        assert_eq!(offset_of!(CudaDevicePropV13, unified_addressing), 588);
        assert_eq!(offset_of!(CudaDevicePropV13, memory_bus_width), 592);
        assert_eq!(
            offset_of!(CudaDevicePropV13, max_threads_per_multi_processor),
            604
        );
        assert_eq!(offset_of!(CudaDevicePropV13, managed_memory), 636);
        assert_eq!(
            offset_of!(CudaDevicePropV13, shared_mem_per_block_optin),
            672
        );
    }

    #[test]
    fn version_selector_sonames_and_override_bounds() {
        assert_eq!(select_abi_version(10020), CudaAbiVersion::V10_2);
        assert_eq!(select_abi_version(11000), CudaAbiVersion::V11_0);
        assert_eq!(select_abi_version(11080), CudaAbiVersion::V11_8);
        assert_eq!(select_abi_version(12040), CudaAbiVersion::V12);
        assert_eq!(select_abi_version(13050), CudaAbiVersion::V13);

        assert_eq!(
            runtime_soname_linux(CudaAbiVersion::V10_2),
            "libcudart.so.10.2"
        );
        assert_eq!(
            runtime_soname_linux(CudaAbiVersion::V11_8),
            "libcudart.so.11.0"
        );
        assert_eq!(runtime_soname_linux(CudaAbiVersion::V12), "libcudart.so.12");
        assert_eq!(runtime_soname_linux(CudaAbiVersion::V13), "libcudart.so.13");
        assert_eq!(cublas_soname_linux(CudaAbiVersion::V13), "libcublas.so.13");
        assert_eq!(nvrtc_soname_linux(CudaAbiVersion::V13), "libnvrtc.so.13");
        assert_eq!(runtime_dll_windows(CudaAbiVersion::V13), "cudart64_13.dll");

        assert_eq!(parse_driver_version_override(None, 10020, 13050), 13050);
        assert_eq!(
            parse_driver_version_override(Some("bad"), 10020, 13050),
            13050
        );
        assert_eq!(
            parse_driver_version_override(Some("12090"), 10020, 13050),
            12090
        );
        assert_eq!(
            parse_driver_version_override(Some("9000"), 12000, 13050),
            12000
        );
        assert_eq!(
            parse_driver_version_override(Some("99999"), 10020, 13050),
            13050
        );
    }

    #[test]
    fn populate_v13_copies_name_uuid_and_warp() {
        let p = populate_device_prop_v13(0, "Test GPU", 4096, 0x10DE, 32);
        assert_eq!(&p.name[0..8], b"Test GPU");
        assert_eq!(p.total_global_mem, 4096);
        assert_eq!(p.warp_size, 32);
        assert_eq!(&p.uuid.bytes[0..4], b"ELYS");
    }
}
