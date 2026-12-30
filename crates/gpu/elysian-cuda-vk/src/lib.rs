//! CUDA Driver (`libcuda.so.1` / `nvcuda.dll`) and CUDA Runtime (`libcudart.so`)
//! C ABI shim backed by cross-platform dynamic Vulkan compute dispatch (with
//! Mesa Lavapipe CPU fallback) and the pure-safe `elysian-cuda-vk-core`
//! PTX-to-SPIR-V 1.5 compiler.

pub mod abi_cuda13;
pub mod abi_driver;
pub mod abi_export_table;
pub mod abi_libs;
pub mod abi_runtime;
pub mod abi_types;
pub mod abi_version;
pub mod coopmat_negot;
pub mod cuda_rust;
pub mod hw_policy;
pub mod ml_kernels;
pub mod ml_runtime;
pub mod platform;
mod vulkan;

pub use abi_types::{
    CUmemAccessDesc, CUmemLocation, CUuuid, CudaDeviceProp, CudaPointerAttributes,
};
pub use abi_version::{CudaAbiVersion, CudaDevicePropV13};
pub use vulkan::VulkanDeviceInfo;

#[cfg(kani)]
mod abi_kani_proofs;
#[cfg(all(test, loom))]
mod loom_tests;
#[cfg(kani)]
mod ml_kani_proofs;

use core::ffi::{CStr, c_char, c_int, c_uchar, c_uint, c_void};
use core::ptr;
use std::collections::BTreeMap;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Instant;

use elysian_cuda_vk_core::ptx::{
    MAX_PTX_BYTES, NV_FATBIN_MAGIC, PtxModule, extract_ptx_from_image, parse_ptx,
};
use elysian_cuda_vk_core::spirv::{CompileOptions, ParamBinding, compile_entry};
use elysian_cuda_vk_core::state::{RuntimeState, StateError};

use vulkan::VulkanBackend;

// CUDA Driver API scalar/handle types (64-bit Linux ABI).
pub type CUresult = c_int;
pub type CUdevice = c_int;
pub type CUdeviceptr = u64;
pub type CUcontext = *mut c_void;
pub type CUmodule = *mut c_void;
pub type CUfunction = *mut c_void;
pub type CUstream = *mut c_void;
pub type CUevent = *mut c_void;
pub type CUlinkState = *mut c_void;
pub type CUgraph = *mut c_void;
pub type CUgraphExec = *mut c_void;
#[allow(non_camel_case_types)]
pub type cudaError_t = c_int;

/// CUDA 3D grid/block dimension struct (`dim3`).
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Dim3 {
    pub x: u32,
    pub y: u32,
    pub z: u32,
}

// Standard CUDA Driver/Runtime error codes.
pub(crate) const CUDA_SUCCESS: CUresult = 0;
pub(crate) const CUDA_ERROR_INVALID_VALUE: CUresult = 1;
pub(crate) const CUDA_ERROR_OUT_OF_MEMORY: CUresult = 2;
pub(crate) const CUDA_ERROR_NOT_INITIALIZED: CUresult = 3;
pub(crate) const CUDA_ERROR_NO_DEVICE: CUresult = 100;
pub(crate) const CUDA_ERROR_INVALID_DEVICE: CUresult = 101;
pub(crate) const CUDA_ERROR_INVALID_IMAGE: CUresult = 200;
pub(crate) const CUDA_ERROR_INVALID_CONTEXT: CUresult = 201;
pub(crate) const CUDA_ERROR_INVALID_HANDLE: CUresult = 400;
pub(crate) const CUDA_ERROR_NOT_FOUND: CUresult = 500;
pub(crate) const CUDA_ERROR_NOT_READY: CUresult = 600;
pub(crate) const CUDA_ERROR_LAUNCH_FAILED: CUresult = 719;
pub(crate) const CUDA_ERROR_UNKNOWN: CUresult = 999;

// CUDA Runtime API memcpy directions.
const CUDA_MEMCPY_HOST_TO_HOST: c_int = 0;
const CUDA_MEMCPY_HOST_TO_DEVICE: c_int = 1;
const CUDA_MEMCPY_DEVICE_TO_HOST: c_int = 2;
const CUDA_MEMCPY_DEVICE_TO_DEVICE: c_int = 3;
const CUDA_MEMCPY_DEFAULT: c_int = 4;

// CUDA Runtime API fatbin wrapper magic (`__fatBinC_Wrapper_t`).
const FATBINC_MAGIC: u32 = 0x4662_43B1;
const MAX_FATBIN_BYTES: usize = 64 * 1024 * 1024;

// Driver launch `extra` option tags.
const CU_LAUNCH_PARAM_END: usize = 0x00;
const CU_LAUNCH_PARAM_BUFFER_POINTER: usize = 0x01;
const CU_LAUNCH_PARAM_BUFFER_SIZE: usize = 0x02;

// CUDA device attribute enums (subset returned meaningfully).
const CU_DEVICE_ATTRIBUTE_MAX_THREADS_PER_BLOCK: c_int = 1;
const CU_DEVICE_ATTRIBUTE_MAX_BLOCK_DIM_X: c_int = 2;
const CU_DEVICE_ATTRIBUTE_MAX_BLOCK_DIM_Y: c_int = 3;
const CU_DEVICE_ATTRIBUTE_MAX_BLOCK_DIM_Z: c_int = 4;
const CU_DEVICE_ATTRIBUTE_MAX_GRID_DIM_X: c_int = 5;
const CU_DEVICE_ATTRIBUTE_MAX_GRID_DIM_Y: c_int = 6;
const CU_DEVICE_ATTRIBUTE_MAX_GRID_DIM_Z: c_int = 7;
const CU_DEVICE_ATTRIBUTE_MAX_SHARED_MEMORY_PER_BLOCK: c_int = 8;
const CU_DEVICE_ATTRIBUTE_WARP_SIZE: c_int = 10;
const CU_DEVICE_ATTRIBUTE_MAX_REGISTERS_PER_BLOCK: c_int = 12;
const CU_DEVICE_ATTRIBUTE_CLOCK_RATE: c_int = 13;
const CU_DEVICE_ATTRIBUTE_MULTIPROCESSOR_COUNT: c_int = 16;
const CU_DEVICE_ATTRIBUTE_COMPUTE_MODE: c_int = 20;
const CU_DEVICE_ATTRIBUTE_CONCURRENT_KERNELS: c_int = 31;
const CU_DEVICE_ATTRIBUTE_MEMORY_CLOCK_RATE: c_int = 36;
const CU_DEVICE_ATTRIBUTE_GLOBAL_MEMORY_BUS_WIDTH: c_int = 37;
const CU_DEVICE_ATTRIBUTE_MAX_THREADS_PER_MULTIPROCESSOR: c_int = 39;
const CU_DEVICE_ATTRIBUTE_UNIFIED_ADDRESSING: c_int = 41;
const CU_DEVICE_ATTRIBUTE_COMPUTE_CAPABILITY_MAJOR: c_int = 75;
const CU_DEVICE_ATTRIBUTE_COMPUTE_CAPABILITY_MINOR: c_int = 76;
const CU_DEVICE_ATTRIBUTE_MAX_SHARED_MEMORY_PER_BLOCK_OPTIN: c_int = 97;

// Advertised CUDA version (default 13.5, overridable via ELYSIAN_CUDA_VK_DRIVER_VERSION)
// and synthetic SM capability (8.0).
pub(crate) const REPORTED_CC_MAJOR: c_int = 8;
pub(crate) const REPORTED_CC_MINOR: c_int = 0;

/// Key identifying a specialized compiled Vulkan compute pipeline.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct PipelineKey {
    func_id: u64,
    block_dim: [u32; 3],
    shared_mem_bytes: u32,
}

/// Lightweight launch metadata retained per compiled pipeline without keeping
/// the compiled SPIR-V binary resident in host RAM.
struct KernelLaunchMeta {
    push_constant_size: u32,
    storage_binding_count: u32,
    params: Vec<ParamBinding>,
}

struct CompiledPipelineEntry {
    pipeline_id: u64,
    meta: Arc<KernelLaunchMeta>,
}

struct RegisteredHostFn {
    module_id: u64,
    entry_name: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[allow(dead_code)]
struct CallConfig {
    grid: Dim3,
    block: Dim3,
    shared_mem: usize,
    stream_id: u64,
}

pub(crate) struct InnerRuntime {
    pub(crate) state: RuntimeState,
    pub(crate) backend: Option<VulkanBackend>,
    pub(crate) parsed_modules: BTreeMap<u64, PtxModule>,
    pub(crate) pipelines: BTreeMap<PipelineKey, CompiledPipelineEntry>,
    pub(crate) host_functions: BTreeMap<usize, RegisteredHostFn>,
    pub(crate) call_stack: Vec<CallConfig>,
    pub(crate) ctx_stack: abi_types::CtxStack,
    pub(crate) primary_ctx_flags: BTreeMap<i32, u32>,
    pub(crate) host_allocs: abi_types::HostAllocTable,
    pub(crate) stream_priorities: BTreeMap<u64, c_int>,
    pub(crate) linkers: BTreeMap<u64, abi_types::LinkerState>,
    pub(crate) next_linker_id: u64,
    pub(crate) active_device: c_int,
    pub(crate) epoch: Instant,
}

impl InnerRuntime {
    fn new() -> Self {
        Self {
            state: RuntimeState::new(),
            backend: None,
            parsed_modules: BTreeMap::new(),
            pipelines: BTreeMap::new(),
            host_functions: BTreeMap::new(),
            call_stack: Vec::new(),
            ctx_stack: abi_types::CtxStack::new(),
            primary_ctx_flags: BTreeMap::new(),
            host_allocs: abi_types::HostAllocTable::new(),
            stream_priorities: BTreeMap::new(),
            linkers: BTreeMap::new(),
            next_linker_id: 1,
            active_device: 0,
            epoch: Instant::now(),
        }
    }

    pub(crate) fn now_ns(&self) -> u64 {
        self.epoch.elapsed().as_nanos().min(u64::MAX as u128) as u64
    }

    pub(crate) fn set_last_error(&mut self, err: CUresult) -> CUresult {
        // Per-thread error state matches CUDA Runtime semantics and prevents
        // concurrent threads (including parallel tests) from clobbering each other.
        LAST_ERROR.with(|slot| slot.set(err as u32));
        err
    }

    pub(crate) fn ensure_initialized(&mut self) -> Result<(), CUresult> {
        if self.state.is_initialized() {
            return Ok(());
        }
        let backend = VulkanBackend::init().map_err(|_| CUDA_ERROR_NO_DEVICE)?;
        let count = backend.device_count().min(i32::MAX as usize) as i32;
        if count <= 0 {
            return Err(CUDA_ERROR_NO_DEVICE);
        }
        self.state.init(count);
        self.backend = Some(backend);
        Ok(())
    }

    fn ensure_context(&mut self) -> Result<(), CUresult> {
        self.ensure_initialized()?;
        if self.state.current_context().is_none() {
            let ctx = self
                .state
                .retain_primary_context(0)
                .map_err(map_state_err)?;
            self.state.set_current_context(ctx).map_err(map_state_err)?;
        }
        Ok(())
    }

    fn load_module_bytes(&mut self, image_bytes: &[u8]) -> Result<u64, CUresult> {
        self.ensure_context()?;
        let ptx_src = extract_ptx_from_image(image_bytes).map_err(|_| CUDA_ERROR_INVALID_IMAGE)?;
        let module = parse_ptx(&ptx_src).map_err(|_| CUDA_ERROR_INVALID_IMAGE)?;
        let entry_names: Vec<String> = module.entries.iter().map(|e| e.name.clone()).collect();
        let mod_id = self
            .state
            .load_module(ptx_src, entry_names)
            .map_err(map_state_err)?;
        self.parsed_modules.insert(mod_id, module);
        Ok(mod_id)
    }

    fn unload_module(&mut self, mod_id: u64) -> Result<(), CUresult> {
        let dead_funcs: Vec<u64> = self
            .state
            .functions
            .iter()
            .filter(|(_, f)| f.module_id == mod_id)
            .map(|(&id, _)| id)
            .collect();
        self.state.unload_module(mod_id).map_err(map_state_err)?;
        self.parsed_modules.remove(&mod_id);
        self.host_functions.retain(|_, v| v.module_id != mod_id);
        let dead_keys: Vec<PipelineKey> = self
            .pipelines
            .keys()
            .copied()
            .filter(|k| dead_funcs.contains(&k.func_id))
            .collect();
        if let Some(backend) = self.backend.as_mut() {
            for key in dead_keys {
                if let Some(entry) = self.pipelines.remove(&key) {
                    backend.destroy_pipeline(entry.pipeline_id);
                }
            }
        } else {
            for key in dead_keys {
                self.pipelines.remove(&key);
            }
        }
        Ok(())
    }

    fn get_or_compile_pipeline(
        &mut self,
        func_id: u64,
        block_dim: [u32; 3],
        shared_mem_bytes: u32,
    ) -> Result<(u64, Arc<KernelLaunchMeta>), CUresult> {
        let key = PipelineKey {
            func_id,
            block_dim,
            shared_mem_bytes,
        };
        if let Some(entry) = self.pipelines.get(&key) {
            return Ok((entry.pipeline_id, Arc::clone(&entry.meta)));
        }
        let func = self
            .state
            .functions
            .get(&func_id)
            .ok_or(CUDA_ERROR_INVALID_HANDLE)?
            .clone();
        let module = self
            .parsed_modules
            .get(&func.module_id)
            .ok_or(CUDA_ERROR_INVALID_HANDLE)?;
        let kernel = compile_entry(
            module,
            &func.entry_name,
            CompileOptions {
                local_size: block_dim,
                dynamic_shared_bytes: shared_mem_bytes,
            },
        )
        .map_err(|e| {
            debug_log(&format!("compile_entry({}) failed: {e:?}", func.entry_name));
            CUDA_ERROR_LAUNCH_FAILED
        })?;
        if let Ok(dump_dir) = std::env::var("ELYSIAN_CUDA_VK_DUMP_SPV_DIR")
            && !dump_dir.is_empty()
        {
            let path = std::path::Path::new(&dump_dir).join(format!(
                "{}_{}x{}x{}.spv",
                func.entry_name, block_dim[0], block_dim[1], block_dim[2]
            ));
            let mut bytes = Vec::with_capacity(kernel.spirv_words.len() * 4);
            for w in &kernel.spirv_words {
                bytes.extend_from_slice(&w.to_le_bytes());
            }
            let _ = std::fs::create_dir_all(&dump_dir);
            if let Err(e) = std::fs::write(&path, &bytes) {
                debug_log(&format!("failed to dump SPIR-V {}: {e}", path.display()));
            }
        }
        let backend = self.backend.as_mut().ok_or(CUDA_ERROR_NOT_INITIALIZED)?;
        // `elysian-cuda-vk-core::spirv` emits `OpEntryPoint GLCompute %main "main"`.
        let pipeline_id = backend
            .create_pipeline(
                &kernel.spirv_words,
                "main",
                kernel.storage_binding_count,
                kernel.push_constant_size,
            )
            .map_err(|e| {
                debug_log(&format!("create_pipeline({}) failed: {e}", func.entry_name));
                CUDA_ERROR_LAUNCH_FAILED
            })?;
        let meta = Arc::new(KernelLaunchMeta {
            push_constant_size: kernel.push_constant_size,
            storage_binding_count: kernel.storage_binding_count,
            params: kernel.params,
        });
        self.pipelines.insert(
            key,
            CompiledPipelineEntry {
                pipeline_id,
                meta: Arc::clone(&meta),
            },
        );
        Ok((pipeline_id, meta))
    }

    /// Reads device bytes for `cuMemcpyDtoH_v2` / `cudaMemcpy`.
    fn copy_dtoh(&self, src_ptr: CUdeviceptr, dst: &mut [u8]) -> Result<(), CUresult> {
        if dst.is_empty() {
            return Ok(());
        }
        let res = self
            .state
            .memory
            .resolve_range(src_ptr, dst.len() as u64)
            .map_err(map_state_err)?;
        let backend = self.backend.as_ref().ok_or(CUDA_ERROR_NOT_INITIALIZED)?;
        backend
            .copy_dtoh(res.alloc_id, res.offset_bytes as usize, dst)
            .map_err(|_| CUDA_ERROR_INVALID_VALUE)
    }

    /// Writes device bytes for `cuMemcpyHtoD_v2` / `cudaMemcpy`.
    fn copy_htod(&self, dst_ptr: CUdeviceptr, src: &[u8]) -> Result<(), CUresult> {
        if src.is_empty() {
            return Ok(());
        }
        let res = self
            .state
            .memory
            .resolve_range(dst_ptr, src.len() as u64)
            .map_err(map_state_err)?;
        let backend = self.backend.as_ref().ok_or(CUDA_ERROR_NOT_INITIALIZED)?;
        backend
            .copy_htod(res.alloc_id, res.offset_bytes as usize, src)
            .map_err(|_| CUDA_ERROR_INVALID_VALUE)
    }

    fn copy_dtod(
        &self,
        dst_ptr: CUdeviceptr,
        src_ptr: CUdeviceptr,
        len: usize,
    ) -> Result<(), CUresult> {
        if len == 0 {
            return Ok(());
        }
        let src_res = self
            .state
            .memory
            .resolve_range(src_ptr, len as u64)
            .map_err(map_state_err)?;
        let dst_res = self
            .state
            .memory
            .resolve_range(dst_ptr, len as u64)
            .map_err(map_state_err)?;
        let backend = self.backend.as_ref().ok_or(CUDA_ERROR_NOT_INITIALIZED)?;
        backend
            .copy_dtod(
                src_res.alloc_id,
                src_res.offset_bytes,
                dst_res.alloc_id,
                dst_res.offset_bytes,
                len as u64,
            )
            .map_err(|_| CUDA_ERROR_INVALID_VALUE)
    }
}

fn debug_log(msg: &str) {
    if std::env::var_os("ELYSIAN_CUDA_VK_DEBUG").is_some() {
        eprintln!("[elysian-cuda-vk] {msg}");
    }
}

fn runtime() -> &'static Mutex<InnerRuntime> {
    static INSTANCE: OnceLock<Mutex<InnerRuntime>> = OnceLock::new();
    INSTANCE.get_or_init(|| Mutex::new(InnerRuntime::new()))
}

pub(crate) fn lock_rt() -> std::sync::MutexGuard<'static, InnerRuntime> {
    runtime()
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

pub(crate) const fn map_state_err(err: StateError) -> CUresult {
    match err {
        StateError::InvalidSize | StateError::OutOfBounds | StateError::InvalidFd => {
            CUDA_ERROR_INVALID_VALUE
        }
        StateError::OutOfMemory | StateError::Overlap => CUDA_ERROR_OUT_OF_MEMORY,
        StateError::InvalidHandle => CUDA_ERROR_INVALID_HANDLE,
        StateError::InvalidState => CUDA_ERROR_NOT_READY,
    }
}

pub(crate) const fn error_name_cstr(err: CUresult) -> &'static CStr {
    match err {
        CUDA_SUCCESS => c"CUDA_SUCCESS",
        CUDA_ERROR_INVALID_VALUE => c"CUDA_ERROR_INVALID_VALUE",
        CUDA_ERROR_OUT_OF_MEMORY => c"CUDA_ERROR_OUT_OF_MEMORY",
        CUDA_ERROR_NOT_INITIALIZED => c"CUDA_ERROR_NOT_INITIALIZED",
        CUDA_ERROR_NO_DEVICE => c"CUDA_ERROR_NO_DEVICE",
        CUDA_ERROR_INVALID_DEVICE => c"CUDA_ERROR_INVALID_DEVICE",
        CUDA_ERROR_INVALID_IMAGE => c"CUDA_ERROR_INVALID_IMAGE",
        CUDA_ERROR_INVALID_CONTEXT => c"CUDA_ERROR_INVALID_CONTEXT",
        abi_types::CUDA_ERROR_INVALID_PTX => c"CUDA_ERROR_INVALID_PTX",
        CUDA_ERROR_INVALID_HANDLE => c"CUDA_ERROR_INVALID_HANDLE",
        CUDA_ERROR_NOT_FOUND => c"CUDA_ERROR_NOT_FOUND",
        CUDA_ERROR_NOT_READY => c"CUDA_ERROR_NOT_READY",
        CUDA_ERROR_LAUNCH_FAILED => c"CUDA_ERROR_LAUNCH_FAILED",
        abi_types::CUDA_ERROR_NOT_SUPPORTED => c"CUDA_ERROR_NOT_SUPPORTED",
        abi_types::CUDA_ERROR_STREAM_CAPTURE_UNSUPPORTED => {
            c"CUDA_ERROR_STREAM_CAPTURE_UNSUPPORTED"
        }
        abi_types::CUDA_ERROR_STREAM_CAPTURE_INVALIDATED => {
            c"CUDA_ERROR_STREAM_CAPTURE_INVALIDATED"
        }
        CUDA_ERROR_UNKNOWN => c"CUDA_ERROR_UNKNOWN",
        _ => c"CUDA_ERROR_UNKNOWN",
    }
}

pub(crate) const fn error_string_cstr(err: CUresult) -> &'static CStr {
    match err {
        CUDA_SUCCESS => c"no error",
        CUDA_ERROR_INVALID_VALUE => c"invalid argument",
        CUDA_ERROR_OUT_OF_MEMORY => c"out of memory",
        CUDA_ERROR_NOT_INITIALIZED => c"initialization error",
        CUDA_ERROR_NO_DEVICE => c"no CUDA-capable device is detected",
        CUDA_ERROR_INVALID_DEVICE => c"invalid device ordinal",
        CUDA_ERROR_INVALID_IMAGE => c"device kernel image is invalid",
        CUDA_ERROR_INVALID_CONTEXT => c"invalid device context",
        CUDA_ERROR_INVALID_HANDLE => c"invalid resource handle",
        CUDA_ERROR_NOT_FOUND => c"named symbol not found",
        CUDA_ERROR_NOT_READY => c"device not ready",
        CUDA_ERROR_LAUNCH_FAILED => c"unspecified launch failure",
        CUDA_ERROR_UNKNOWN => c"unknown error",
        _ => c"unknown error",
    }
}

#[inline]
pub(crate) fn handle_to_ptr(id: u64) -> *mut c_void {
    ptr::without_provenance_mut(id as usize)
}

#[inline]
pub(crate) fn ptr_to_handle(ptr: *mut c_void) -> u64 {
    ptr.addr() as u64
}

/// Reads either an NVIDIA fatbin (`0xBA55ED50`) or NUL-terminated PTX string
/// from a caller-provided image pointer.
///
/// # Safety
/// `image` must point to either a valid NVIDIA fatbin header with at least
/// `16 + fat_size` readable bytes, or a NUL-terminated PTX text buffer.
unsafe fn read_image_slice(image: *const c_void) -> Result<Vec<u8>, CUresult> {
    if image.is_null() {
        return Err(CUDA_ERROR_INVALID_VALUE);
    }
    let bytes = image.cast::<u8>();
    let mut magic_buf = [0u8; 4];
    // SAFETY: Caller guarantees `image` points to at least 4 readable bytes.
    unsafe { ptr::copy_nonoverlapping(bytes, magic_buf.as_mut_ptr(), 4) };
    let magic = u32::from_le_bytes(magic_buf);
    if magic == NV_FATBIN_MAGIC {
        let mut hdr = [0u8; 16];
        // SAFETY: Valid fatbin header is 16 bytes (magic + version + header_size + fat_size).
        unsafe { ptr::copy_nonoverlapping(bytes, hdr.as_mut_ptr(), 16) };
        let header_size = u16::from_le_bytes([hdr[6], hdr[7]]) as usize;
        let fat_size = u64::from_le_bytes([
            hdr[8], hdr[9], hdr[10], hdr[11], hdr[12], hdr[13], hdr[14], hdr[15],
        ]) as usize;
        let total = header_size
            .checked_add(fat_size)
            .ok_or(CUDA_ERROR_INVALID_IMAGE)?;
        if header_size < 16 || total > MAX_FATBIN_BYTES {
            return Err(CUDA_ERROR_INVALID_IMAGE);
        }
        // SAFETY: Bounded fatbin length checked against MAX_FATBIN_BYTES.
        let slice = unsafe { core::slice::from_raw_parts(bytes, total) };
        return Ok(slice.to_vec());
    }
    // Treat as NUL-terminated PTX text (bounded scan to MAX_PTX_BYTES).
    let mut len = 0usize;
    while len < MAX_PTX_BYTES {
        // SAFETY: Reading until NUL terminator within MAX_PTX_BYTES bound.
        if unsafe { *bytes.add(len) } == 0 {
            break;
        }
        len += 1;
    }
    if len == MAX_PTX_BYTES || len == 0 {
        return Err(CUDA_ERROR_INVALID_IMAGE);
    }
    // SAFETY: `len` bytes up to NUL terminator were read above.
    let slice = unsafe { core::slice::from_raw_parts(bytes, len) };
    Ok(slice.to_vec())
}

/// Shared launch implementation for both `cuLaunchKernel` and `cudaLaunchKernel`.
///
/// # Safety
/// `kernel_params` (if non-null) must contain pointers matching `CompiledKernel`'s
/// parameter layout; `extra` (if non-null) must follow CUDA's `CU_LAUNCH_PARAM_*`
/// tag/value protocol.
unsafe fn launch_kernel_impl(
    rt: &mut InnerRuntime,
    func_id: u64,
    grid_dim: [u32; 3],
    block_dim: [u32; 3],
    shared_mem_bytes: u32,
    kernel_params: *mut *mut c_void,
    extra: *mut *mut c_void,
) -> CUresult {
    if grid_dim.contains(&0) || block_dim.contains(&0) {
        return CUDA_ERROR_INVALID_VALUE;
    }
    let (pipeline_id, kernel) =
        match rt.get_or_compile_pipeline(func_id, block_dim, shared_mem_bytes) {
            Ok(p) => p,
            Err(e) => return e,
        };

    // Optional flat argument buffer via `extra` (`CU_LAUNCH_PARAM_BUFFER_POINTER`).
    let mut extra_buf_ptr: *const u8 = ptr::null();
    let mut extra_buf_len: usize = 0;
    if kernel_params.is_null() && !extra.is_null() {
        let mut idx = 0usize;
        loop {
            // SAFETY: `extra` is a CU_LAUNCH_PARAM_END-terminated pointer array.
            let tag = unsafe { *extra.add(idx) } as usize;
            if tag == CU_LAUNCH_PARAM_END {
                break;
            } else if tag == CU_LAUNCH_PARAM_BUFFER_POINTER {
                // SAFETY: Value pointer follows the tag.
                extra_buf_ptr = unsafe { (*extra.add(idx + 1)).cast::<u8>() };
                idx += 2;
            } else if tag == CU_LAUNCH_PARAM_BUFFER_SIZE {
                // SAFETY: Value points to a `size_t` buffer length.
                let sz_ptr = unsafe { (*extra.add(idx + 1)).cast::<usize>() };
                if !sz_ptr.is_null() {
                    // SAFETY: Non-null caller-supplied `size_t` pointer.
                    extra_buf_len = unsafe { *sz_ptr };
                }
                idx += 2;
            } else {
                idx += 1;
            }
        }
    }

    let mut stack_bindings = [(0u64, 0u64, 0u64); 16];
    let mut heap_bindings = Vec::new();
    let n_bind = kernel.storage_binding_count as usize;
    let bindings: &mut [(u64, u64, u64)] = if n_bind <= stack_bindings.len() {
        &mut stack_bindings[..n_bind]
    } else {
        heap_bindings.resize(n_bind, (0, 0, 0));
        &mut heap_bindings[..n_bind]
    };

    let mut stack_push = [0u8; 128];
    let mut heap_push = Vec::new();
    let n_push = kernel.push_constant_size as usize;
    let push: &mut [u8] = if n_push <= stack_push.len() {
        &mut stack_push[..n_push]
    } else {
        heap_push.resize(n_push, 0u8);
        &mut heap_push[..n_push]
    };

    for param in &kernel.params {
        let raw_ptr: *const u8 = if !kernel_params.is_null() {
            // SAFETY: Caller supplies one pointer per declared kernel parameter.
            let p = unsafe { *kernel_params.add(param.param_index) };
            if p.is_null() {
                return CUDA_ERROR_INVALID_VALUE;
            }
            p.cast::<u8>()
        } else if !extra_buf_ptr.is_null() {
            let end = (param.byte_offset as usize).saturating_add(param.byte_size as usize);
            if end > extra_buf_len {
                return CUDA_ERROR_INVALID_VALUE;
            }
            // SAFETY: Bounds checked against `extra_buf_len` above.
            unsafe { extra_buf_ptr.add(param.byte_offset as usize) }
        } else {
            return CUDA_ERROR_INVALID_VALUE;
        };

        let dst_start = param.byte_offset as usize;
        let dst_size = param.byte_size as usize;

        if let Some(binding_idx) = param.descriptor_binding {
            if (binding_idx as usize) >= bindings.len() {
                return CUDA_ERROR_LAUNCH_FAILED;
            }
            let mut ptr_bytes = [0u8; 8];
            // SAFETY: Pointer parameters occupy 8 bytes (`CUdeviceptr`).
            unsafe { ptr::copy_nonoverlapping(raw_ptr, ptr_bytes.as_mut_ptr(), 8) };
            let dev_ptr = u64::from_le_bytes(ptr_bytes);
            let resolved = match rt.state.memory.resolve(dev_ptr) {
                Ok(r) => r,
                Err(e) => return map_state_err(e),
            };
            let alloc = match rt.state.memory.get(resolved.base_ptr) {
                Some(a) => a,
                None => return CUDA_ERROR_INVALID_HANDLE,
            };
            // Always bind resolved VkBuffer at offset=0, range=alloc.size to avoid
            // `minStorageBufferOffsetAlignment` issues; pass `offset_bytes` via push constants.
            bindings[binding_idx as usize] = (resolved.alloc_id, 0, alloc.size);
            if let Some(dst) = push.get_mut(dst_start..dst_start.saturating_add(8)) {
                dst.copy_from_slice(&resolved.offset_bytes.to_le_bytes());
            }
        } else if let Some(dst) = push.get_mut(dst_start..dst_start.saturating_add(dst_size)) {
            // SAFETY: Scalar parameter is `dst_size` bytes wide and `dst` has exact length.
            unsafe { ptr::copy_nonoverlapping(raw_ptr, dst.as_mut_ptr(), dst_size) };
        }
    }

    let Some(backend) = rt.backend.as_mut() else {
        return CUDA_ERROR_NOT_INITIALIZED;
    };
    match backend.dispatch(pipeline_id, bindings, push, grid_dim) {
        Ok(()) => CUDA_SUCCESS,
        Err(e) => {
            debug_log(&format!("dispatch(pipeline={pipeline_id}) failed: {e}"));
            CUDA_ERROR_LAUNCH_FAILED
        }
    }
}

// ============================================================================
// CUDA Driver API (37 exported `cu*` symbols)
// ============================================================================

/// 1. `cuInit`
#[unsafe(no_mangle)]
pub extern "C" fn cuInit(flags: c_uint) -> CUresult {
    if flags != 0 {
        return CUDA_ERROR_INVALID_VALUE;
    }
    let mut rt = lock_rt();
    match rt.ensure_initialized() {
        Ok(()) => rt.set_last_error(CUDA_SUCCESS),
        Err(e) => rt.set_last_error(e),
    }
}

/// 2. `cuDriverGetVersion`
///
/// # Safety
/// `driver_version` must be a valid writable pointer.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cuDriverGetVersion(driver_version: *mut c_int) -> CUresult {
    if driver_version.is_null() {
        return CUDA_ERROR_INVALID_VALUE;
    }
    // SAFETY: Non-null caller-supplied output pointer.
    unsafe { *driver_version = abi_version::configured_driver_version() };
    CUDA_SUCCESS
}

/// 3. `cuDeviceGetCount`
///
/// # Safety
/// `count` must be a valid writable pointer.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cuDeviceGetCount(count: *mut c_int) -> CUresult {
    if count.is_null() {
        return CUDA_ERROR_INVALID_VALUE;
    }
    let rt = lock_rt();
    if !rt.state.is_initialized() {
        return CUDA_ERROR_NOT_INITIALIZED;
    }
    // SAFETY: Non-null caller-supplied output pointer.
    unsafe { *count = rt.state.device_count() };
    CUDA_SUCCESS
}

/// 4. `cuDeviceGet`
///
/// # Safety
/// `device` must be a valid writable pointer.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cuDeviceGet(device: *mut CUdevice, ordinal: c_int) -> CUresult {
    if device.is_null() {
        return CUDA_ERROR_INVALID_VALUE;
    }
    let rt = lock_rt();
    if !rt.state.is_initialized() {
        return CUDA_ERROR_NOT_INITIALIZED;
    }
    if ordinal < 0 || ordinal >= rt.state.device_count() {
        return CUDA_ERROR_INVALID_DEVICE;
    }
    // SAFETY: Non-null caller-supplied output pointer.
    unsafe { *device = ordinal };
    CUDA_SUCCESS
}

/// 5. `cuDeviceGetName`
///
/// # Safety
/// `name` must be writable for at least `len` bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cuDeviceGetName(name: *mut c_char, len: c_int, dev: CUdevice) -> CUresult {
    if name.is_null() || len <= 0 {
        return CUDA_ERROR_INVALID_VALUE;
    }
    let rt = lock_rt();
    if !rt.state.is_initialized() {
        return CUDA_ERROR_NOT_INITIALIZED;
    }
    if dev < 0 || dev >= rt.state.device_count() {
        return CUDA_ERROR_INVALID_DEVICE;
    }
    let dev_name = rt
        .backend
        .as_ref()
        .and_then(|b| b.device_infos.get(dev as usize))
        .map(|d| d.name.as_str())
        .unwrap_or("Elysian Vulkan Compute");
    let max_copy = (len as usize - 1).min(dev_name.len());
    // SAFETY: Caller guarantees `name` has capacity `len >= max_copy + 1`.
    unsafe {
        ptr::copy_nonoverlapping(dev_name.as_ptr(), name.cast::<u8>(), max_copy);
        *name.add(max_copy) = 0;
    }
    CUDA_SUCCESS
}

/// 6. `cuDeviceGetAttribute`
///
/// # Safety
/// `pi` must be a valid writable pointer.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cuDeviceGetAttribute(
    pi: *mut c_int,
    attrib: c_int,
    dev: CUdevice,
) -> CUresult {
    if pi.is_null() {
        return CUDA_ERROR_INVALID_VALUE;
    }
    let rt = lock_rt();
    if !rt.state.is_initialized() {
        return CUDA_ERROR_NOT_INITIALIZED;
    }
    if dev < 0 || dev >= rt.state.device_count() {
        return CUDA_ERROR_INVALID_DEVICE;
    }
    let val = match attrib {
        CU_DEVICE_ATTRIBUTE_MAX_THREADS_PER_BLOCK => 1024,
        CU_DEVICE_ATTRIBUTE_MAX_BLOCK_DIM_X => 1024,
        CU_DEVICE_ATTRIBUTE_MAX_BLOCK_DIM_Y => 1024,
        CU_DEVICE_ATTRIBUTE_MAX_BLOCK_DIM_Z => 64,
        CU_DEVICE_ATTRIBUTE_MAX_GRID_DIM_X => 65535,
        CU_DEVICE_ATTRIBUTE_MAX_GRID_DIM_Y => 65535,
        CU_DEVICE_ATTRIBUTE_MAX_GRID_DIM_Z => 65535,
        CU_DEVICE_ATTRIBUTE_MAX_SHARED_MEMORY_PER_BLOCK => 49152,
        CU_DEVICE_ATTRIBUTE_MAX_SHARED_MEMORY_PER_BLOCK_OPTIN => 65536,
        CU_DEVICE_ATTRIBUTE_WARP_SIZE => rt
            .backend
            .as_ref()
            .and_then(|b| b.device_infos.get(dev as usize))
            .map(|d| d.subgroup_size as c_int)
            .filter(|&w| w > 0)
            .unwrap_or(32),
        CU_DEVICE_ATTRIBUTE_MAX_REGISTERS_PER_BLOCK => 65536,
        CU_DEVICE_ATTRIBUTE_CLOCK_RATE => 1_500_000,
        CU_DEVICE_ATTRIBUTE_MULTIPROCESSOR_COUNT => 8,
        CU_DEVICE_ATTRIBUTE_COMPUTE_MODE => 0,
        CU_DEVICE_ATTRIBUTE_CONCURRENT_KERNELS => 1,
        CU_DEVICE_ATTRIBUTE_MEMORY_CLOCK_RATE => 1_000_000,
        CU_DEVICE_ATTRIBUTE_GLOBAL_MEMORY_BUS_WIDTH => 256,
        CU_DEVICE_ATTRIBUTE_MAX_THREADS_PER_MULTIPROCESSOR => 2048,
        CU_DEVICE_ATTRIBUTE_UNIFIED_ADDRESSING => 1,
        CU_DEVICE_ATTRIBUTE_COMPUTE_CAPABILITY_MAJOR => REPORTED_CC_MAJOR,
        CU_DEVICE_ATTRIBUTE_COMPUTE_CAPABILITY_MINOR => REPORTED_CC_MINOR,
        _ => 0,
    };
    // SAFETY: Non-null caller-supplied output pointer.
    unsafe { *pi = val };
    CUDA_SUCCESS
}

/// Return active Vulkan physical-device capabilities (initializing lazily if needed).
pub fn active_vulkan_device_info() -> Option<VulkanDeviceInfo> {
    let mut rt = lock_rt();
    if rt.ensure_initialized().is_err() {
        return None;
    }
    rt.backend.as_ref().map(|b| b.active_device_info().clone())
}

/// Return active buffer counts `(rebar, device_local_staged, host_visible)`.
pub fn vulkan_memory_tier_stats() -> Option<(usize, usize, usize)> {
    let rt = lock_rt();
    rt.backend.as_ref().map(|b| b.memory_tier_stats())
}

/// Return dispatch cache counts `(total_dispatches, descriptor_update_skips)`.
pub fn vulkan_dispatch_cache_stats() -> Option<(u64, u64)> {
    let rt = lock_rt();
    rt.backend.as_ref().map(|b| b.dispatch_cache_stats())
}

/// Persist the active `VkPipelineCache` to `ELYSIAN_CUDA_VK_PIPELINE_CACHE` if configured.
pub fn flush_vulkan_pipeline_cache() -> Option<usize> {
    let rt = lock_rt();
    rt.backend.as_ref().and_then(|b| b.flush_pipeline_cache())
}

/// 7. `cuDeviceTotalMem_v2`
///
/// # Safety
/// `bytes` must be a valid writable pointer.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cuDeviceTotalMem_v2(bytes: *mut usize, dev: CUdevice) -> CUresult {
    if bytes.is_null() {
        return CUDA_ERROR_INVALID_VALUE;
    }
    let rt = lock_rt();
    if !rt.state.is_initialized() {
        return CUDA_ERROR_NOT_INITIALIZED;
    }
    if dev < 0 || dev >= rt.state.device_count() {
        return CUDA_ERROR_INVALID_DEVICE;
    }
    let total = rt
        .backend
        .as_ref()
        .and_then(|b| b.device_infos.get(dev as usize))
        .map(|d| d.total_mem_bytes as usize)
        .unwrap_or(0);
    // SAFETY: Non-null caller-supplied output pointer.
    unsafe { *bytes = total };
    CUDA_SUCCESS
}

/// 8. `cuDeviceComputeCapability`
///
/// # Safety
/// `major` and `minor` must be valid writable pointers.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cuDeviceComputeCapability(
    major: *mut c_int,
    minor: *mut c_int,
    dev: CUdevice,
) -> CUresult {
    if major.is_null() || minor.is_null() {
        return CUDA_ERROR_INVALID_VALUE;
    }
    let rt = lock_rt();
    if !rt.state.is_initialized() {
        return CUDA_ERROR_NOT_INITIALIZED;
    }
    if dev < 0 || dev >= rt.state.device_count() {
        return CUDA_ERROR_INVALID_DEVICE;
    }
    // SAFETY: Non-null caller-supplied output pointers.
    unsafe {
        *major = REPORTED_CC_MAJOR;
        *minor = REPORTED_CC_MINOR;
    }
    CUDA_SUCCESS
}

/// 9. `cuCtxCreate_v2`
///
/// # Safety
/// `pctx` must be a valid writable pointer.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cuCtxCreate_v2(
    pctx: *mut CUcontext,
    flags: c_uint,
    dev: CUdevice,
) -> CUresult {
    if pctx.is_null() {
        return CUDA_ERROR_INVALID_VALUE;
    }
    let mut rt = lock_rt();
    if !rt.state.is_initialized() {
        return CUDA_ERROR_NOT_INITIALIZED;
    }
    match rt.state.create_context(dev, flags) {
        Ok(id) => {
            // SAFETY: Non-null caller-supplied output pointer.
            unsafe { *pctx = handle_to_ptr(id) };
            rt.set_last_error(CUDA_SUCCESS)
        }
        Err(e) => rt.set_last_error(map_state_err(e)),
    }
}

/// 10. `cuCtxDestroy_v2`
#[unsafe(no_mangle)]
pub extern "C" fn cuCtxDestroy_v2(ctx: CUcontext) -> CUresult {
    let mut rt = lock_rt();
    match rt.state.destroy_context(ptr_to_handle(ctx)) {
        Ok(()) => rt.set_last_error(CUDA_SUCCESS),
        Err(e) => rt.set_last_error(map_state_err(e)),
    }
}

/// 11. `cuCtxSynchronize`
#[unsafe(no_mangle)]
pub extern "C" fn cuCtxSynchronize() -> CUresult {
    let mut rt = lock_rt();
    if !rt.state.is_initialized() {
        return CUDA_ERROR_NOT_INITIALIZED;
    }
    if let Some(backend) = rt.backend.as_ref() {
        match backend.sync_device() {
            Ok(()) => rt.set_last_error(CUDA_SUCCESS),
            Err(_) => rt.set_last_error(CUDA_ERROR_LAUNCH_FAILED),
        }
    } else {
        CUDA_ERROR_NOT_INITIALIZED
    }
}

/// 12. `cuCtxGetCurrent`
///
/// # Safety
/// `pctx` must be a valid writable pointer.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cuCtxGetCurrent(pctx: *mut CUcontext) -> CUresult {
    if pctx.is_null() {
        return CUDA_ERROR_INVALID_VALUE;
    }
    let rt = lock_rt();
    let cur = rt.state.current_context().unwrap_or(0);
    // SAFETY: Non-null caller-supplied output pointer.
    unsafe { *pctx = handle_to_ptr(cur) };
    CUDA_SUCCESS
}

/// 13. `cuCtxSetCurrent`
#[unsafe(no_mangle)]
pub extern "C" fn cuCtxSetCurrent(ctx: CUcontext) -> CUresult {
    let mut rt = lock_rt();
    match rt.state.set_current_context(ptr_to_handle(ctx)) {
        Ok(()) => rt.set_last_error(CUDA_SUCCESS),
        Err(e) => rt.set_last_error(map_state_err(e)),
    }
}

/// 14. `cuDevicePrimaryCtxRetain`
///
/// # Safety
/// `pctx` must be a valid writable pointer.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cuDevicePrimaryCtxRetain(pctx: *mut CUcontext, dev: CUdevice) -> CUresult {
    if pctx.is_null() {
        return CUDA_ERROR_INVALID_VALUE;
    }
    let mut rt = lock_rt();
    if !rt.state.is_initialized() {
        return CUDA_ERROR_NOT_INITIALIZED;
    }
    match rt.state.retain_primary_context(dev) {
        Ok(id) => {
            // SAFETY: Non-null caller-supplied output pointer.
            unsafe { *pctx = handle_to_ptr(id) };
            rt.set_last_error(CUDA_SUCCESS)
        }
        Err(e) => rt.set_last_error(map_state_err(e)),
    }
}

/// 15. `cuDevicePrimaryCtxRelease_v2`
#[unsafe(no_mangle)]
pub extern "C" fn cuDevicePrimaryCtxRelease_v2(dev: CUdevice) -> CUresult {
    let mut rt = lock_rt();
    match rt.state.release_primary_context(dev) {
        Ok(()) => rt.set_last_error(CUDA_SUCCESS),
        Err(e) => rt.set_last_error(map_state_err(e)),
    }
}

/// 16. `cuMemAlloc_v2`
///
/// # Safety
/// `dptr` must be a valid writable pointer.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cuMemAlloc_v2(dptr: *mut CUdeviceptr, bytesize: usize) -> CUresult {
    if dptr.is_null() || bytesize == 0 {
        return CUDA_ERROR_INVALID_VALUE;
    }
    let mut rt = lock_rt();
    if let Err(e) = rt.ensure_context() {
        return rt.set_last_error(e);
    }
    let alloc = match rt.state.memory.alloc(bytesize as u64) {
        Ok(a) => a,
        Err(e) => return rt.set_last_error(map_state_err(e)),
    };
    let Some(backend) = rt.backend.as_mut() else {
        let _ = rt.state.memory.free(alloc.base_ptr);
        return rt.set_last_error(CUDA_ERROR_NOT_INITIALIZED);
    };
    if backend.alloc_buffer(alloc.id, alloc.size).is_err() {
        let _ = rt.state.memory.free(alloc.base_ptr);
        return rt.set_last_error(CUDA_ERROR_OUT_OF_MEMORY);
    }
    // SAFETY: Non-null caller-supplied output pointer.
    unsafe { *dptr = alloc.base_ptr };
    rt.set_last_error(CUDA_SUCCESS)
}

/// 17. `cuMemFree_v2`
#[unsafe(no_mangle)]
pub extern "C" fn cuMemFree_v2(dptr: CUdeviceptr) -> CUresult {
    if dptr == 0 {
        return CUDA_SUCCESS;
    }
    let mut rt = lock_rt();
    let alloc = match rt.state.memory.free(dptr) {
        Ok(a) => a,
        Err(e) => return rt.set_last_error(map_state_err(e)),
    };
    if let Some(backend) = rt.backend.as_mut() {
        backend.free_buffer(alloc.id);
    }
    let res = rt.set_last_error(CUDA_SUCCESS);
    drop(rt);
    ml_runtime::on_device_free(dptr);
    res
}

/// 18. `cuMemcpyHtoD_v2`
///
/// # Safety
/// `src_host` must be readable for `byte_count` bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cuMemcpyHtoD_v2(
    dst_device: CUdeviceptr,
    src_host: *const c_void,
    byte_count: usize,
) -> CUresult {
    if byte_count == 0 {
        return CUDA_SUCCESS;
    }
    if src_host.is_null() {
        return CUDA_ERROR_INVALID_VALUE;
    }
    // SAFETY: Caller guarantees `src_host` is readable for `byte_count` bytes.
    let src = unsafe { core::slice::from_raw_parts(src_host.cast::<u8>(), byte_count) };
    let mut rt = lock_rt();
    let r = match rt.copy_htod(dst_device, src) {
        Ok(()) => CUDA_SUCCESS,
        Err(e) => e,
    };
    rt.set_last_error(r)
}

/// 19. `cuMemcpyDtoH_v2`
///
/// # Safety
/// `dst_host` must be writable for `byte_count` bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cuMemcpyDtoH_v2(
    dst_host: *mut c_void,
    src_device: CUdeviceptr,
    byte_count: usize,
) -> CUresult {
    if byte_count == 0 {
        return CUDA_SUCCESS;
    }
    if dst_host.is_null() {
        return CUDA_ERROR_INVALID_VALUE;
    }
    // SAFETY: Caller guarantees `dst_host` is writable for `byte_count` bytes.
    let dst = unsafe { core::slice::from_raw_parts_mut(dst_host.cast::<u8>(), byte_count) };
    let mut rt = lock_rt();
    let r = match rt.copy_dtoh(src_device, dst) {
        Ok(()) => CUDA_SUCCESS,
        Err(e) => e,
    };
    rt.set_last_error(r)
}

/// 20. `cuMemcpyDtoD_v2`
#[unsafe(no_mangle)]
pub extern "C" fn cuMemcpyDtoD_v2(
    dst_device: CUdeviceptr,
    src_device: CUdeviceptr,
    byte_count: usize,
) -> CUresult {
    let mut rt = lock_rt();
    let r = match rt.copy_dtod(dst_device, src_device, byte_count) {
        Ok(()) => CUDA_SUCCESS,
        Err(e) => e,
    };
    rt.set_last_error(r)
}

/// 21. `cuMemsetD8_v2`
#[unsafe(no_mangle)]
pub extern "C" fn cuMemsetD8_v2(dst_device: CUdeviceptr, uc: c_uchar, n: usize) -> CUresult {
    if n == 0 {
        return CUDA_SUCCESS;
    }
    let mut rt = lock_rt();
    let res = match rt.state.memory.resolve_range(dst_device, n as u64) {
        Ok(r) => r,
        Err(e) => return rt.set_last_error(map_state_err(e)),
    };
    let r = match rt.backend.as_ref() {
        Some(b) => b
            .memset_d8(res.alloc_id, res.offset_bytes as usize, uc, n)
            .map(|()| CUDA_SUCCESS)
            .unwrap_or(CUDA_ERROR_INVALID_VALUE),
        None => CUDA_ERROR_NOT_INITIALIZED,
    };
    rt.set_last_error(r)
}

/// 22. `cuMemsetD32_v2`
#[unsafe(no_mangle)]
pub extern "C" fn cuMemsetD32_v2(dst_device: CUdeviceptr, ui: c_uint, n: usize) -> CUresult {
    if n == 0 {
        return CUDA_SUCCESS;
    }
    let Some(byte_len) = n.checked_mul(4) else {
        return CUDA_ERROR_INVALID_VALUE;
    };
    let mut rt = lock_rt();
    let res = match rt.state.memory.resolve_range(dst_device, byte_len as u64) {
        Ok(r) => r,
        Err(e) => return rt.set_last_error(map_state_err(e)),
    };
    let r = match rt.backend.as_ref() {
        Some(b) => b
            .memset_d32(res.alloc_id, res.offset_bytes as usize, ui, n)
            .map(|()| CUDA_SUCCESS)
            .unwrap_or(CUDA_ERROR_INVALID_VALUE),
        None => CUDA_ERROR_NOT_INITIALIZED,
    };
    rt.set_last_error(r)
}

/// 23. `cuModuleLoadData`
///
/// # Safety
/// `module` must be writable; `image` must point to a valid fatbin or PTX string.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cuModuleLoadData(module: *mut CUmodule, image: *const c_void) -> CUresult {
    if module.is_null() || image.is_null() {
        return CUDA_ERROR_INVALID_VALUE;
    }
    // SAFETY: Caller supplies valid fatbin or NUL-terminated PTX image.
    let bytes = match unsafe { read_image_slice(image) } {
        Ok(b) => b,
        Err(e) => return e,
    };
    let mut rt = lock_rt();
    match rt.load_module_bytes(&bytes) {
        Ok(id) => {
            // SAFETY: Non-null caller-supplied output pointer.
            unsafe { *module = handle_to_ptr(id) };
            rt.set_last_error(CUDA_SUCCESS)
        }
        Err(e) => rt.set_last_error(e),
    }
}

/// 24. `cuModuleLoadDataEx`
///
/// # Safety
/// Same requirements as [`cuModuleLoadData`]; JIT option arrays are accepted
/// and ignored because compilation is pure-Rust PTX -> SPIR-V 1.5.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cuModuleLoadDataEx(
    module: *mut CUmodule,
    image: *const c_void,
    _num_options: c_uint,
    _options: *mut c_int,
    _option_values: *mut *mut c_void,
) -> CUresult {
    // SAFETY: Forwarded directly to `cuModuleLoadData`.
    unsafe { cuModuleLoadData(module, image) }
}

/// 25. `cuModuleUnload`
#[unsafe(no_mangle)]
pub extern "C" fn cuModuleUnload(hmod: CUmodule) -> CUresult {
    let mut rt = lock_rt();
    match rt.unload_module(ptr_to_handle(hmod)) {
        Ok(()) => rt.set_last_error(CUDA_SUCCESS),
        Err(e) => rt.set_last_error(e),
    }
}

/// 26. `cuModuleGetFunction`
///
/// # Safety
/// `hfunc` must be writable; `name` must be a valid NUL-terminated C string.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cuModuleGetFunction(
    hfunc: *mut CUfunction,
    hmod: CUmodule,
    name: *const c_char,
) -> CUresult {
    if hfunc.is_null() || name.is_null() {
        return CUDA_ERROR_INVALID_VALUE;
    }
    // SAFETY: Caller supplies a NUL-terminated kernel symbol name.
    let Ok(entry_name) = unsafe { CStr::from_ptr(name) }.to_str() else {
        return CUDA_ERROR_INVALID_VALUE;
    };
    let mut rt = lock_rt();
    match rt.state.get_function(ptr_to_handle(hmod), entry_name) {
        Ok(id) => {
            // SAFETY: Non-null caller-supplied output pointer.
            unsafe { *hfunc = handle_to_ptr(id) };
            rt.set_last_error(CUDA_SUCCESS)
        }
        Err(_) => rt.set_last_error(CUDA_ERROR_NOT_FOUND),
    }
}

/// 27. `cuLaunchKernel`
///
/// # Safety
/// `kernel_params` or `extra` must match the target kernel's parameter layout.
#[unsafe(no_mangle)]
#[allow(clippy::too_many_arguments)]
pub unsafe extern "C" fn cuLaunchKernel(
    f: CUfunction,
    grid_dim_x: c_uint,
    grid_dim_y: c_uint,
    grid_dim_z: c_uint,
    block_dim_x: c_uint,
    block_dim_y: c_uint,
    block_dim_z: c_uint,
    shared_mem_bytes: c_uint,
    _h_stream: CUstream,
    kernel_params: *mut *mut c_void,
    extra: *mut *mut c_void,
) -> CUresult {
    let mut rt = lock_rt();
    // SAFETY: Caller guarantees parameter array matches the compiled kernel signature.
    let r = unsafe {
        launch_kernel_impl(
            &mut rt,
            ptr_to_handle(f),
            [grid_dim_x, grid_dim_y, grid_dim_z],
            [block_dim_x, block_dim_y, block_dim_z],
            shared_mem_bytes,
            kernel_params,
            extra,
        )
    };
    rt.set_last_error(r)
}

/// 28. `cuStreamCreate`
///
/// # Safety
/// `ph_stream` must be a valid writable pointer.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cuStreamCreate(ph_stream: *mut CUstream, flags: c_uint) -> CUresult {
    if ph_stream.is_null() {
        return CUDA_ERROR_INVALID_VALUE;
    }
    let mut rt = lock_rt();
    match rt.state.create_stream(flags) {
        Ok(id) => {
            // SAFETY: Non-null caller-supplied output pointer.
            unsafe { *ph_stream = handle_to_ptr(id) };
            rt.set_last_error(CUDA_SUCCESS)
        }
        Err(e) => rt.set_last_error(map_state_err(e)),
    }
}

/// 29. `cuStreamDestroy_v2`
#[unsafe(no_mangle)]
pub extern "C" fn cuStreamDestroy_v2(h_stream: CUstream) -> CUresult {
    let mut rt = lock_rt();
    match rt.state.destroy_stream(ptr_to_handle(h_stream)) {
        Ok(()) => rt.set_last_error(CUDA_SUCCESS),
        Err(e) => rt.set_last_error(map_state_err(e)),
    }
}

/// 30. `cuStreamSynchronize`
#[unsafe(no_mangle)]
pub extern "C" fn cuStreamSynchronize(_h_stream: CUstream) -> CUresult {
    cuCtxSynchronize()
}

/// 31. `cuEventCreate`
///
/// # Safety
/// `ph_event` must be a valid writable pointer.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cuEventCreate(ph_event: *mut CUevent, flags: c_uint) -> CUresult {
    if ph_event.is_null() {
        return CUDA_ERROR_INVALID_VALUE;
    }
    let mut rt = lock_rt();
    match rt.state.create_event(flags) {
        Ok(id) => {
            // SAFETY: Non-null caller-supplied output pointer.
            unsafe { *ph_event = handle_to_ptr(id) };
            rt.set_last_error(CUDA_SUCCESS)
        }
        Err(e) => rt.set_last_error(map_state_err(e)),
    }
}

/// 32. `cuEventDestroy_v2`
#[unsafe(no_mangle)]
pub extern "C" fn cuEventDestroy_v2(h_event: CUevent) -> CUresult {
    let mut rt = lock_rt();
    match rt.state.destroy_event(ptr_to_handle(h_event)) {
        Ok(()) => rt.set_last_error(CUDA_SUCCESS),
        Err(e) => rt.set_last_error(map_state_err(e)),
    }
}

/// 33. `cuEventRecord`
#[unsafe(no_mangle)]
pub extern "C" fn cuEventRecord(h_event: CUevent, _h_stream: CUstream) -> CUresult {
    let mut rt = lock_rt();
    if let Some(backend) = rt.backend.as_ref() {
        let _ = backend.sync_device();
    }
    let now = rt.now_ns();
    match rt.state.record_event(ptr_to_handle(h_event), now) {
        Ok(()) => rt.set_last_error(CUDA_SUCCESS),
        Err(e) => rt.set_last_error(map_state_err(e)),
    }
}

/// 34. `cuEventSynchronize`
#[unsafe(no_mangle)]
pub extern "C" fn cuEventSynchronize(h_event: CUevent) -> CUresult {
    let rt = lock_rt();
    let id = ptr_to_handle(h_event);
    if !rt.state.events.contains_key(&id) {
        return CUDA_ERROR_INVALID_HANDLE;
    }
    if let Some(backend) = rt.backend.as_ref() {
        return backend
            .sync_device()
            .map(|()| CUDA_SUCCESS)
            .unwrap_or(CUDA_ERROR_LAUNCH_FAILED);
    }
    CUDA_SUCCESS
}

/// 35. `cuEventElapsedTime`
///
/// # Safety
/// `p_milliseconds` must be a valid writable pointer.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cuEventElapsedTime(
    p_milliseconds: *mut f32,
    h_start: CUevent,
    h_end: CUevent,
) -> CUresult {
    if p_milliseconds.is_null() {
        return CUDA_ERROR_INVALID_VALUE;
    }
    let rt = lock_rt();
    match rt
        .state
        .event_elapsed_ms(ptr_to_handle(h_start), ptr_to_handle(h_end))
    {
        Ok(ms) => {
            // SAFETY: Non-null caller-supplied output pointer.
            unsafe { *p_milliseconds = ms };
            CUDA_SUCCESS
        }
        Err(e) => map_state_err(e),
    }
}

/// 36. `cuGetErrorString`
///
/// # Safety
/// `p_str` must be a valid writable pointer.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cuGetErrorString(error: CUresult, p_str: *mut *const c_char) -> CUresult {
    if p_str.is_null() {
        return CUDA_ERROR_INVALID_VALUE;
    }
    // SAFETY: Non-null caller-supplied output pointer; static NUL-terminated string.
    unsafe { *p_str = error_string_cstr(error).as_ptr() };
    CUDA_SUCCESS
}

/// 37. `cuGetErrorName`
///
/// # Safety
/// `p_str` must be a valid writable pointer.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cuGetErrorName(error: CUresult, p_str: *mut *const c_char) -> CUresult {
    if p_str.is_null() {
        return CUDA_ERROR_INVALID_VALUE;
    }
    // SAFETY: Non-null caller-supplied output pointer; static NUL-terminated string.
    unsafe { *p_str = error_name_cstr(error).as_ptr() };
    CUDA_SUCCESS
}

// ============================================================================
// CUDA Runtime API (18 exported `cuda*` / `__cuda*` symbols)
// ============================================================================

/// 1. `cudaGetDeviceCount`
///
/// # Safety
/// `count` must be a valid writable pointer.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cudaGetDeviceCount(count: *mut c_int) -> cudaError_t {
    if count.is_null() {
        return CUDA_ERROR_INVALID_VALUE;
    }
    let mut rt = lock_rt();
    if let Err(e) = rt.ensure_initialized() {
        return rt.set_last_error(e);
    }
    // SAFETY: Non-null caller-supplied output pointer.
    unsafe { *count = rt.state.device_count() };
    rt.set_last_error(CUDA_SUCCESS)
}

/// 2. `cudaGetDeviceProperties`
///
/// Populates a version-aware `cudaDeviceProp` struct selected from
/// [`abi_version::configured_driver_version`]: full 1008-byte
/// [`abi_version::CudaDevicePropV13`] for CUDA 13.x, full 1032-byte
/// [`abi_types::CudaDeviceProp`] for CUDA 12.x, or the 368-byte common prefix
/// (through `major`/`minor`) for CUDA 10.x/11.x.
///
/// # Safety
/// `prop` must be a valid writable `cudaDeviceProp` buffer for the active ABI version.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cudaGetDeviceProperties(prop: *mut c_void, device: c_int) -> cudaError_t {
    if prop.is_null() {
        return CUDA_ERROR_INVALID_VALUE;
    }
    let mut rt = lock_rt();
    if let Err(e) = rt.ensure_initialized() {
        return rt.set_last_error(e);
    }
    if device < 0 || device >= rt.state.device_count() {
        return rt.set_last_error(CUDA_ERROR_INVALID_DEVICE);
    }
    let (dev_name, total_mem, vendor_id, warp_size) = rt
        .backend
        .as_ref()
        .and_then(|b| b.device_infos.get(device as usize))
        .map(|d| {
            (
                d.name.as_str(),
                d.total_mem_bytes as usize,
                d.vendor_id,
                d.subgroup_size.max(32) as c_int,
            )
        })
        .unwrap_or(("Elysian Vulkan Compute", 0, 0, 32));

    let base = prop.cast::<u8>();
    let abi = abi_version::select_abi_version(abi_version::configured_driver_version());
    match abi {
        abi_version::CudaAbiVersion::V13 => {
            let typed = abi_version::populate_device_prop_v13(
                device, dev_name, total_mem, vendor_id, warp_size,
            );
            let src_bytes: *const u8 = (&raw const typed).cast::<u8>();
            // SAFETY: Caller supplies a CUDA 13.x `cudaDeviceProp` buffer (1008 bytes).
            unsafe {
                ptr::copy_nonoverlapping(src_bytes, base, abi_version::CUDA_DEVICE_PROP_SIZE_V13);
            }
        }
        abi_version::CudaAbiVersion::V12 => {
            let typed = populate_device_prop_v12(device, dev_name, total_mem, vendor_id, warp_size);
            let src_bytes: *const u8 = (&raw const typed).cast::<u8>();
            // SAFETY: Caller supplies a CUDA 12.x `cudaDeviceProp` buffer (1032 bytes).
            unsafe {
                ptr::copy_nonoverlapping(src_bytes, base, abi_version::CUDA_DEVICE_PROP_SIZE_V12);
            }
        }
        _ => {
            let typed = populate_device_prop_v12(device, dev_name, total_mem, vendor_id, warp_size);
            let src_bytes: *const u8 = (&raw const typed).cast::<u8>();
            // SAFETY: Copy 368-byte prefix covering `name`..`minor` (fits CUDA 10.2/11.x 728B).
            unsafe {
                ptr::copy_nonoverlapping(src_bytes, base, 368);
            }
        }
    }
    rt.set_last_error(CUDA_SUCCESS)
}

/// `cudaGetDeviceProperties_v2` (CUDA 12.x symbol alias, 1032-byte layout).
///
/// # Safety
/// `prop` must be a valid writable CUDA 12.x `cudaDeviceProp` buffer (1032 bytes).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cudaGetDeviceProperties_v2(
    prop: *mut c_void,
    device: c_int,
) -> cudaError_t {
    if prop.is_null() {
        return CUDA_ERROR_INVALID_VALUE;
    }
    let mut rt = lock_rt();
    if let Err(e) = rt.ensure_initialized() {
        return rt.set_last_error(e);
    }
    if device < 0 || device >= rt.state.device_count() {
        return rt.set_last_error(CUDA_ERROR_INVALID_DEVICE);
    }
    let (dev_name, total_mem, vendor_id, warp_size) = rt
        .backend
        .as_ref()
        .and_then(|b| b.device_infos.get(device as usize))
        .map(|d| {
            (
                d.name.as_str(),
                d.total_mem_bytes as usize,
                d.vendor_id,
                d.subgroup_size.max(32) as c_int,
            )
        })
        .unwrap_or(("Elysian Vulkan Compute", 0, 0, 32));
    let typed = populate_device_prop_v12(device, dev_name, total_mem, vendor_id, warp_size);
    let src_bytes: *const u8 = (&raw const typed).cast::<u8>();
    // SAFETY: Caller supplies a CUDA 12.x `cudaDeviceProp` buffer (1032 bytes).
    unsafe {
        ptr::copy_nonoverlapping(
            src_bytes,
            prop.cast::<u8>(),
            abi_version::CUDA_DEVICE_PROP_SIZE_V12,
        );
    }
    rt.set_last_error(CUDA_SUCCESS)
}

fn populate_device_prop_v12(
    device: c_int,
    dev_name: &str,
    total_mem: usize,
    vendor_id: u32,
    warp_size: c_int,
) -> abi_types::CudaDeviceProp {
    let mut typed = abi_types::CudaDeviceProp::default();
    let n = dev_name.len().min(abi_types::CUDA_DEVICE_PROP_NAME_LEN - 1);
    typed.name[..n].copy_from_slice(&dev_name.as_bytes()[..n]);
    typed.uuid = abi_types::compute_device_uuid(device, vendor_id);
    typed.total_global_mem = total_mem;
    typed.shared_mem_per_block = 49152;
    typed.regs_per_block = 65536;
    typed.warp_size = warp_size;
    typed.mem_pitch = usize::MAX;
    typed.max_threads_per_block = 1024;
    typed.max_threads_dim = [1024, 1024, 64];
    typed.max_grid_size = [65535, 65535, 65535];
    typed.major = REPORTED_CC_MAJOR;
    typed.minor = REPORTED_CC_MINOR;
    typed
}

/// 3. `cudaMalloc`
///
/// # Safety
/// `dev_ptr` must be a valid writable pointer.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cudaMalloc(dev_ptr: *mut *mut c_void, size: usize) -> cudaError_t {
    if dev_ptr.is_null() {
        return CUDA_ERROR_INVALID_VALUE;
    }
    let mut d: CUdeviceptr = 0;
    // SAFETY: `d` is a valid stack pointer.
    let r = unsafe { cuMemAlloc_v2(&mut d, size) };
    if r == CUDA_SUCCESS {
        // SAFETY: Non-null caller-supplied output pointer.
        unsafe { *dev_ptr = d as usize as *mut c_void };
    }
    r
}

/// 4. `cudaFree`
#[unsafe(no_mangle)]
pub extern "C" fn cudaFree(dev_ptr: *mut c_void) -> cudaError_t {
    cuMemFree_v2(dev_ptr as usize as CUdeviceptr)
}

/// 5. `cudaMemcpy`
///
/// # Safety
/// `dst` and `src` must be valid for `count` bytes in their respective host or
/// device address spaces according to `kind`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cudaMemcpy(
    dst: *mut c_void,
    src: *const c_void,
    count: usize,
    kind: c_int,
) -> cudaError_t {
    if count == 0 {
        return CUDA_SUCCESS;
    }
    if dst.is_null() || src.is_null() {
        return CUDA_ERROR_INVALID_VALUE;
    }
    match kind {
        CUDA_MEMCPY_HOST_TO_HOST => {
            // SAFETY: Caller guarantees non-overlapping/valid host buffers; use copy for safety.
            unsafe { ptr::copy(src.cast::<u8>(), dst.cast::<u8>(), count) };
            lock_rt().set_last_error(CUDA_SUCCESS)
        }
        // SAFETY: Direction matches caller-declared `kind`.
        CUDA_MEMCPY_HOST_TO_DEVICE => unsafe {
            cuMemcpyHtoD_v2(dst as usize as CUdeviceptr, src, count)
        },
        // SAFETY: Direction matches caller-declared `kind`.
        CUDA_MEMCPY_DEVICE_TO_HOST => unsafe {
            cuMemcpyDtoH_v2(dst, src as usize as CUdeviceptr, count)
        },
        CUDA_MEMCPY_DEVICE_TO_DEVICE => cuMemcpyDtoD_v2(
            dst as usize as CUdeviceptr,
            src as usize as CUdeviceptr,
            count,
        ),
        CUDA_MEMCPY_DEFAULT => {
            let mut rt = lock_rt();
            let dst_is_dev = rt.state.memory.resolve(dst as usize as u64).is_ok();
            let src_is_dev = rt.state.memory.resolve(src as usize as u64).is_ok();
            let r = match (dst_is_dev, src_is_dev) {
                (true, true) => rt.copy_dtod(dst as usize as u64, src as usize as u64, count),
                (true, false) => {
                    // SAFETY: `src` is a host buffer of `count` bytes.
                    let slice = unsafe { core::slice::from_raw_parts(src.cast::<u8>(), count) };
                    rt.copy_htod(dst as usize as u64, slice)
                }
                (false, true) => {
                    // SAFETY: `dst` is a host buffer of `count` bytes.
                    let slice = unsafe { core::slice::from_raw_parts_mut(dst.cast::<u8>(), count) };
                    rt.copy_dtoh(src as usize as u64, slice)
                }
                (false, false) => {
                    // SAFETY: Both pointers are host buffers.
                    unsafe { ptr::copy(src.cast::<u8>(), dst.cast::<u8>(), count) };
                    Ok(())
                }
            };
            match r {
                Ok(()) => rt.set_last_error(CUDA_SUCCESS),
                Err(e) => rt.set_last_error(e),
            }
        }
        _ => lock_rt().set_last_error(CUDA_ERROR_INVALID_VALUE),
    }
}

/// 6. `cudaMemset`
#[unsafe(no_mangle)]
pub extern "C" fn cudaMemset(dev_ptr: *mut c_void, value: c_int, count: usize) -> cudaError_t {
    cuMemsetD8_v2(dev_ptr as usize as CUdeviceptr, value as c_uchar, count)
}

/// 7. `cudaDeviceSynchronize`
#[unsafe(no_mangle)]
pub extern "C" fn cudaDeviceSynchronize() -> cudaError_t {
    cuCtxSynchronize()
}

/// 8. `cudaStreamCreate`
///
/// # Safety
/// `p_stream` must be a valid writable pointer.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cudaStreamCreate(p_stream: *mut CUstream) -> cudaError_t {
    // SAFETY: Forwarded to `cuStreamCreate`.
    unsafe { cuStreamCreate(p_stream, 0) }
}

/// 9. `cudaStreamSynchronize`
#[unsafe(no_mangle)]
pub extern "C" fn cudaStreamSynchronize(stream: CUstream) -> cudaError_t {
    cuStreamSynchronize(stream)
}

/// 10. `cudaEventCreate`
///
/// # Safety
/// `event` must be a valid writable pointer.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cudaEventCreate(event: *mut CUevent) -> cudaError_t {
    // SAFETY: Forwarded to `cuEventCreate`.
    unsafe { cuEventCreate(event, 0) }
}

/// 11. `cudaEventRecord`
#[unsafe(no_mangle)]
pub extern "C" fn cudaEventRecord(event: CUevent, stream: CUstream) -> cudaError_t {
    cuEventRecord(event, stream)
}

/// 12. `cudaEventElapsedTime`
///
/// # Safety
/// `ms` must be a valid writable pointer.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cudaEventElapsedTime(
    ms: *mut f32,
    start: CUevent,
    end: CUevent,
) -> cudaError_t {
    // SAFETY: Forwarded to `cuEventElapsedTime`.
    unsafe { cuEventElapsedTime(ms, start, end) }
}

thread_local! {
    static LAST_ERROR: std::cell::Cell<u32> = const { std::cell::Cell::new(CUDA_SUCCESS as u32) };
}

pub(crate) fn peek_last_error() -> cudaError_t {
    LAST_ERROR.with(|slot| slot.get() as cudaError_t)
}

/// 13. `cudaGetLastError`
#[unsafe(no_mangle)]
pub extern "C" fn cudaGetLastError() -> cudaError_t {
    LAST_ERROR.with(|slot| slot.replace(CUDA_SUCCESS as u32) as cudaError_t)
}

/// 14. `cudaGetErrorString`
#[unsafe(no_mangle)]
pub extern "C" fn cudaGetErrorString(error: cudaError_t) -> *const c_char {
    error_string_cstr(error).as_ptr()
}

/// 15. `__cudaRegisterFatBinary`
///
/// Accepts either a CUDA `__fatBinC_Wrapper_t*` (`magic == 0x466243B1`) or a
/// raw fatbin/PTX pointer.
///
/// # Safety
/// `fat_cubin` must point to a valid `__fatBinC_Wrapper_t`, fatbin, or PTX string.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn __cudaRegisterFatBinary(fat_cubin: *const c_void) -> *mut *mut c_void {
    if fat_cubin.is_null() {
        return ptr::null_mut();
    }
    let mut magic_buf = [0u8; 4];
    // SAFETY: Caller supplies at least 4 readable bytes.
    unsafe { ptr::copy_nonoverlapping(fat_cubin.cast::<u8>(), magic_buf.as_mut_ptr(), 4) };
    let magic = u32::from_le_bytes(magic_buf);
    let image_ptr = if magic == FATBINC_MAGIC {
        // struct __fatBinC_Wrapper_t { int magic; int version; const void* data; void* filename; }
        // On LP64 x86_64/aarch64, `data` sits at byte offset 8.
        // SAFETY: Reading the 8-byte `data` field of `__fatBinC_Wrapper_t`.
        let data_ptr_loc = unsafe { fat_cubin.cast::<u8>().add(8).cast::<*const c_void>() };
        // SAFETY: Reading the 8-byte `data` field of `__fatBinC_Wrapper_t`.
        unsafe { *data_ptr_loc }
    } else {
        fat_cubin
    };
    if image_ptr.is_null() {
        return ptr::null_mut();
    }
    // SAFETY: Resolved image pointer points to a valid fatbin or PTX buffer.
    let Ok(bytes) = (unsafe { read_image_slice(image_ptr) }) else {
        return ptr::null_mut();
    };
    let mut rt = lock_rt();
    match rt.load_module_bytes(&bytes) {
        Ok(mod_id) => mod_id as usize as *mut *mut c_void,
        Err(_) => ptr::null_mut(),
    }
}

/// 16. `__cudaRegisterFunction`
///
/// # Safety
/// `device_name` must be a valid NUL-terminated kernel symbol string.
#[unsafe(no_mangle)]
#[allow(clippy::too_many_arguments)]
pub unsafe extern "C" fn __cudaRegisterFunction(
    fat_cubin_handle: *mut *mut c_void,
    host_fun: *const c_char,
    _device_fun: *mut c_char,
    device_name: *const c_char,
    _thread_limit: c_int,
    _tid: *mut c_void,
    _bid: *mut c_void,
    _bdim: *mut c_void,
    _gdim: *mut c_void,
    _w_size: *mut c_int,
) {
    if fat_cubin_handle.is_null() || host_fun.is_null() || device_name.is_null() {
        return;
    }
    // SAFETY: Caller supplies a NUL-terminated device function symbol name.
    let Ok(name) = unsafe { CStr::from_ptr(device_name) }.to_str() else {
        return;
    };
    let mut rt = lock_rt();
    rt.host_functions.insert(
        host_fun as usize,
        RegisteredHostFn {
            module_id: fat_cubin_handle as usize as u64,
            entry_name: name.to_owned(),
        },
    );
}

/// 17. `__cudaPushCallConfiguration`
#[unsafe(no_mangle)]
pub extern "C" fn __cudaPushCallConfiguration(
    grid_dim: Dim3,
    block_dim: Dim3,
    shared_mem: usize,
    stream: CUstream,
) -> c_uint {
    let mut rt = lock_rt();
    rt.call_stack.push(CallConfig {
        grid: grid_dim,
        block: block_dim,
        shared_mem,
        stream_id: ptr_to_handle(stream),
    });
    0
}

/// 18. `cudaLaunchKernel`
///
/// # Safety
/// `args` must match the parameter layout of the registered kernel `func`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cudaLaunchKernel(
    func: *const c_void,
    grid_dim: Dim3,
    block_dim: Dim3,
    args: *mut *mut c_void,
    shared_mem: usize,
    stream: CUstream,
) -> cudaError_t {
    if func.is_null() {
        return CUDA_ERROR_INVALID_VALUE;
    }
    let mut rt = lock_rt();
    let (module_id, entry_name) = match rt.host_functions.get(&(func as usize)) {
        Some(reg) => (reg.module_id, reg.entry_name.clone()),
        None => return rt.set_last_error(CUDA_ERROR_NOT_FOUND),
    };
    let func_id = match rt.state.get_function(module_id, &entry_name) {
        Ok(id) => id,
        Err(_) => return rt.set_last_error(CUDA_ERROR_NOT_FOUND),
    };
    let _ = stream;
    // SAFETY: Caller supplies `args` matching the kernel's parameter layout.
    let r = unsafe {
        launch_kernel_impl(
            &mut rt,
            func_id,
            [grid_dim.x, grid_dim.y, grid_dim.z],
            [block_dim.x, block_dim.y, block_dim.z],
            shared_mem.min(u32::MAX as usize) as u32,
            args,
            ptr::null_mut(),
        )
    };
    rt.set_last_error(r)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn error_strings_and_names_non_empty() {
        for code in [
            CUDA_SUCCESS,
            CUDA_ERROR_INVALID_VALUE,
            CUDA_ERROR_OUT_OF_MEMORY,
            CUDA_ERROR_NOT_INITIALIZED,
            CUDA_ERROR_NO_DEVICE,
            CUDA_ERROR_INVALID_DEVICE,
            CUDA_ERROR_INVALID_IMAGE,
            CUDA_ERROR_INVALID_CONTEXT,
            CUDA_ERROR_INVALID_HANDLE,
            CUDA_ERROR_NOT_FOUND,
            CUDA_ERROR_NOT_READY,
            CUDA_ERROR_LAUNCH_FAILED,
            CUDA_ERROR_UNKNOWN,
        ] {
            let mut name_ptr: *const c_char = ptr::null();
            let mut str_ptr: *const c_char = ptr::null();
            // SAFETY: Stack output pointers are valid.
            unsafe {
                assert_eq!(cuGetErrorName(code, &mut name_ptr), CUDA_SUCCESS);
                assert_eq!(cuGetErrorString(code, &mut str_ptr), CUDA_SUCCESS);
                assert!(!CStr::from_ptr(name_ptr).to_bytes().is_empty());
                assert!(!CStr::from_ptr(str_ptr).to_bytes().is_empty());
            }
            assert!(!cudaGetErrorString(code).is_null());
        }
    }

    #[test]
    fn driver_version_and_last_error_roundtrip() {
        let mut ver: c_int = 0;
        // SAFETY: Stack output pointer is valid.
        unsafe { assert_eq!(cuDriverGetVersion(&mut ver), CUDA_SUCCESS) };
        assert_eq!(ver, abi_version::configured_driver_version());

        lock_rt().set_last_error(CUDA_ERROR_INVALID_VALUE);
        assert_eq!(cudaGetLastError(), CUDA_ERROR_INVALID_VALUE);
        assert_eq!(cudaGetLastError(), CUDA_SUCCESS);

        // Error state is strictly isolated per host thread.
        lock_rt().set_last_error(CUDA_ERROR_INVALID_VALUE);
        let worker_err = std::thread::spawn(|| cudaGetLastError()).join().unwrap();
        assert_eq!(worker_err, CUDA_SUCCESS);
        assert_eq!(cudaGetLastError(), CUDA_ERROR_INVALID_VALUE);
        assert_eq!(cudaGetLastError(), CUDA_SUCCESS);
    }

    #[test]
    fn push_call_config_saves_state() {
        let rc = __cudaPushCallConfiguration(
            Dim3 { x: 4, y: 2, z: 1 },
            Dim3 { x: 64, y: 1, z: 1 },
            256,
            ptr::null_mut(),
        );
        assert_eq!(rc, 0);
        let mut rt = lock_rt();
        let popped = rt.call_stack.pop().unwrap();
        assert_eq!(popped.grid, Dim3 { x: 4, y: 2, z: 1 });
        assert_eq!(popped.block, Dim3 { x: 64, y: 1, z: 1 });
        assert_eq!(popped.shared_mem, 256);
    }

    #[test]
    fn read_image_slice_parses_nul_terminated_ptx() {
        let ptx = c".version 8.0\n.target sm_80\n.address_size 64\n";
        // SAFETY: `ptx` is NUL-terminated static CStr.
        let bytes = unsafe { read_image_slice(ptx.as_ptr().cast::<c_void>()) }.unwrap();
        assert_eq!(bytes, ptx.to_bytes());
    }
}
