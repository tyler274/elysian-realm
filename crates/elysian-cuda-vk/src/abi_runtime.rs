//! Extended CUDA Runtime API (`cuda*` / `__cuda*`) exports.
//!
//! Graph capture, graph execution, and unified memory runtime exports live in
//! [`crate::ml_runtime`] and are not duplicated here.

use core::ffi::{c_char, c_int, c_uint, c_void};

use crate::abi_driver::{
    cuEventQuery, cuMemFreeHost, cuMemGetInfo_v2, cuMemHostAlloc, cuMemcpyDtoDAsync_v2,
    cuMemcpyDtoHAsync_v2, cuMemcpyHtoDAsync_v2, cuMemsetD8Async,
    cuOccupancyMaxActiveBlocksPerMultiprocessor, cuStreamQuery, cuStreamWaitEvent,
};
use crate::{
    CUDA_ERROR_INVALID_DEVICE, CUDA_ERROR_INVALID_VALUE, CUDA_ERROR_NOT_FOUND, CUDA_SUCCESS,
    CUdeviceptr, CUevent, CUfunction, CUstream, Dim3, cuDeviceGetAttribute, cuEventDestroy_v2,
    cuEventSynchronize, cuModuleUnload, cuStreamCreate, cuStreamDestroy_v2, cudaError_t,
    error_name_cstr, lock_rt, ptr_to_handle,
};

// CUDA Runtime API memcpy directions.
const CUDA_MEMCPY_HOST_TO_HOST: c_int = 0;
const CUDA_MEMCPY_HOST_TO_DEVICE: c_int = 1;
const CUDA_MEMCPY_DEVICE_TO_HOST: c_int = 2;
const CUDA_MEMCPY_DEVICE_TO_DEVICE: c_int = 3;
const CUDA_MEMCPY_DEFAULT: c_int = 4;

/// `cudaSetDevice`
#[unsafe(no_mangle)]
pub extern "C" fn cudaSetDevice(device: c_int) -> cudaError_t {
    let mut rt = lock_rt();
    if let Err(e) = rt.ensure_initialized() {
        return rt.set_last_error(e);
    }
    if device < 0 || device >= rt.state.device_count() {
        return rt.set_last_error(CUDA_ERROR_INVALID_DEVICE);
    }
    rt.active_device = device;
    rt.set_last_error(CUDA_SUCCESS)
}

/// `cudaGetDevice`
///
/// # Safety
/// `device` must be a valid writable pointer.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cudaGetDevice(device: *mut c_int) -> cudaError_t {
    if device.is_null() {
        return CUDA_ERROR_INVALID_VALUE;
    }
    let mut rt = lock_rt();
    if let Err(e) = rt.ensure_initialized() {
        return rt.set_last_error(e);
    }
    // SAFETY: Non-null caller-supplied output pointer.
    unsafe { *device = rt.active_device };
    rt.set_last_error(CUDA_SUCCESS)
}

/// `cudaRuntimeGetVersion`
///
/// # Safety
/// `runtime_version` must be a valid writable pointer.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cudaRuntimeGetVersion(runtime_version: *mut c_int) -> cudaError_t {
    if runtime_version.is_null() {
        return CUDA_ERROR_INVALID_VALUE;
    }
    // SAFETY: Non-null caller-supplied output pointer.
    unsafe { *runtime_version = crate::abi_version::configured_driver_version() };
    CUDA_SUCCESS
}

/// `cudaDriverGetVersion`
///
/// # Safety
/// `driver_version` must be a valid writable pointer.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cudaDriverGetVersion(driver_version: *mut c_int) -> cudaError_t {
    if driver_version.is_null() {
        return CUDA_ERROR_INVALID_VALUE;
    }
    // SAFETY: Non-null caller-supplied output pointer.
    unsafe { *driver_version = crate::abi_version::configured_driver_version() };
    CUDA_SUCCESS
}

/// `cudaDeviceReset`
#[unsafe(no_mangle)]
pub extern "C" fn cudaDeviceReset() -> cudaError_t {
    let mut rt = lock_rt();
    if let Some(backend) = rt.backend.as_ref() {
        let _ = backend.sync_device();
    }
    let dev = rt.active_device;
    rt.primary_ctx_flags.remove(&dev);
    rt.set_last_error(CUDA_SUCCESS)
}

/// `cudaDeviceGetAttribute`
///
/// # Safety
/// `value` must be a valid writable pointer.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cudaDeviceGetAttribute(
    value: *mut c_int,
    attr: c_int,
    device: c_int,
) -> cudaError_t {
    let mut rt = lock_rt();
    if let Err(e) = rt.ensure_initialized() {
        return rt.set_last_error(e);
    }
    drop(rt);
    // SAFETY: Forwarded to `cuDeviceGetAttribute`.
    unsafe { cuDeviceGetAttribute(value, attr, device) }
}

/// `cudaMemGetInfo`
///
/// # Safety
/// `free` and `total` must be valid writable pointers.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cudaMemGetInfo(free: *mut usize, total: *mut usize) -> cudaError_t {
    let mut rt = lock_rt();
    if let Err(e) = rt.ensure_initialized() {
        return rt.set_last_error(e);
    }
    drop(rt);
    // SAFETY: Forwarded to `cuMemGetInfo_v2`.
    unsafe { cuMemGetInfo_v2(free, total) }
}

/// `cudaMallocHost`
///
/// # Safety
/// `ptr_out` must be a valid writable pointer.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cudaMallocHost(ptr_out: *mut *mut c_void, size: usize) -> cudaError_t {
    // SAFETY: Forwarded to `cuMemHostAlloc` with flags=0.
    unsafe { cuMemHostAlloc(ptr_out, size, 0) }
}

/// `cudaFreeHost`
#[unsafe(no_mangle)]
pub extern "C" fn cudaFreeHost(ptr_val: *mut c_void) -> cudaError_t {
    cuMemFreeHost(ptr_val)
}

/// `cudaHostAlloc`
///
/// # Safety
/// `p_host` must be a valid writable pointer.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cudaHostAlloc(
    p_host: *mut *mut c_void,
    size: usize,
    flags: c_uint,
) -> cudaError_t {
    // SAFETY: Forwarded to `cuMemHostAlloc`.
    unsafe { cuMemHostAlloc(p_host, size, flags) }
}

/// `cudaMemcpyAsync`
///
/// # Safety
/// `dst` and `src` must be valid for `count` bytes in their respective spaces.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cudaMemcpyAsync(
    dst: *mut c_void,
    src: *const c_void,
    count: usize,
    kind: c_int,
    stream: CUstream,
) -> cudaError_t {
    if count == 0 {
        return CUDA_SUCCESS;
    }
    if dst.is_null() || src.is_null() {
        return CUDA_ERROR_INVALID_VALUE;
    }
    match kind {
        CUDA_MEMCPY_HOST_TO_HOST => {
            // SAFETY: Caller guarantees valid host buffers for `count` bytes.
            unsafe { core::ptr::copy(src.cast::<u8>(), dst.cast::<u8>(), count) };
            CUDA_SUCCESS
        }
        // SAFETY: Forwarded according to caller-specified direction.
        CUDA_MEMCPY_HOST_TO_DEVICE => unsafe {
            cuMemcpyHtoDAsync_v2(dst as usize as CUdeviceptr, src, count, stream)
        },
        // SAFETY: Forwarded according to caller-specified direction.
        CUDA_MEMCPY_DEVICE_TO_HOST => unsafe {
            cuMemcpyDtoHAsync_v2(dst, src as usize as CUdeviceptr, count, stream)
        },
        CUDA_MEMCPY_DEVICE_TO_DEVICE => cuMemcpyDtoDAsync_v2(
            dst as usize as CUdeviceptr,
            src as usize as CUdeviceptr,
            count,
            stream,
        ),
        // SAFETY: Delegate auto-direction resolution to `cudaMemcpy`.
        CUDA_MEMCPY_DEFAULT => unsafe { crate::cudaMemcpy(dst, src, count, kind) },
        _ => CUDA_ERROR_INVALID_VALUE,
    }
}

/// `cudaMemsetAsync`
#[unsafe(no_mangle)]
pub extern "C" fn cudaMemsetAsync(
    dev_ptr: *mut c_void,
    value: c_int,
    count: usize,
    stream: CUstream,
) -> cudaError_t {
    cuMemsetD8Async(dev_ptr as usize as CUdeviceptr, value as u8, count, stream)
}

/// `cudaStreamCreateWithFlags`
///
/// # Safety
/// `p_stream` must be a valid writable pointer.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cudaStreamCreateWithFlags(
    p_stream: *mut CUstream,
    flags: c_uint,
) -> cudaError_t {
    // SAFETY: Forwarded to `cuStreamCreate`.
    unsafe { cuStreamCreate(p_stream, flags) }
}

/// `cudaStreamDestroy`
#[unsafe(no_mangle)]
pub extern "C" fn cudaStreamDestroy(stream: CUstream) -> cudaError_t {
    cuStreamDestroy_v2(stream)
}

/// `cudaStreamQuery`
#[unsafe(no_mangle)]
pub extern "C" fn cudaStreamQuery(stream: CUstream) -> cudaError_t {
    cuStreamQuery(stream)
}

/// `cudaStreamWaitEvent`
#[unsafe(no_mangle)]
pub extern "C" fn cudaStreamWaitEvent(
    stream: CUstream,
    event: CUevent,
    flags: c_uint,
) -> cudaError_t {
    cuStreamWaitEvent(stream, event, flags)
}

/// `cudaEventDestroy`
#[unsafe(no_mangle)]
pub extern "C" fn cudaEventDestroy(event: CUevent) -> cudaError_t {
    cuEventDestroy_v2(event)
}

/// `cudaEventSynchronize`
#[unsafe(no_mangle)]
pub extern "C" fn cudaEventSynchronize(event: CUevent) -> cudaError_t {
    cuEventSynchronize(event)
}

/// `cudaEventQuery`
#[unsafe(no_mangle)]
pub extern "C" fn cudaEventQuery(event: CUevent) -> cudaError_t {
    cuEventQuery(event)
}

/// `cudaPeekAtLastError`
#[unsafe(no_mangle)]
pub extern "C" fn cudaPeekAtLastError() -> cudaError_t {
    lock_rt().state.last_error as cudaError_t
}

/// `cudaGetErrorName`
#[unsafe(no_mangle)]
pub extern "C" fn cudaGetErrorName(error: cudaError_t) -> *const c_char {
    error_name_cstr(error).as_ptr()
}

/// `cudaOccupancyMaxActiveBlocksPerMultiprocessor`
///
/// # Safety
/// `num_blocks` must be a valid writable pointer.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cudaOccupancyMaxActiveBlocksPerMultiprocessor(
    num_blocks: *mut c_int,
    func: *const c_void,
    block_size: c_int,
    dynamic_smem_size: usize,
) -> cudaError_t {
    let cu_func: CUfunction = if func.is_null() {
        core::ptr::null_mut()
    } else {
        let rt = lock_rt();
        let Some(reg) = rt.host_functions.get(&(func as usize)) else {
            return CUDA_ERROR_NOT_FOUND;
        };
        let (mod_id, entry_name) = (reg.module_id, reg.entry_name.clone());
        drop(rt);
        let mut rt = lock_rt();
        match rt.state.get_function(mod_id, &entry_name) {
            Ok(id) => crate::handle_to_ptr(id),
            Err(_) => return CUDA_ERROR_NOT_FOUND,
        }
    };
    // SAFETY: Forwarded to `cuOccupancyMaxActiveBlocksPerMultiprocessor`.
    unsafe {
        cuOccupancyMaxActiveBlocksPerMultiprocessor(
            num_blocks,
            cu_func,
            block_size,
            dynamic_smem_size,
        )
    }
}

/// `__cudaRegisterFatBinaryEnd` (no-op hook emitted by nvcc 10.1+).
#[unsafe(no_mangle)]
pub extern "C" fn __cudaRegisterFatBinaryEnd(_fat_cubin_handle: *mut *mut c_void) {}

/// `__cudaUnregisterFatBinary`
#[unsafe(no_mangle)]
pub extern "C" fn __cudaUnregisterFatBinary(fat_cubin_handle: *mut *mut c_void) {
    if !fat_cubin_handle.is_null() {
        let _ = cuModuleUnload(fat_cubin_handle.cast::<c_void>());
    }
}

/// `__cudaRegisterVar` (accepted no-op for device symbol registration stubs).
#[unsafe(no_mangle)]
#[allow(clippy::too_many_arguments)]
pub extern "C" fn __cudaRegisterVar(
    _fat_cubin_handle: *mut *mut c_void,
    _host_var: *mut c_char,
    _device_address: *mut c_char,
    _device_name: *const c_char,
    _ext: c_int,
    _size: usize,
    _constant: c_int,
    _global: c_int,
) {
}

/// `__cudaPopCallConfiguration`
///
/// # Safety
/// All four output pointers must be valid writable pointers.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn __cudaPopCallConfiguration(
    grid_dim: *mut Dim3,
    block_dim: *mut Dim3,
    shared_mem: *mut usize,
    stream: *mut CUstream,
) -> cudaError_t {
    if grid_dim.is_null() || block_dim.is_null() || shared_mem.is_null() || stream.is_null() {
        return CUDA_ERROR_INVALID_VALUE;
    }
    let Some(cfg) = lock_rt().call_stack.pop() else {
        return CUDA_ERROR_INVALID_VALUE;
    };
    // SAFETY: Caller supplies valid writable output pointers.
    unsafe {
        *grid_dim = cfg.grid;
        *block_dim = cfg.block;
        *shared_mem = cfg.shared_mem;
        *stream = crate::handle_to_ptr(cfg.stream_id);
    }
    let _ = ptr_to_handle;
    CUDA_SUCCESS
}

#[cfg(test)]
mod tests {
    use super::*;
    use core::ffi::CStr;
    use core::ptr;

    #[test]
    fn runtime_version_peek_error_and_call_config() {
        let mut ver: c_int = 0;
        let mut drv: c_int = 0;
        // SAFETY: Stack output pointers are valid.
        unsafe {
            assert_eq!(cudaRuntimeGetVersion(&mut ver), CUDA_SUCCESS);
            assert_eq!(cudaDriverGetVersion(&mut drv), CUDA_SUCCESS);
        }
        let want_ver = crate::abi_version::configured_driver_version();
        assert_eq!(ver, want_ver);
        assert_eq!(drv, want_ver);

        lock_rt().set_last_error(CUDA_ERROR_INVALID_VALUE);
        assert_eq!(cudaPeekAtLastError(), CUDA_ERROR_INVALID_VALUE);
        assert_eq!(cudaPeekAtLastError(), CUDA_ERROR_INVALID_VALUE);
        assert_eq!(crate::cudaGetLastError(), CUDA_ERROR_INVALID_VALUE);
        assert_eq!(cudaPeekAtLastError(), CUDA_SUCCESS);

        // SAFETY: Static CStr returned by `cudaGetErrorName`.
        let name = unsafe { CStr::from_ptr(cudaGetErrorName(CUDA_SUCCESS)) };
        assert_eq!(name.to_str().unwrap(), "CUDA_SUCCESS");

        let rc = crate::__cudaPushCallConfiguration(
            Dim3 { x: 2, y: 3, z: 4 },
            Dim3 { x: 32, y: 1, z: 1 },
            128,
            ptr::null_mut(),
        );
        assert_eq!(rc, 0);
        let mut g = Dim3 { x: 0, y: 0, z: 0 };
        let mut b = Dim3 { x: 0, y: 0, z: 0 };
        let mut smem = 0usize;
        let mut st: CUstream = ptr::null_mut();
        // SAFETY: Valid stack output pointers.
        unsafe {
            assert_eq!(
                __cudaPopCallConfiguration(&mut g, &mut b, &mut smem, &mut st),
                CUDA_SUCCESS
            );
        }
        assert_eq!(g, Dim3 { x: 2, y: 3, z: 4 });
        assert_eq!(b, Dim3 { x: 32, y: 1, z: 1 });
        assert_eq!(smem, 128);
        assert!(st.is_null());
    }
}
