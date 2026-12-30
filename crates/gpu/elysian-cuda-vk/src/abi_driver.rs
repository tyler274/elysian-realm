//! Extended CUDA Driver API (`cu*`) exports and versioned `cuGetProcAddress` /
//! `cuGetProcAddress_v2` symbol resolver.

use core::ffi::{CStr, c_char, c_int, c_uchar, c_uint, c_void};
use core::ptr;

use crate::abi_cuda13::{
    cuCheckpointOperationComplete, cuDeviceGetCliqueCount, cuDeviceGetCliqueInfo,
    cuDeviceGetFabricClusterUuid, cuFabricCpyBatchAsync, cuGraphAddNode_v3,
    cuGraphNodeSetParams_v2, cuLogicalEndpointAddDevice, cuLogicalEndpointBindAddr,
    cuLogicalEndpointBindMem, cuLogicalEndpointCreate, cuLogicalEndpointDestroy,
    cuLogicalEndpointExport, cuLogicalEndpointGetLimits, cuLogicalEndpointIdRelease,
    cuLogicalEndpointIdReserve, cuLogicalEndpointImport, cuLogicalEndpointQuery,
    cuLogicalEndpointUnbind, cuMemGetLocationInfo, cuStreamBeginRecaptureToGraph,
    cuTensorMapSetAllocationClass,
};
use crate::abi_types::{
    CU_FUNC_ATTRIBUTE_BINARY_VERSION, CU_FUNC_ATTRIBUTE_CACHE_MODE_CA,
    CU_FUNC_ATTRIBUTE_CONST_SIZE_BYTES, CU_FUNC_ATTRIBUTE_LOCAL_SIZE_BYTES,
    CU_FUNC_ATTRIBUTE_MAX_DYNAMIC_SHARED_SIZE_BYTES, CU_FUNC_ATTRIBUTE_MAX_THREADS_PER_BLOCK,
    CU_FUNC_ATTRIBUTE_NUM_REGS, CU_FUNC_ATTRIBUTE_PREFERRED_SHARED_MEMORY_CARVEOUT,
    CU_FUNC_ATTRIBUTE_PTX_VERSION, CU_FUNC_ATTRIBUTE_SHARED_SIZE_BYTES,
    CU_GET_PROC_ADDRESS_SUCCESS, CU_GET_PROC_ADDRESS_SYMBOL_NOT_FOUND,
    CU_GET_PROC_ADDRESS_VERSION_NOT_SUFFICIENT, CU_MEMORYTYPE_DEVICE, CU_MEMORYTYPE_HOST,
    CU_MEMORYTYPE_UNIFIED, CU_POINTER_ATTRIBUTE_BUFFER_ID, CU_POINTER_ATTRIBUTE_CONTEXT,
    CU_POINTER_ATTRIBUTE_DEVICE_ORDINAL, CU_POINTER_ATTRIBUTE_DEVICE_POINTER,
    CU_POINTER_ATTRIBUTE_HOST_POINTER, CU_POINTER_ATTRIBUTE_IS_MANAGED,
    CU_POINTER_ATTRIBUTE_MEMORY_TYPE, CU_POINTER_ATTRIBUTE_RANGE_SIZE,
    CU_POINTER_ATTRIBUTE_RANGE_START_ADDR, CU_STREAM_CAPTURE_STATUS_ACTIVE,
    CU_STREAM_CAPTURE_STATUS_NONE, CUDA_ERROR_NOT_SUPPORTED, CUuuid, LinkerState,
    compute_device_uuid, format_pci_bus_id, occupancy_max_active_blocks, parse_pci_bus_id,
};
use crate::{
    CUDA_ERROR_INVALID_CONTEXT, CUDA_ERROR_INVALID_DEVICE, CUDA_ERROR_INVALID_HANDLE,
    CUDA_ERROR_INVALID_IMAGE, CUDA_ERROR_INVALID_VALUE, CUDA_ERROR_NOT_FOUND,
    CUDA_ERROR_NOT_INITIALIZED, CUDA_ERROR_NOT_READY, CUDA_SUCCESS, CUcontext, CUdevice,
    CUdeviceptr, CUevent, CUfunction, CUgraph, CUgraphExec, CUlinkState, CUmodule, CUresult,
    CUstream, handle_to_ptr, lock_rt, map_state_err, ml_runtime, ptr_to_handle,
};

struct ProcEntry {
    name: &'static str,
    min_version: c_int,
    addr: fn() -> *mut c_void,
}

macro_rules! proc_entry {
    ($sym:ident, $min_ver:expr) => {
        ProcEntry {
            name: stringify!($sym),
            min_version: $min_ver,
            addr: || ($sym as *const ()).cast_mut().cast::<c_void>(),
        }
    };
    ($alias:literal, $sym:ident, $min_ver:expr) => {
        ProcEntry {
            name: $alias,
            min_version: $min_ver,
            addr: || ($sym as *const ()).cast_mut().cast::<c_void>(),
        }
    };
}

/// Complete CUDA Driver API proc-address dispatch table covering all exported
/// `cu*` entry points and unversioned base aliases.
static PROC_TABLE: &[ProcEntry] = &[
    // Initialization & version
    proc_entry!(cuInit, 2000),
    proc_entry!(cuDriverGetVersion, 2020),
    proc_entry!(cuGetProcAddress, 11030),
    proc_entry!(cuGetProcAddress_v2, 12000),
    // Error strings
    proc_entry!(cuGetErrorString, 6000),
    proc_entry!(cuGetErrorName, 6000),
    // Device management
    proc_entry!(cuDeviceGetCount, 2000),
    proc_entry!(cuDeviceGet, 2000),
    proc_entry!(cuDeviceGetName, 2000),
    proc_entry!(cuDeviceGetAttribute, 2000),
    proc_entry!(cuDeviceTotalMem_v2, 3020),
    proc_entry!("cuDeviceTotalMem", cuDeviceTotalMem_v2, 2000),
    proc_entry!(cuDeviceComputeCapability, 2000),
    proc_entry!(cuDeviceGetUuid, 9020),
    proc_entry!(cuDeviceGetUuid_v2, 11040),
    proc_entry!(cuDeviceGetPCIBusId, 4010),
    proc_entry!(cuDeviceGetByPCIBusId, 4010),
    // Primary context
    proc_entry!(cuDevicePrimaryCtxRetain, 7000),
    proc_entry!(cuDevicePrimaryCtxRelease_v2, 11000),
    proc_entry!(
        "cuDevicePrimaryCtxRelease",
        cuDevicePrimaryCtxRelease_v2,
        7000
    ),
    proc_entry!(cuDevicePrimaryCtxGetState, 7000),
    proc_entry!(cuDevicePrimaryCtxSetFlags_v2, 11000),
    proc_entry!(
        "cuDevicePrimaryCtxSetFlags",
        cuDevicePrimaryCtxSetFlags_v2,
        7000
    ),
    proc_entry!(cuDevicePrimaryCtxReset_v2, 11000),
    proc_entry!("cuDevicePrimaryCtxReset", cuDevicePrimaryCtxReset_v2, 7000),
    // Context management
    proc_entry!(cuCtxCreate_v2, 3020),
    proc_entry!("cuCtxCreate", cuCtxCreate_v2, 2000),
    proc_entry!(cuCtxDestroy_v2, 4000),
    proc_entry!("cuCtxDestroy", cuCtxDestroy_v2, 2000),
    proc_entry!(cuCtxSynchronize, 2000),
    proc_entry!(cuCtxGetCurrent, 4000),
    proc_entry!(cuCtxSetCurrent, 4000),
    proc_entry!(cuCtxPushCurrent_v2, 4000),
    proc_entry!("cuCtxPushCurrent", cuCtxPushCurrent_v2, 2000),
    proc_entry!(cuCtxPopCurrent_v2, 4000),
    proc_entry!("cuCtxPopCurrent", cuCtxPopCurrent_v2, 2000),
    proc_entry!(cuCtxGetDevice, 2000),
    proc_entry!(cuCtxGetApiVersion, 3020),
    // Memory management
    proc_entry!(cuMemGetInfo_v2, 3020),
    proc_entry!("cuMemGetInfo", cuMemGetInfo_v2, 2000),
    proc_entry!(cuMemAlloc_v2, 3020),
    proc_entry!("cuMemAlloc", cuMemAlloc_v2, 2000),
    proc_entry!(cuMemFree_v2, 3020),
    proc_entry!("cuMemFree", cuMemFree_v2, 2000),
    proc_entry!(cuMemAllocHost_v2, 3020),
    proc_entry!("cuMemAllocHost", cuMemAllocHost_v2, 2000),
    proc_entry!(cuMemFreeHost, 2000),
    proc_entry!(cuMemHostAlloc, 2020),
    proc_entry!(cuMemAllocManaged, 6000),
    proc_entry!(cuMemPrefetchAsync, 8000),
    proc_entry!(cuMemAdvise, 8000),
    proc_entry!(cuMemGetAddressRange_v2, 3020),
    proc_entry!("cuMemGetAddressRange", cuMemGetAddressRange_v2, 2000),
    proc_entry!(cuPointerGetAttribute, 4000),
    // Copies & memsets
    proc_entry!(cuMemcpyHtoD_v2, 3020),
    proc_entry!("cuMemcpyHtoD", cuMemcpyHtoD_v2, 2000),
    proc_entry!(cuMemcpyDtoH_v2, 3020),
    proc_entry!("cuMemcpyDtoH", cuMemcpyDtoH_v2, 2000),
    proc_entry!(cuMemcpyDtoD_v2, 3020),
    proc_entry!("cuMemcpyDtoD", cuMemcpyDtoD_v2, 2000),
    proc_entry!(cuMemcpyHtoDAsync_v2, 3020),
    proc_entry!("cuMemcpyHtoDAsync", cuMemcpyHtoDAsync_v2, 2000),
    proc_entry!(cuMemcpyDtoHAsync_v2, 3020),
    proc_entry!("cuMemcpyDtoHAsync", cuMemcpyDtoHAsync_v2, 2000),
    proc_entry!(cuMemcpyDtoDAsync_v2, 3020),
    proc_entry!("cuMemcpyDtoDAsync", cuMemcpyDtoDAsync_v2, 2000),
    proc_entry!(cuMemsetD8_v2, 3020),
    proc_entry!("cuMemsetD8", cuMemsetD8_v2, 2000),
    proc_entry!(cuMemsetD32_v2, 3020),
    proc_entry!("cuMemsetD32", cuMemsetD32_v2, 2000),
    proc_entry!(cuMemsetD8Async, 3020),
    proc_entry!(cuMemsetD32Async, 3020),
    // Modules & functions
    proc_entry!(cuModuleLoad, 2000),
    proc_entry!(cuModuleLoadData, 2000),
    proc_entry!(cuModuleLoadDataEx, 2010),
    proc_entry!(cuModuleUnload, 2000),
    proc_entry!(cuModuleGetFunction, 2000),
    proc_entry!(cuModuleGetGlobal_v2, 3020),
    proc_entry!("cuModuleGetGlobal", cuModuleGetGlobal_v2, 2000),
    proc_entry!(cuFuncGetAttribute, 2020),
    proc_entry!(cuLaunchKernel, 4000),
    // Occupancy
    proc_entry!(cuOccupancyMaxActiveBlocksPerMultiprocessor, 6050),
    proc_entry!(cuOccupancyMaxPotentialBlockSize, 6050),
    // Streams & events
    proc_entry!(cuStreamCreate, 2000),
    proc_entry!(cuStreamCreateWithPriority, 5050),
    proc_entry!(cuStreamDestroy_v2, 4000),
    proc_entry!("cuStreamDestroy", cuStreamDestroy_v2, 2000),
    proc_entry!(cuStreamSynchronize, 2000),
    proc_entry!(cuStreamQuery, 2000),
    proc_entry!(cuStreamWaitEvent, 3020),
    proc_entry!(cuEventCreate, 2000),
    proc_entry!(cuEventDestroy_v2, 4000),
    proc_entry!("cuEventDestroy", cuEventDestroy_v2, 2000),
    proc_entry!(cuEventRecord, 2000),
    proc_entry!(cuEventSynchronize, 2000),
    proc_entry!(cuEventQuery, 2000),
    proc_entry!(cuEventElapsedTime, 2000),
    // Graphs & stream capture
    proc_entry!(cuGraphCreate, 10000),
    proc_entry!(cuGraphDestroy, 10000),
    proc_entry!(cuGraphInstantiateWithFlags, 11040),
    proc_entry!(cuGraphLaunch, 10000),
    proc_entry!(cuGraphExecDestroy, 10000),
    proc_entry!(cuStreamBeginCapture_v2, 10010),
    proc_entry!("cuStreamBeginCapture", cuStreamBeginCapture_v2, 10000),
    proc_entry!(cuStreamEndCapture, 10000),
    proc_entry!(cuStreamIsCapturing, 10000),
    // Linker
    proc_entry!(cuLinkCreate_v2, 6050),
    proc_entry!("cuLinkCreate", cuLinkCreate_v2, 5050),
    proc_entry!(cuLinkAddData_v2, 6050),
    proc_entry!("cuLinkAddData", cuLinkAddData_v2, 5050),
    proc_entry!(cuLinkComplete, 5050),
    proc_entry!(cuLinkDestroy, 5050),
    // CUDA 13.5 fail-closed entry points
    proc_entry!(cuCheckpointOperationComplete, 13050),
    proc_entry!(cuDeviceGetCliqueCount, 13050),
    proc_entry!(cuDeviceGetCliqueInfo, 13050),
    proc_entry!(cuDeviceGetFabricClusterUuid, 13050),
    proc_entry!(cuFabricCpyBatchAsync, 13050),
    proc_entry!(cuGraphAddNode_v3, 13050),
    proc_entry!(cuGraphNodeSetParams_v2, 13050),
    proc_entry!(cuLogicalEndpointAddDevice, 13050),
    proc_entry!(cuLogicalEndpointBindAddr, 13050),
    proc_entry!(cuLogicalEndpointBindMem, 13050),
    proc_entry!(cuLogicalEndpointCreate, 13050),
    proc_entry!(cuLogicalEndpointDestroy, 13050),
    proc_entry!(cuLogicalEndpointExport, 13050),
    proc_entry!(cuLogicalEndpointGetLimits, 13050),
    proc_entry!(cuLogicalEndpointIdRelease, 13050),
    proc_entry!(cuLogicalEndpointIdReserve, 13050),
    proc_entry!(cuLogicalEndpointImport, 13050),
    proc_entry!(cuLogicalEndpointQuery, 13050),
    proc_entry!(cuLogicalEndpointUnbind, 13050),
    proc_entry!(cuMemGetLocationInfo, 13050),
    proc_entry!(cuStreamBeginRecaptureToGraph, 13050),
    proc_entry!(cuTensorMapSetAllocationClass, 13050),
];

/// Returns all symbol names exposed through [`cuGetProcAddress_v2`].
pub fn exported_driver_symbol_names() -> Vec<&'static str> {
    PROC_TABLE.iter().map(|e| e.name).collect()
}

/// Pure lookup returning `(status, fn_ptr)` for a Driver API symbol name and version.
pub fn lookup_proc_address(name: &str, cuda_version: c_int) -> (c_int, *mut c_void) {
    for entry in PROC_TABLE {
        if entry.name == name {
            let status = crate::abi_types::proc_version_status(cuda_version, entry.min_version);
            if status != CU_GET_PROC_ADDRESS_SUCCESS {
                return (status, ptr::null_mut());
            }
            return (CU_GET_PROC_ADDRESS_SUCCESS, (entry.addr)());
        }
    }
    (CU_GET_PROC_ADDRESS_SYMBOL_NOT_FOUND, ptr::null_mut())
}

// Re-export existing `lib.rs` symbols into this module's namespace for `proc_entry!`.
use crate::{
    cuCtxCreate_v2, cuCtxDestroy_v2, cuCtxGetCurrent, cuCtxSetCurrent, cuCtxSynchronize,
    cuDeviceComputeCapability, cuDeviceGet, cuDeviceGetAttribute, cuDeviceGetCount,
    cuDeviceGetName, cuDevicePrimaryCtxRelease_v2, cuDevicePrimaryCtxRetain, cuDeviceTotalMem_v2,
    cuDriverGetVersion, cuEventCreate, cuEventDestroy_v2, cuEventElapsedTime, cuEventRecord,
    cuEventSynchronize, cuGetErrorName, cuGetErrorString, cuInit, cuLaunchKernel, cuMemAlloc_v2,
    cuMemFree_v2, cuMemcpyDtoD_v2, cuMemcpyDtoH_v2, cuMemcpyHtoD_v2, cuMemsetD8_v2, cuMemsetD32_v2,
    cuModuleGetFunction, cuModuleLoadData, cuModuleLoadDataEx, cuModuleUnload, cuStreamCreate,
    cuStreamDestroy_v2, cuStreamSynchronize,
};

/// Resolves a CUDA Driver API function pointer by symbol name and version.
///
/// # Safety
/// `symbol` must be a valid NUL-terminated C string; `pfn` must be writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cuGetProcAddress(
    symbol: *const c_char,
    pfn: *mut *mut c_void,
    cuda_version: c_int,
    flags: u64,
) -> CUresult {
    // SAFETY: Forwarded to `cuGetProcAddress_v2` with null status pointer.
    unsafe { cuGetProcAddress_v2(symbol, pfn, cuda_version, flags, ptr::null_mut()) }
}

/// Resolves a CUDA Driver API function pointer by symbol name, version, and
/// optional query status out-parameter.
///
/// # Safety
/// `symbol` must be a valid NUL-terminated C string; `pfn` and non-null
/// `symbol_status` must be writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cuGetProcAddress_v2(
    symbol: *const c_char,
    pfn: *mut *mut c_void,
    cuda_version: c_int,
    _flags: u64,
    symbol_status: *mut c_int,
) -> CUresult {
    if symbol.is_null() || pfn.is_null() {
        return CUDA_ERROR_INVALID_VALUE;
    }
    // SAFETY: Caller supplies a NUL-terminated ASCII symbol name.
    let Ok(name) = unsafe { CStr::from_ptr(symbol) }.to_str() else {
        // SAFETY: Valid caller-supplied output pointers.
        unsafe {
            *pfn = ptr::null_mut();
            if !symbol_status.is_null() {
                *symbol_status = CU_GET_PROC_ADDRESS_SYMBOL_NOT_FOUND;
            }
        }
        return CUDA_ERROR_NOT_FOUND;
    };
    let (status, addr) = lookup_proc_address(name, cuda_version);
    // SAFETY: Caller supplies valid writable output pointers.
    unsafe {
        *pfn = addr;
        if !symbol_status.is_null() {
            *symbol_status = status;
        }
    }
    match status {
        CU_GET_PROC_ADDRESS_SUCCESS => CUDA_SUCCESS,
        CU_GET_PROC_ADDRESS_VERSION_NOT_SUFFICIENT => CUDA_ERROR_NOT_SUPPORTED,
        _ => CUDA_ERROR_NOT_FOUND,
    }
}

/// `cuDeviceGetUuid`
///
/// # Safety
/// `uuid` must be a valid writable pointer to a 16-byte [`CUuuid`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cuDeviceGetUuid(uuid: *mut CUuuid, dev: CUdevice) -> CUresult {
    if uuid.is_null() {
        return CUDA_ERROR_INVALID_VALUE;
    }
    let rt = lock_rt();
    if !rt.state.is_initialized() {
        return CUDA_ERROR_NOT_INITIALIZED;
    }
    if dev < 0 || dev >= rt.state.device_count() {
        return CUDA_ERROR_INVALID_DEVICE;
    }
    let vendor_id = rt
        .backend
        .as_ref()
        .and_then(|b| b.device_infos.get(dev as usize))
        .map(|d| d.vendor_id)
        .unwrap_or(0);
    // SAFETY: Valid caller-supplied output pointer.
    unsafe { *uuid = compute_device_uuid(dev, vendor_id) };
    CUDA_SUCCESS
}

/// `cuDeviceGetUuid_v2`
///
/// # Safety
/// `uuid` must be a valid writable pointer to a 16-byte [`CUuuid`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cuDeviceGetUuid_v2(uuid: *mut CUuuid, dev: CUdevice) -> CUresult {
    // SAFETY: Identical contract to `cuDeviceGetUuid`.
    unsafe { cuDeviceGetUuid(uuid, dev) }
}

/// `cuDeviceGetPCIBusId`
///
/// # Safety
/// `pci_bus_id` must be writable for at least `len` bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cuDeviceGetPCIBusId(
    pci_bus_id: *mut c_char,
    len: c_int,
    dev: CUdevice,
) -> CUresult {
    if pci_bus_id.is_null() || len <= 0 {
        return CUDA_ERROR_INVALID_VALUE;
    }
    let rt = lock_rt();
    if !rt.state.is_initialized() {
        return CUDA_ERROR_NOT_INITIALIZED;
    }
    if dev < 0 || dev >= rt.state.device_count() {
        return CUDA_ERROR_INVALID_DEVICE;
    }
    let s = format_pci_bus_id(dev);
    let max_copy = (len as usize - 1).min(s.len());
    // SAFETY: Caller supplies writable buffer of `len` bytes.
    unsafe {
        ptr::copy_nonoverlapping(s.as_ptr(), pci_bus_id.cast::<u8>(), max_copy);
        *pci_bus_id.add(max_copy) = 0;
    }
    CUDA_SUCCESS
}

/// `cuDeviceGetByPCIBusId`
///
/// # Safety
/// `dev` must be writable and `pci_bus_id` must be a NUL-terminated C string.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cuDeviceGetByPCIBusId(
    dev: *mut CUdevice,
    pci_bus_id: *const c_char,
) -> CUresult {
    if dev.is_null() || pci_bus_id.is_null() {
        return CUDA_ERROR_INVALID_VALUE;
    }
    // SAFETY: Caller supplies a NUL-terminated ASCII string.
    let Ok(s) = unsafe { CStr::from_ptr(pci_bus_id) }.to_str() else {
        return CUDA_ERROR_INVALID_VALUE;
    };
    let Some(ord) = parse_pci_bus_id(s) else {
        return CUDA_ERROR_INVALID_VALUE;
    };
    let rt = lock_rt();
    if !rt.state.is_initialized() {
        return CUDA_ERROR_NOT_INITIALIZED;
    }
    if ord < 0 || ord >= rt.state.device_count() {
        return CUDA_ERROR_INVALID_DEVICE;
    }
    // SAFETY: Non-null caller-supplied output pointer.
    unsafe { *dev = ord };
    CUDA_SUCCESS
}

/// `cuDevicePrimaryCtxGetState`
///
/// # Safety
/// `flags` and `active` must be valid writable pointers.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cuDevicePrimaryCtxGetState(
    dev: CUdevice,
    flags: *mut c_uint,
    active: *mut c_int,
) -> CUresult {
    if flags.is_null() || active.is_null() {
        return CUDA_ERROR_INVALID_VALUE;
    }
    let rt = lock_rt();
    if !rt.state.is_initialized() {
        return CUDA_ERROR_NOT_INITIALIZED;
    }
    if dev < 0 || dev >= rt.state.device_count() {
        return CUDA_ERROR_INVALID_DEVICE;
    }
    let f = rt.primary_ctx_flags.get(&dev).copied().unwrap_or(0);
    let is_active = i32::from(
        rt.state
            .contexts
            .values()
            .any(|c| c.device == dev && c.primary_refcount > 0),
    );
    // SAFETY: Valid caller-supplied output pointers.
    unsafe {
        *flags = f;
        *active = is_active;
    }
    CUDA_SUCCESS
}

/// `cuDevicePrimaryCtxSetFlags_v2`
#[unsafe(no_mangle)]
pub extern "C" fn cuDevicePrimaryCtxSetFlags_v2(dev: CUdevice, flags: c_uint) -> CUresult {
    let mut rt = lock_rt();
    if !rt.state.is_initialized() {
        return CUDA_ERROR_NOT_INITIALIZED;
    }
    if dev < 0 || dev >= rt.state.device_count() {
        return CUDA_ERROR_INVALID_DEVICE;
    }
    rt.primary_ctx_flags.insert(dev, flags);
    rt.set_last_error(CUDA_SUCCESS)
}

/// `cuDevicePrimaryCtxReset_v2`
#[unsafe(no_mangle)]
pub extern "C" fn cuDevicePrimaryCtxReset_v2(dev: CUdevice) -> CUresult {
    let mut rt = lock_rt();
    if !rt.state.is_initialized() {
        return CUDA_ERROR_NOT_INITIALIZED;
    }
    if dev < 0 || dev >= rt.state.device_count() {
        return CUDA_ERROR_INVALID_DEVICE;
    }
    rt.primary_ctx_flags.remove(&dev);
    let _ = rt.state.release_primary_context(dev);
    rt.set_last_error(CUDA_SUCCESS)
}

/// `cuCtxPushCurrent_v2`
#[unsafe(no_mangle)]
pub extern "C" fn cuCtxPushCurrent_v2(ctx: CUcontext) -> CUresult {
    let id = ptr_to_handle(ctx);
    let mut rt = lock_rt();
    if !rt.state.is_initialized() {
        return CUDA_ERROR_NOT_INITIALIZED;
    }
    if let Some(prev) = rt.state.current_context()
        && let Err(e) = rt.ctx_stack.push(prev)
    {
        return rt.set_last_error(e);
    }
    if id != 0
        && let Err(e) = rt.state.set_current_context(id)
    {
        let _ = rt.ctx_stack.pop();
        return rt.set_last_error(map_state_err(e));
    }
    rt.set_last_error(CUDA_SUCCESS)
}

/// `cuCtxPopCurrent_v2`
///
/// # Safety
/// `pctx` (if non-null) must be a valid writable pointer.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cuCtxPopCurrent_v2(pctx: *mut CUcontext) -> CUresult {
    let mut rt = lock_rt();
    let popped = rt.state.current_context().unwrap_or(0);
    if !pctx.is_null() {
        // SAFETY: Non-null caller-supplied output pointer.
        unsafe { *pctx = handle_to_ptr(popped) };
    }
    if let Some(prev) = rt.ctx_stack.pop() {
        let _ = rt.state.set_current_context(prev);
    } else if popped == 0 {
        return rt.set_last_error(CUDA_ERROR_INVALID_CONTEXT);
    }
    rt.set_last_error(CUDA_SUCCESS)
}

/// `cuCtxGetDevice`
///
/// # Safety
/// `device` must be a valid writable pointer.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cuCtxGetDevice(device: *mut CUdevice) -> CUresult {
    if device.is_null() {
        return CUDA_ERROR_INVALID_VALUE;
    }
    let rt = lock_rt();
    if !rt.state.is_initialized() {
        return CUDA_ERROR_NOT_INITIALIZED;
    }
    // SAFETY: Non-null caller-supplied output pointer.
    unsafe { *device = rt.active_device };
    CUDA_SUCCESS
}

/// `cuCtxGetApiVersion`
///
/// # Safety
/// `version` must be a valid writable pointer.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cuCtxGetApiVersion(_ctx: CUcontext, version: *mut c_uint) -> CUresult {
    if version.is_null() {
        return CUDA_ERROR_INVALID_VALUE;
    }
    // SAFETY: Non-null caller-supplied output pointer.
    unsafe { *version = 3020 };
    CUDA_SUCCESS
}

/// `cuMemGetInfo_v2`
///
/// # Safety
/// `free` and `total` must be valid writable pointers.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cuMemGetInfo_v2(free: *mut usize, total: *mut usize) -> CUresult {
    if free.is_null() || total.is_null() {
        return CUDA_ERROR_INVALID_VALUE;
    }
    let rt = lock_rt();
    if !rt.state.is_initialized() {
        return CUDA_ERROR_NOT_INITIALIZED;
    }
    let total_bytes = rt
        .backend
        .as_ref()
        .and_then(|b| b.device_infos.get(rt.active_device as usize))
        .map(|d| d.total_mem_bytes as usize)
        .unwrap_or(0);
    let used = rt.state.memory.total_allocated_bytes() as usize;
    let free_bytes = total_bytes.saturating_sub(used);
    // SAFETY: Non-null caller-supplied output pointers.
    unsafe {
        *free = free_bytes;
        *total = total_bytes;
    }
    CUDA_SUCCESS
}

/// `cuMemAllocHost_v2`
///
/// # Safety
/// `pp` must be a valid writable pointer.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cuMemAllocHost_v2(pp: *mut *mut c_void, bytesize: usize) -> CUresult {
    // SAFETY: Forwarded to `cuMemHostAlloc` with flags=0.
    unsafe { cuMemHostAlloc(pp, bytesize, 0) }
}

/// `cuMemHostAlloc`
///
/// # Safety
/// `pp` must be a valid writable pointer.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cuMemHostAlloc(
    pp: *mut *mut c_void,
    bytesize: usize,
    flags: c_uint,
) -> CUresult {
    if pp.is_null() || bytesize == 0 {
        return CUDA_ERROR_INVALID_VALUE;
    }
    let mut rt = lock_rt();
    match rt.host_allocs.alloc(bytesize, flags) {
        Ok(p) => {
            // SAFETY: Non-null caller-supplied output pointer.
            unsafe { *pp = p };
            rt.set_last_error(CUDA_SUCCESS)
        }
        Err(e) => rt.set_last_error(e),
    }
}

/// `cuMemFreeHost`
#[unsafe(no_mangle)]
pub extern "C" fn cuMemFreeHost(p: *mut c_void) -> CUresult {
    let mut rt = lock_rt();
    match rt.host_allocs.free(p) {
        Ok(()) => rt.set_last_error(CUDA_SUCCESS),
        Err(e) => rt.set_last_error(e),
    }
}

/// `cuMemAllocManaged`
///
/// # Safety
/// `dptr` must be a valid writable pointer.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cuMemAllocManaged(
    dptr: *mut CUdeviceptr,
    bytesize: usize,
    flags: c_uint,
) -> CUresult {
    if dptr.is_null() || bytesize == 0 {
        return CUDA_ERROR_INVALID_VALUE;
    }
    let mut raw: *mut c_void = ptr::null_mut();
    // SAFETY: Stack output pointer is valid.
    let rc = unsafe { ml_runtime::cudaMallocManaged(&mut raw, bytesize, flags) };
    if rc == CUDA_SUCCESS {
        // SAFETY: Non-null caller-supplied output pointer.
        unsafe { *dptr = ptr_to_handle(raw) };
    }
    rc
}

/// `cuMemPrefetchAsync`
#[unsafe(no_mangle)]
pub extern "C" fn cuMemPrefetchAsync(
    dev_ptr: CUdeviceptr,
    count: usize,
    dst_device: CUdevice,
    h_stream: CUstream,
) -> CUresult {
    ml_runtime::cudaMemPrefetchAsync(handle_to_ptr(dev_ptr), count, dst_device, h_stream)
}

/// `cuMemAdvise`
#[unsafe(no_mangle)]
pub extern "C" fn cuMemAdvise(
    dev_ptr: CUdeviceptr,
    count: usize,
    advice: c_int,
    device: CUdevice,
) -> CUresult {
    ml_runtime::cudaMemAdvise(handle_to_ptr(dev_ptr), count, advice, device)
}

/// `cuMemcpyHtoDAsync_v2`
///
/// # Safety
/// `src_host` must be readable for `byte_count` bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cuMemcpyHtoDAsync_v2(
    dst_device: CUdeviceptr,
    src_host: *const c_void,
    byte_count: usize,
    _h_stream: CUstream,
) -> CUresult {
    // SAFETY: Executed synchronously on the single compute queue.
    unsafe { cuMemcpyHtoD_v2(dst_device, src_host, byte_count) }
}

/// `cuMemcpyDtoHAsync_v2`
///
/// # Safety
/// `dst_host` must be writable for `byte_count` bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cuMemcpyDtoHAsync_v2(
    dst_host: *mut c_void,
    src_device: CUdeviceptr,
    byte_count: usize,
    _h_stream: CUstream,
) -> CUresult {
    // SAFETY: Executed synchronously on the single compute queue.
    unsafe { cuMemcpyDtoH_v2(dst_host, src_device, byte_count) }
}

/// `cuMemcpyDtoDAsync_v2`
#[unsafe(no_mangle)]
pub extern "C" fn cuMemcpyDtoDAsync_v2(
    dst_device: CUdeviceptr,
    src_device: CUdeviceptr,
    byte_count: usize,
    _h_stream: CUstream,
) -> CUresult {
    cuMemcpyDtoD_v2(dst_device, src_device, byte_count)
}

/// `cuMemsetD8Async`
#[unsafe(no_mangle)]
pub extern "C" fn cuMemsetD8Async(
    dst_device: CUdeviceptr,
    uc: c_uchar,
    n: usize,
    _h_stream: CUstream,
) -> CUresult {
    cuMemsetD8_v2(dst_device, uc, n)
}

/// `cuMemsetD32Async`
#[unsafe(no_mangle)]
pub extern "C" fn cuMemsetD32Async(
    dst_device: CUdeviceptr,
    ui: c_uint,
    n: usize,
    _h_stream: CUstream,
) -> CUresult {
    cuMemsetD32_v2(dst_device, ui, n)
}

/// `cuMemGetAddressRange_v2`
///
/// # Safety
/// Non-null `pbase` and `psize` must be valid writable pointers.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cuMemGetAddressRange_v2(
    pbase: *mut CUdeviceptr,
    psize: *mut usize,
    dptr: CUdeviceptr,
) -> CUresult {
    let rt = lock_rt();
    let resolved = match rt.state.memory.resolve(dptr) {
        Ok(r) => r,
        Err(_) => return CUDA_ERROR_NOT_FOUND,
    };
    let Some(alloc) = rt.state.memory.get(resolved.base_ptr) else {
        return CUDA_ERROR_NOT_FOUND;
    };
    // SAFETY: Non-null caller-supplied output pointers.
    unsafe {
        if !pbase.is_null() {
            *pbase = alloc.base_ptr;
        }
        if !psize.is_null() {
            *psize = alloc.size as usize;
        }
    }
    CUDA_SUCCESS
}

/// `cuPointerGetAttribute`
///
/// # Safety
/// `data` must point to a writable buffer matching the requested `attribute`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cuPointerGetAttribute(
    data: *mut c_void,
    attribute: c_int,
    ptr_val: CUdeviceptr,
) -> CUresult {
    if data.is_null() {
        return CUDA_ERROR_INVALID_VALUE;
    }
    let rt = lock_rt();
    let dev_resolved = rt.state.memory.resolve(ptr_val).ok();
    let host_info = rt.host_allocs.lookup(ptr_val as usize);
    let active_ctx = rt.state.current_context().unwrap_or(0);
    let active_dev = rt.active_device;
    let alloc_info = dev_resolved.and_then(|r| rt.state.memory.get(r.base_ptr).map(|a| (r, a)));
    drop(rt);
    let is_managed = dev_resolved.is_some() && ml_runtime::is_managed_ptr(ptr_val);

    // SAFETY: Caller supplies writable storage matching `attribute`.
    unsafe {
        match attribute {
            CU_POINTER_ATTRIBUTE_CONTEXT => {
                *data.cast::<CUcontext>() = handle_to_ptr(active_ctx);
                CUDA_SUCCESS
            }
            CU_POINTER_ATTRIBUTE_MEMORY_TYPE => {
                let mem_ty = if is_managed {
                    CU_MEMORYTYPE_UNIFIED
                } else if alloc_info.is_some() {
                    CU_MEMORYTYPE_DEVICE
                } else if host_info.is_some() {
                    CU_MEMORYTYPE_HOST
                } else {
                    0
                };
                *data.cast::<c_int>() = mem_ty;
                CUDA_SUCCESS
            }
            CU_POINTER_ATTRIBUTE_DEVICE_POINTER => {
                *data.cast::<CUdeviceptr>() = if alloc_info.is_some() { ptr_val } else { 0 };
                CUDA_SUCCESS
            }
            CU_POINTER_ATTRIBUTE_HOST_POINTER => {
                *data.cast::<*mut c_void>() = if host_info.is_some() {
                    handle_to_ptr(ptr_val)
                } else {
                    ptr::null_mut()
                };
                CUDA_SUCCESS
            }
            CU_POINTER_ATTRIBUTE_IS_MANAGED => {
                *data.cast::<c_int>() = i32::from(is_managed);
                CUDA_SUCCESS
            }
            CU_POINTER_ATTRIBUTE_DEVICE_ORDINAL => {
                *data.cast::<c_int>() = active_dev;
                CUDA_SUCCESS
            }
            CU_POINTER_ATTRIBUTE_BUFFER_ID => {
                let id = alloc_info.map(|(_, a)| a.id).unwrap_or(0);
                *data.cast::<u64>() = id;
                CUDA_SUCCESS
            }
            CU_POINTER_ATTRIBUTE_RANGE_START_ADDR => {
                let start = if let Some((_, a)) = alloc_info {
                    a.base_ptr
                } else if let Some((base, _, _)) = host_info {
                    base as u64
                } else {
                    return CUDA_ERROR_INVALID_VALUE;
                };
                *data.cast::<u64>() = start;
                CUDA_SUCCESS
            }
            CU_POINTER_ATTRIBUTE_RANGE_SIZE => {
                let size = if let Some((_, a)) = alloc_info {
                    a.size as usize
                } else if let Some((_, sz, _)) = host_info {
                    sz
                } else {
                    return CUDA_ERROR_INVALID_VALUE;
                };
                *data.cast::<usize>() = size;
                CUDA_SUCCESS
            }
            _ => CUDA_ERROR_INVALID_VALUE,
        }
    }
}

/// `cuStreamCreateWithPriority`
///
/// # Safety
/// `ph_stream` must be a valid writable pointer.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cuStreamCreateWithPriority(
    ph_stream: *mut CUstream,
    flags: c_uint,
    priority: c_int,
) -> CUresult {
    // SAFETY: Creates the stream then records its priority under `rt`.
    let rc = unsafe { cuStreamCreate(ph_stream, flags) };
    if rc == CUDA_SUCCESS {
        // SAFETY: `ph_stream` was just written by `cuStreamCreate`.
        let id = ptr_to_handle(unsafe { *ph_stream });
        lock_rt().stream_priorities.insert(id, priority);
    }
    rc
}

/// `cuStreamQuery`
#[unsafe(no_mangle)]
pub extern "C" fn cuStreamQuery(h_stream: CUstream) -> CUresult {
    let id = ptr_to_handle(h_stream);
    if id != 0 && !lock_rt().state.streams.contains_key(&id) {
        return CUDA_ERROR_INVALID_HANDLE;
    }
    // Single-queue synchronous execution: completed work is always ready.
    CUDA_SUCCESS
}

/// `cuStreamWaitEvent`
#[unsafe(no_mangle)]
pub extern "C" fn cuStreamWaitEvent(
    h_stream: CUstream,
    h_event: CUevent,
    _flags: c_uint,
) -> CUresult {
    let rt = lock_rt();
    let sid = ptr_to_handle(h_stream);
    if sid != 0 && !rt.state.streams.contains_key(&sid) {
        return CUDA_ERROR_INVALID_HANDLE;
    }
    let eid = ptr_to_handle(h_event);
    if !rt.state.events.contains_key(&eid) {
        return CUDA_ERROR_INVALID_HANDLE;
    }
    if let Some(backend) = rt.backend.as_ref() {
        let _ = backend.sync_device();
    }
    CUDA_SUCCESS
}

/// `cuEventQuery`
#[unsafe(no_mangle)]
pub extern "C" fn cuEventQuery(h_event: CUevent) -> CUresult {
    let rt = lock_rt();
    let eid = ptr_to_handle(h_event);
    if let Some(ev) = rt.state.events.get(&eid) {
        if ev.recorded_ns.is_some() {
            CUDA_SUCCESS
        } else {
            CUDA_ERROR_NOT_READY
        }
    } else {
        CUDA_ERROR_INVALID_HANDLE
    }
}

/// `cuModuleLoad`
///
/// # Safety
/// `module` must be writable; `fname` must be a valid NUL-terminated path.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cuModuleLoad(module: *mut CUmodule, fname: *const c_char) -> CUresult {
    if module.is_null() || fname.is_null() {
        return CUDA_ERROR_INVALID_VALUE;
    }
    // SAFETY: Caller supplies a NUL-terminated file path.
    let Ok(path) = unsafe { CStr::from_ptr(fname) }.to_str() else {
        return CUDA_ERROR_INVALID_VALUE;
    };
    let Ok(bytes) = std::fs::read(path) else {
        return CUDA_ERROR_INVALID_IMAGE;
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

/// `cuModuleGetGlobal_v2`
///
/// # Safety
/// `dptr`, `bytes` (if non-null) must be writable; `name` must be a NUL-terminated C string.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cuModuleGetGlobal_v2(
    _dptr: *mut CUdeviceptr,
    _bytes: *mut usize,
    _hmod: CUmodule,
    name: *const c_char,
) -> CUresult {
    if name.is_null() {
        return CUDA_ERROR_INVALID_VALUE;
    }
    CUDA_ERROR_NOT_FOUND
}

/// `cuFuncGetAttribute`
///
/// # Safety
/// `pi` must be a valid writable pointer.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cuFuncGetAttribute(
    pi: *mut c_int,
    attrib: c_int,
    hfunc: CUfunction,
) -> CUresult {
    if pi.is_null() {
        return CUDA_ERROR_INVALID_VALUE;
    }
    let rt = lock_rt();
    if !rt.state.functions.contains_key(&ptr_to_handle(hfunc)) {
        return CUDA_ERROR_INVALID_HANDLE;
    }
    let val = match attrib {
        CU_FUNC_ATTRIBUTE_MAX_THREADS_PER_BLOCK => 1024,
        CU_FUNC_ATTRIBUTE_SHARED_SIZE_BYTES => 0,
        CU_FUNC_ATTRIBUTE_CONST_SIZE_BYTES => 0,
        CU_FUNC_ATTRIBUTE_LOCAL_SIZE_BYTES => 0,
        CU_FUNC_ATTRIBUTE_NUM_REGS => 32,
        CU_FUNC_ATTRIBUTE_PTX_VERSION => 80,
        CU_FUNC_ATTRIBUTE_BINARY_VERSION => 80,
        CU_FUNC_ATTRIBUTE_CACHE_MODE_CA => 1,
        CU_FUNC_ATTRIBUTE_MAX_DYNAMIC_SHARED_SIZE_BYTES => 49152,
        CU_FUNC_ATTRIBUTE_PREFERRED_SHARED_MEMORY_CARVEOUT => -1,
        _ => return CUDA_ERROR_INVALID_VALUE,
    };
    // SAFETY: Non-null caller-supplied output pointer.
    unsafe { *pi = val };
    CUDA_SUCCESS
}

/// `cuOccupancyMaxActiveBlocksPerMultiprocessor`
///
/// # Safety
/// `num_blocks` must be a valid writable pointer.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cuOccupancyMaxActiveBlocksPerMultiprocessor(
    num_blocks: *mut c_int,
    func: CUfunction,
    block_size: c_int,
    dynamic_smem_size: usize,
) -> CUresult {
    if num_blocks.is_null() || block_size <= 0 {
        return CUDA_ERROR_INVALID_VALUE;
    }
    if !func.is_null() && !lock_rt().state.functions.contains_key(&ptr_to_handle(func)) {
        return CUDA_ERROR_INVALID_HANDLE;
    }
    // SAFETY: Non-null caller-supplied output pointer.
    unsafe { *num_blocks = occupancy_max_active_blocks(block_size, dynamic_smem_size) };
    CUDA_SUCCESS
}

/// `cuOccupancyMaxPotentialBlockSize`
///
/// # Safety
/// `min_grid_size` and `block_size` must be valid writable pointers.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cuOccupancyMaxPotentialBlockSize(
    min_grid_size: *mut c_int,
    block_size: *mut c_int,
    func: CUfunction,
    _block_size_to_dynamic_smem_size: *const c_void,
    dynamic_smem_size: usize,
    block_size_limit: c_int,
) -> CUresult {
    if min_grid_size.is_null() || block_size.is_null() {
        return CUDA_ERROR_INVALID_VALUE;
    }
    if !func.is_null() && !lock_rt().state.functions.contains_key(&ptr_to_handle(func)) {
        return CUDA_ERROR_INVALID_HANDLE;
    }
    let limit = if block_size_limit > 0 {
        block_size_limit.min(1024)
    } else {
        1024
    };
    let chosen_bs = 256.min(limit).max(32.min(limit));
    let blocks_per_sm = occupancy_max_active_blocks(chosen_bs, dynamic_smem_size).max(1);
    // SAFETY: Non-null caller-supplied output pointers.
    unsafe {
        *block_size = chosen_bs;
        *min_grid_size = blocks_per_sm.saturating_mul(8);
    }
    CUDA_SUCCESS
}

/// `cuGraphCreate`
///
/// # Safety
/// `ph_graph` must be a valid writable pointer.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cuGraphCreate(ph_graph: *mut CUgraph, flags: c_uint) -> CUresult {
    // SAFETY: Delegated to `ml_runtime::cudaGraphCreate`.
    unsafe { ml_runtime::cudaGraphCreate(ph_graph, flags) }
}

/// `cuGraphDestroy`
#[unsafe(no_mangle)]
pub extern "C" fn cuGraphDestroy(h_graph: CUgraph) -> CUresult {
    ml_runtime::cudaGraphDestroy(h_graph)
}

/// `cuGraphInstantiateWithFlags`
///
/// # Safety
/// `ph_graph_exec` must be a valid writable pointer.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cuGraphInstantiateWithFlags(
    ph_graph_exec: *mut CUgraphExec,
    h_graph: CUgraph,
    flags: u64,
) -> CUresult {
    // SAFETY: Delegated to `ml_runtime::cudaGraphInstantiate`.
    unsafe { ml_runtime::cudaGraphInstantiate(ph_graph_exec, h_graph, flags) }
}

/// `cuGraphLaunch`
#[unsafe(no_mangle)]
pub extern "C" fn cuGraphLaunch(h_graph_exec: CUgraphExec, h_stream: CUstream) -> CUresult {
    ml_runtime::cudaGraphLaunch(h_graph_exec, h_stream)
}

/// `cuGraphExecDestroy`
#[unsafe(no_mangle)]
pub extern "C" fn cuGraphExecDestroy(h_graph_exec: CUgraphExec) -> CUresult {
    ml_runtime::cudaGraphExecDestroy(h_graph_exec)
}

/// `cuStreamBeginCapture_v2`
#[unsafe(no_mangle)]
pub extern "C" fn cuStreamBeginCapture_v2(h_stream: CUstream, mode: c_int) -> CUresult {
    ml_runtime::cudaStreamBeginCapture(h_stream, mode)
}

/// `cuStreamEndCapture`
///
/// # Safety
/// `ph_graph` must be a valid writable pointer.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cuStreamEndCapture(
    h_stream: CUstream,
    ph_graph: *mut CUgraph,
) -> CUresult {
    // SAFETY: Delegated to `ml_runtime::cudaStreamEndCapture`.
    unsafe { ml_runtime::cudaStreamEndCapture(h_stream, ph_graph) }
}

/// `cuStreamIsCapturing`
///
/// # Safety
/// `capture_status` must be a valid writable pointer.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cuStreamIsCapturing(
    h_stream: CUstream,
    capture_status: *mut c_int,
) -> CUresult {
    if capture_status.is_null() {
        return CUDA_ERROR_INVALID_VALUE;
    }
    let active = ml_runtime::is_stream_capturing(ptr_to_handle(h_stream));
    // SAFETY: Non-null caller-supplied output pointer.
    unsafe {
        *capture_status = if active {
            CU_STREAM_CAPTURE_STATUS_ACTIVE
        } else {
            CU_STREAM_CAPTURE_STATUS_NONE
        };
    }
    CUDA_SUCCESS
}

/// `cuLinkCreate_v2`
///
/// # Safety
/// `state_out` must be a valid writable pointer.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cuLinkCreate_v2(
    _num_options: c_uint,
    _options: *mut c_int,
    _option_values: *mut *mut c_void,
    state_out: *mut CUlinkState,
) -> CUresult {
    if state_out.is_null() {
        return CUDA_ERROR_INVALID_VALUE;
    }
    let mut rt = lock_rt();
    let id = rt.next_linker_id;
    rt.next_linker_id = rt.next_linker_id.saturating_add(1).max(1);
    rt.linkers.insert(id, LinkerState::new());
    // SAFETY: Non-null caller-supplied output pointer.
    unsafe { *state_out = handle_to_ptr(id) };
    CUDA_SUCCESS
}

/// `cuLinkAddData_v2`
///
/// # Safety
/// `data` must be readable for `size` bytes.
#[unsafe(no_mangle)]
#[allow(clippy::too_many_arguments)]
pub unsafe extern "C" fn cuLinkAddData_v2(
    state: CUlinkState,
    _input_type: c_int,
    data: *mut c_void,
    size: usize,
    _name: *const c_char,
    _num_options: c_uint,
    _options: *mut c_int,
    _option_values: *mut *mut c_void,
) -> CUresult {
    if state.is_null() || data.is_null() || size == 0 {
        return CUDA_ERROR_INVALID_VALUE;
    }
    // SAFETY: Caller supplies readable buffer of `size` bytes.
    let slice = unsafe { core::slice::from_raw_parts(data.cast::<u8>(), size) };
    let mut rt = lock_rt();
    let Some(linker) = rt.linkers.get_mut(&ptr_to_handle(state)) else {
        return CUDA_ERROR_INVALID_HANDLE;
    };
    match linker.add_ptx_bytes(slice) {
        Ok(()) => CUDA_SUCCESS,
        Err(e) => e,
    }
}

/// `cuLinkComplete`
///
/// # Safety
/// `cubin_out` must be writable; `size_out` (if non-null) must be writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cuLinkComplete(
    state: CUlinkState,
    cubin_out: *mut *mut c_void,
    size_out: *mut usize,
) -> CUresult {
    if state.is_null() || cubin_out.is_null() {
        return CUDA_ERROR_INVALID_VALUE;
    }
    let mut rt = lock_rt();
    let Some(linker) = rt.linkers.get_mut(&ptr_to_handle(state)) else {
        return CUDA_ERROR_INVALID_HANDLE;
    };
    let slice = match linker.complete() {
        Ok(s) => s,
        Err(e) => return e,
    };
    let ptr = slice.as_ptr().cast_mut().cast::<c_void>();
    let len = slice.len();
    // SAFETY: Caller supplies valid writable output pointers.
    unsafe {
        *cubin_out = ptr;
        if !size_out.is_null() {
            *size_out = len;
        }
    }
    CUDA_SUCCESS
}

/// `cuLinkDestroy`
#[unsafe(no_mangle)]
pub extern "C" fn cuLinkDestroy(state: CUlinkState) -> CUresult {
    let mut rt = lock_rt();
    if rt.linkers.remove(&ptr_to_handle(state)).is_some() {
        CUDA_SUCCESS
    } else {
        CUDA_ERROR_INVALID_HANDLE
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::ffi::CString;

    #[test]
    fn proc_address_resolves_every_registered_symbol() {
        let names = exported_driver_symbol_names();
        assert!(names.len() >= 80);
        for name in names {
            let cname = CString::new(name).unwrap();
            let mut pfn: *mut c_void = ptr::null_mut();
            let mut status: c_int = -1;
            // SAFETY: Stack pointers and NUL-terminated symbol string.
            let rc =
                unsafe { cuGetProcAddress_v2(cname.as_ptr(), &mut pfn, 13050, 0, &mut status) };
            assert_eq!(rc, CUDA_SUCCESS, "symbol {name} failed");
            assert_eq!(status, CU_GET_PROC_ADDRESS_SUCCESS, "symbol {name} status");
            assert!(!pfn.is_null(), "symbol {name} returned null");
        }
    }

    #[test]
    fn proc_address_version_and_missing_symbol_errors() {
        let mut pfn: *mut c_void = ptr::null_mut();
        let mut status: c_int = -1;
        // SAFETY: Stack output pointers and static CStr.
        unsafe {
            assert_eq!(
                cuGetProcAddress_v2(c"cuDoesNotExist".as_ptr(), &mut pfn, 12040, 0, &mut status),
                CUDA_ERROR_NOT_FOUND
            );
            assert_eq!(status, CU_GET_PROC_ADDRESS_SYMBOL_NOT_FOUND);
            assert!(pfn.is_null());

            assert_eq!(
                cuGetProcAddress_v2(
                    c"cuGetProcAddress_v2".as_ptr(),
                    &mut pfn,
                    11000,
                    0,
                    &mut status
                ),
                CUDA_ERROR_NOT_SUPPORTED
            );
            assert_eq!(status, CU_GET_PROC_ADDRESS_VERSION_NOT_SUFFICIENT);
            assert!(pfn.is_null());
        }
    }

    #[test]
    fn host_alloc_and_linker_abi_roundtrip() {
        let mut ptr_out: *mut c_void = ptr::null_mut();
        // SAFETY: Valid stack output pointer.
        unsafe { assert_eq!(cuMemAllocHost_v2(&mut ptr_out, 128), CUDA_SUCCESS) };
        assert!(!ptr_out.is_null());
        assert_eq!(cuMemFreeHost(ptr_out), CUDA_SUCCESS);

        let mut ls: CUlinkState = ptr::null_mut();
        let mut out: *mut c_void = ptr::null_mut();
        let mut out_sz: usize = 0;
        let ptx = b".version 8.0\n.target sm_80\n";
        // SAFETY: Valid stack pointers and slice buffer.
        unsafe {
            assert_eq!(
                cuLinkCreate_v2(0, ptr::null_mut(), ptr::null_mut(), &mut ls),
                CUDA_SUCCESS
            );
            assert_eq!(
                cuLinkAddData_v2(
                    ls,
                    1,
                    ptx.as_ptr().cast_mut().cast::<c_void>(),
                    ptx.len(),
                    c"vec.ptx".as_ptr(),
                    0,
                    ptr::null_mut(),
                    ptr::null_mut()
                ),
                CUDA_SUCCESS
            );
            assert_eq!(cuLinkComplete(ls, &mut out, &mut out_sz), CUDA_SUCCESS);
            assert!(!out.is_null());
            assert_eq!(out_sz, ptx.len() + 1);
            assert_eq!(cuLinkDestroy(ls), CUDA_SUCCESS);
        }
    }
}
