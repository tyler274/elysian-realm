//! Fail-closed stubs for CUDA 13.x Driver and Runtime entry points discovered
//! by diffing `abi/snapshots/cuda-13.2/symbols.txt` against
//! `abi/snapshots/cuda-13.5/symbols.txt`.
//!
//! Every entry point returns `CUDA_ERROR_NOT_SUPPORTED` (`801`) so callers
//! fail closed cleanly instead of hitting unresolved symbol linker errors.

use core::ffi::{c_int, c_uint, c_void};

use crate::abi_types::CUDA_ERROR_NOT_SUPPORTED;
use crate::{CUresult, CUstream, cudaError_t};

macro_rules! unsupported_cu {
    ($name:ident ( $( $arg:ident : $ty:ty ),* $(,)? )) => {
        /// Fail-closed CUDA 13.x stub returning `CUDA_ERROR_NOT_SUPPORTED`.
        #[unsafe(no_mangle)]
        pub extern "C" fn $name( $( $arg : $ty ),* ) -> CUresult {
            let _ = ( $( &$arg ),* );
            CUDA_ERROR_NOT_SUPPORTED
        }
    };
}

macro_rules! unsupported_cuda {
    ($name:ident ( $( $arg:ident : $ty:ty ),* $(,)? )) => {
        /// Fail-closed CUDA 13.x runtime stub returning `CUDA_ERROR_NOT_SUPPORTED`.
        #[unsafe(no_mangle)]
        pub extern "C" fn $name( $( $arg : $ty ),* ) -> cudaError_t {
            let _ = ( $( &$arg ),* );
            CUDA_ERROR_NOT_SUPPORTED
        }
    };
}

/// Number of fail-closed CUDA 13.5 Driver/Runtime stubs exported by this module.
pub const CUDA13_STUB_COUNT: usize = 24;

/// Returns `true` iff `(major, minor)` belongs to the supported CUDA 13.x ABI series.
#[must_use]
pub const fn is_cuda13_supported_version(major: u32, minor: u32) -> bool {
    major == 13 && minor <= 5
}

// New CUDA 13.5 Driver API entry points.
unsupported_cu!(cuCheckpointOperationComplete(pid: c_int));
unsupported_cu!(cuDeviceGetCliqueCount(count: *mut c_int, dev: c_int));
unsupported_cu!(cuDeviceGetCliqueInfo(info: *mut c_void, clique_index: c_int, dev: c_int));
unsupported_cu!(cuDeviceGetFabricClusterUuid(uuid: *mut c_void, dev: c_int));
unsupported_cu!(cuFabricCpyBatchAsync(ops: *const c_void, count: usize, stream: CUstream));
unsupported_cu!(
    cuGraphAddNode_v3(
        node: *mut *mut c_void,
        graph: *mut c_void,
        deps: *const *mut c_void,
        num_deps: usize,
        params: *const c_void,
    )
);
unsupported_cu!(cuGraphNodeSetParams_v2(node: *mut c_void, params: *const c_void));
unsupported_cu!(cuLogicalEndpointAddDevice(ep: *mut c_void, dev: c_int));
unsupported_cu!(cuLogicalEndpointBindAddr(ep: *mut c_void, addr: u64, size: usize));
unsupported_cu!(cuLogicalEndpointBindMem(ep: *mut c_void, handle: u64));
unsupported_cu!(cuLogicalEndpointCreate(ep: *mut *mut c_void, flags: c_uint));
unsupported_cu!(cuLogicalEndpointDestroy(ep: *mut c_void));
unsupported_cu!(cuLogicalEndpointExport(desc: *mut c_void, ep: *mut c_void));
unsupported_cu!(cuLogicalEndpointGetLimits(limits: *mut c_void, dev: c_int));
unsupported_cu!(cuLogicalEndpointIdRelease(id: u64));
unsupported_cu!(cuLogicalEndpointIdReserve(id: *mut u64, flags: c_uint));
unsupported_cu!(cuLogicalEndpointImport(ep: *mut *mut c_void, desc: *const c_void));
unsupported_cu!(cuLogicalEndpointQuery(status: *mut c_int, ep: *mut c_void));
unsupported_cu!(cuLogicalEndpointUnbind(ep: *mut c_void, addr: u64));
unsupported_cu!(cuMemGetLocationInfo(info: *mut c_void, ptr: u64));
unsupported_cu!(cuStreamBeginRecaptureToGraph(stream: CUstream, graph: *mut c_void, mode: c_int));
unsupported_cu!(cuTensorMapSetAllocationClass(map: *mut c_void, alloc_class: c_int));

// New CUDA 13.5 Runtime API entry points.
unsupported_cuda!(cudaMemGetLocationInfo(info: *mut c_void, ptr: *const c_void));
unsupported_cuda!(
    cudaStreamBeginRecaptureToGraph(stream: CUstream, graph: *mut c_void, mode: c_int)
);

#[cfg(test)]
mod tests {
    use super::*;
    use core::ptr;

    #[test]
    fn cuda13_stubs_fail_closed() {
        assert_eq!(cuCheckpointOperationComplete(0), CUDA_ERROR_NOT_SUPPORTED);
        assert_eq!(
            cuDeviceGetCliqueCount(ptr::null_mut(), 0),
            CUDA_ERROR_NOT_SUPPORTED
        );
        assert_eq!(
            cuLogicalEndpointCreate(ptr::null_mut(), 0),
            CUDA_ERROR_NOT_SUPPORTED
        );
        assert_eq!(
            cuStreamBeginRecaptureToGraph(ptr::null_mut(), ptr::null_mut(), 0),
            CUDA_ERROR_NOT_SUPPORTED
        );
        assert_eq!(
            cudaMemGetLocationInfo(ptr::null_mut(), ptr::null()),
            CUDA_ERROR_NOT_SUPPORTED
        );
        assert_eq!(
            cudaStreamBeginRecaptureToGraph(ptr::null_mut(), ptr::null_mut(), 0),
            CUDA_ERROR_NOT_SUPPORTED
        );
    }
}
