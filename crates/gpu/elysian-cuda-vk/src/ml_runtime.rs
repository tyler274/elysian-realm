//! ML runtime C ABI shims (`libcublas`, `libcublasLt`, `libcudnn`), CUDA
//! Graphs capture/instantiate/launch state machine, and unified/managed memory
//! allocation tracking backed by `elysian-cuda-vk` Vulkan compute dispatch.

use core::ffi::{c_int, c_void};
use core::ptr;
use std::collections::BTreeMap;
use std::sync::{Mutex, OnceLock};

use elysian_cuda_vk_core::ptx::parse_ptx;

use crate::ml_kernels::{
    CONV_BLOCK_DIM, GEMM_FAST_BLOCK_DIM, GEMM_FAST_TILE_DIM, GEMM_TILE_DIM, ML_KERNELS_PTX,
    ROW_BLOCK_THREADS,
};
use crate::{
    CUDA_ERROR_INVALID_HANDLE, CUDA_ERROR_INVALID_VALUE, CUDA_ERROR_NOT_READY,
    CUDA_ERROR_OUT_OF_MEMORY, CUDA_SUCCESS, CUdeviceptr, CUresult, CUstream, InnerRuntime,
    cudaError_t, launch_kernel_impl, lock_rt,
};

// Standard cuBLAS status codes.
pub const CUBLAS_STATUS_SUCCESS: c_int = 0;
pub const CUBLAS_STATUS_NOT_INITIALIZED: c_int = 1;
pub const CUBLAS_STATUS_ALLOC_FAILED: c_int = 3;
pub const CUBLAS_STATUS_INVALID_VALUE: c_int = 7;
pub const CUBLAS_STATUS_EXECUTION_FAILED: c_int = 13;

// Standard cuDNN status codes.
pub const CUDNN_STATUS_SUCCESS: c_int = 0;
pub const CUDNN_STATUS_NOT_INITIALIZED: c_int = 1;
pub const CUDNN_STATUS_ALLOC_FAILED: c_int = 2;
pub const CUDNN_STATUS_BAD_PARAM: c_int = 3;
pub const CUDNN_STATUS_EXECUTION_FAILED: c_int = 8;

/// `cudaMemAdvise` advice enum values matching CUDA 12.x headers.
pub const CUDA_MEM_ADVISE_SET_READ_MOSTLY: c_int = 1;
pub const CUDA_MEM_ADVISE_UNSET_READ_MOSTLY: c_int = 2;
pub const CUDA_MEM_ADVISE_SET_PREFERRED_LOCATION: c_int = 3;
pub const CUDA_MEM_ADVISE_UNSET_PREFERRED_LOCATION: c_int = 4;
pub const CUDA_MEM_ADVISE_SET_ACCESSED_BY: c_int = 5;
pub const CUDA_MEM_ADVISE_UNSET_ACCESSED_BY: c_int = 6;

/// Opaque handle types.
pub type CublasHandle = *mut c_void;
pub type CublasLtHandle = *mut c_void;
pub type CudnnHandle = *mut c_void;
pub type CudaGraph = *mut c_void;
pub type CudaGraphExec = *mut c_void;

/// `cublasLt` matrix multiplication descriptor passed to [`cublasLtMatmul`].
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct CublasLtMatmulDesc {
    /// Output rows (`M`).
    pub m: u32,
    /// Output columns (`N`).
    pub n: u32,
    /// Inner contraction dimension (`K`).
    pub k: u32,
    /// Number of batched matrices (`>= 1`).
    pub batch_count: u32,
    /// Element stride between matrices in `A`.
    pub stride_a: u32,
    /// Element stride between matrices in `B`.
    pub stride_b: u32,
    /// Element stride between matrices in `C`.
    pub stride_c: u32,
    /// Scalar multiplier for `A @ B`.
    pub alpha: f32,
    /// Scalar multiplier for existing `C`.
    pub beta: f32,
}

/// Advice metadata tracked per unified/managed allocation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ManagedAllocMeta {
    /// Allocation byte length.
    pub size_bytes: u64,
    /// `cudaMemAdviseSetReadMostly` latch.
    pub read_mostly: bool,
    /// Preferred device ordinal (`-1` for CPU host).
    pub preferred_device: i32,
    /// Most recent `cudaMemPrefetchAsync` destination device.
    pub last_prefetch_device: i32,
    /// Monotonic prefetch epoch counter.
    pub prefetch_count: u64,
}

/// Pure-safe tracker for unified/managed memory allocations (`cudaMallocManaged`).
#[derive(Default, Debug)]
pub struct ManagedMemoryTracker {
    allocs: BTreeMap<u64, ManagedAllocMeta>,
}

impl ManagedMemoryTracker {
    /// Creates an empty tracker.
    pub const fn new() -> Self {
        Self {
            allocs: BTreeMap::new(),
        }
    }

    /// Registers a managed allocation if non-overlapping and non-zero.
    pub fn register(&mut self, dev_ptr: u64, size_bytes: u64) -> Result<(), CUresult> {
        if dev_ptr == 0 || size_bytes == 0 {
            return Err(CUDA_ERROR_INVALID_VALUE);
        }
        let Some(end) = dev_ptr.checked_add(size_bytes) else {
            return Err(CUDA_ERROR_OUT_OF_MEMORY);
        };
        for (&base, meta) in &self.allocs {
            let Some(other_end) = base.checked_add(meta.size_bytes) else {
                return Err(CUDA_ERROR_OUT_OF_MEMORY);
            };
            if dev_ptr < other_end && base < end {
                return Err(CUDA_ERROR_OUT_OF_MEMORY);
            }
        }
        self.allocs.insert(
            dev_ptr,
            ManagedAllocMeta {
                size_bytes,
                read_mostly: false,
                preferred_device: 0,
                last_prefetch_device: 0,
                prefetch_count: 0,
            },
        );
        Ok(())
    }

    /// Removes a managed allocation entry if tracked.
    pub fn unregister(&mut self, dev_ptr: u64) -> bool {
        self.allocs.remove(&dev_ptr).is_some()
    }

    /// Applies `cudaMemAdvise` flags to a tracked managed range.
    pub fn advise(
        &mut self,
        dev_ptr: u64,
        count: u64,
        advice: c_int,
        device: i32,
    ) -> Result<(), CUresult> {
        let Some(meta) = self.find_mut(dev_ptr, count) else {
            return Err(CUDA_ERROR_INVALID_VALUE);
        };
        match advice {
            CUDA_MEM_ADVISE_SET_READ_MOSTLY => meta.read_mostly = true,
            CUDA_MEM_ADVISE_UNSET_READ_MOSTLY => meta.read_mostly = false,
            CUDA_MEM_ADVISE_SET_PREFERRED_LOCATION => meta.preferred_device = device,
            CUDA_MEM_ADVISE_UNSET_PREFERRED_LOCATION => meta.preferred_device = 0,
            CUDA_MEM_ADVISE_SET_ACCESSED_BY | CUDA_MEM_ADVISE_UNSET_ACCESSED_BY => {}
            _ => return Err(CUDA_ERROR_INVALID_VALUE),
        }
        Ok(())
    }

    /// Records a `cudaMemPrefetchAsync` request for a tracked managed range.
    pub fn record_prefetch(
        &mut self,
        dev_ptr: u64,
        count: u64,
        dst_device: i32,
    ) -> Result<(), CUresult> {
        let Some(meta) = self.find_mut(dev_ptr, count) else {
            return Err(CUDA_ERROR_INVALID_VALUE);
        };
        meta.last_prefetch_device = dst_device;
        meta.prefetch_count = meta.prefetch_count.saturating_add(1);
        Ok(())
    }

    /// Returns metadata for an exact base pointer if tracked.
    pub fn get(&self, dev_ptr: u64) -> Option<ManagedAllocMeta> {
        self.allocs.get(&dev_ptr).copied()
    }

    /// Returns number of live managed allocations.
    pub fn len(&self) -> usize {
        self.allocs.len()
    }

    /// Returns `true` when zero managed allocations are live.
    pub fn is_empty(&self) -> bool {
        self.allocs.is_empty()
    }

    fn find_mut(&mut self, dev_ptr: u64, count: u64) -> Option<&mut ManagedAllocMeta> {
        let req_end = dev_ptr.checked_add(count)?;
        self.allocs.iter_mut().find_map(|(&base, meta)| {
            let end = base.checked_add(meta.size_bytes)?;
            if dev_ptr >= base && req_end <= end {
                Some(meta)
            } else {
                None
            }
        })
    }
}

/// Captured node kinds stored inside a CUDA Graph.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GraphNodeKind {
    /// Empty barrier node.
    Empty,
    /// Compute kernel launch node.
    KernelLaunch {
        /// Registered `func_id` in `RuntimeState`.
        func_id: u64,
        /// Grid dimensions `[x, y, z]`.
        grid: [u32; 3],
        /// Block dimensions `[x, y, z]`.
        block: [u32; 3],
    },
    /// Host-callable marker node.
    Memcpy {
        /// Transfer byte count.
        bytes: u64,
    },
}

/// Pure-safe state machine for CUDA Graph capture, instantiation, and launch.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum CaptureStatus {
    /// Stream is idle and not capturing.
    #[default]
    Idle,
    /// Stream is actively capturing into a graph.
    Capturing,
}

/// Zero-allocation lifecycle state machine matching [`CudaGraphManager`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GraphLifecycleFsm {
    status: CaptureStatus,
    capturing_stream: u64,
    recorded_nodes: usize,
    has_graph: bool,
    has_exec: bool,
    launches_executed: u64,
}

impl Default for GraphLifecycleFsm {
    fn default() -> Self {
        Self::new()
    }
}

impl GraphLifecycleFsm {
    /// Creates an idle FSM.
    pub const fn new() -> Self {
        Self {
            status: CaptureStatus::Idle,
            capturing_stream: 0,
            recorded_nodes: 0,
            has_graph: false,
            has_exec: false,
            launches_executed: 0,
        }
    }

    /// Returns the current capture status.
    pub const fn status(&self) -> CaptureStatus {
        self.status
    }

    /// Returns the recorded node count for the captured graph.
    pub const fn node_count(&self) -> usize {
        self.recorded_nodes
    }

    /// Returns total launches executed.
    pub const fn launches_executed(&self) -> u64 {
        self.launches_executed
    }

    /// Begins capture on `stream_id`.
    pub fn begin_capture(&mut self, stream_id: u64) -> Result<(), CUresult> {
        if self.status != CaptureStatus::Idle {
            return Err(CUDA_ERROR_NOT_READY);
        }
        self.status = CaptureStatus::Capturing;
        self.capturing_stream = stream_id;
        self.recorded_nodes = 0;
        Ok(())
    }

    /// Records one node on `stream_id`.
    pub fn record_node(&mut self, stream_id: u64) -> Result<(), CUresult> {
        if self.status != CaptureStatus::Capturing || self.capturing_stream != stream_id {
            return Err(CUDA_ERROR_NOT_READY);
        }
        self.recorded_nodes = self.recorded_nodes.saturating_add(1);
        Ok(())
    }

    /// Finalizes capture on `stream_id`.
    pub fn end_capture(&mut self, stream_id: u64) -> Result<(), CUresult> {
        if self.status != CaptureStatus::Capturing || self.capturing_stream != stream_id {
            return Err(CUDA_ERROR_INVALID_VALUE);
        }
        self.status = CaptureStatus::Idle;
        self.capturing_stream = 0;
        self.has_graph = true;
        Ok(())
    }

    /// Instantiates an executable snapshot of the captured graph.
    pub fn instantiate(&mut self) -> Result<(), CUresult> {
        if !self.has_graph {
            return Err(CUDA_ERROR_INVALID_HANDLE);
        }
        self.has_exec = true;
        Ok(())
    }

    /// Launches the instantiated executable graph.
    pub fn launch_exec(&mut self) -> Result<usize, CUresult> {
        if !self.has_exec {
            return Err(CUDA_ERROR_INVALID_HANDLE);
        }
        self.launches_executed = self.launches_executed.saturating_add(1);
        Ok(self.recorded_nodes)
    }

    /// Destroys the instantiated executable graph.
    pub fn destroy_exec(&mut self) -> Result<(), CUresult> {
        if !self.has_exec {
            return Err(CUDA_ERROR_INVALID_HANDLE);
        }
        self.has_exec = false;
        Ok(())
    }
}

/// Pure-safe single-stream CUDA Graph lifecycle model.
#[derive(Default, Debug)]
pub struct CudaGraphManager {
    next_id: u64,
    capture_status: CaptureStatus,
    capturing_stream: u64,
    capturing_nodes: Vec<GraphNodeKind>,
    graphs: BTreeMap<u64, Vec<GraphNodeKind>>,
    execs: BTreeMap<u64, Vec<GraphNodeKind>>,
    launches_executed: u64,
}

impl CudaGraphManager {
    /// Creates an idle graph manager.
    pub const fn new() -> Self {
        Self {
            next_id: 1,
            capture_status: CaptureStatus::Idle,
            capturing_stream: 0,
            capturing_nodes: Vec::new(),
            graphs: BTreeMap::new(),
            execs: BTreeMap::new(),
            launches_executed: 0,
        }
    }

    fn alloc_id(&mut self) -> u64 {
        let id = self.next_id;
        self.next_id = self.next_id.saturating_add(1).max(1);
        id
    }

    /// Returns the current capture state.
    pub const fn capture_status(&self) -> CaptureStatus {
        self.capture_status
    }

    /// Begins graph capture on `stream_id`. Rejects nested/double capture.
    pub fn begin_capture(&mut self, stream_id: u64) -> Result<(), CUresult> {
        if self.capture_status != CaptureStatus::Idle {
            return Err(CUDA_ERROR_NOT_READY);
        }
        self.capture_status = CaptureStatus::Capturing;
        self.capturing_stream = stream_id;
        self.capturing_nodes.clear();
        Ok(())
    }

    /// Records a node into the active capture if `stream_id` matches.
    pub fn record_node(&mut self, stream_id: u64, node: GraphNodeKind) -> Result<(), CUresult> {
        if self.capture_status != CaptureStatus::Capturing || self.capturing_stream != stream_id {
            return Err(CUDA_ERROR_NOT_READY);
        }
        self.capturing_nodes.push(node);
        Ok(())
    }

    /// Ends capture on `stream_id` and returns the new graph handle ID.
    pub fn end_capture(&mut self, stream_id: u64) -> Result<u64, CUresult> {
        if self.capture_status != CaptureStatus::Capturing || self.capturing_stream != stream_id {
            return Err(CUDA_ERROR_INVALID_VALUE);
        }
        let nodes = core::mem::take(&mut self.capturing_nodes);
        self.capture_status = CaptureStatus::Idle;
        self.capturing_stream = 0;
        let id = self.alloc_id();
        self.graphs.insert(id, nodes);
        Ok(id)
    }

    /// Creates an empty standalone graph handle.
    pub fn create_graph(&mut self) -> u64 {
        let id = self.alloc_id();
        self.graphs.insert(id, Vec::new());
        id
    }

    /// Destroys a graph handle.
    pub fn destroy_graph(&mut self, graph_id: u64) -> Result<(), CUresult> {
        if self.graphs.remove(&graph_id).is_some() {
            Ok(())
        } else {
            Err(CUDA_ERROR_INVALID_HANDLE)
        }
    }

    /// Instantiates an executable graph snapshot from `graph_id`.
    pub fn instantiate(&mut self, graph_id: u64) -> Result<u64, CUresult> {
        let Some(nodes) = self.graphs.get(&graph_id).cloned() else {
            return Err(CUDA_ERROR_INVALID_HANDLE);
        };
        let exec_id = self.alloc_id();
        self.execs.insert(exec_id, nodes);
        Ok(exec_id)
    }

    /// Destroys an instantiated executable graph handle.
    pub fn destroy_exec(&mut self, exec_id: u64) -> Result<(), CUresult> {
        if self.execs.remove(&exec_id).is_some() {
            Ok(())
        } else {
            Err(CUDA_ERROR_INVALID_HANDLE)
        }
    }

    /// Marks an executable graph as launched and returns its recorded node count.
    pub fn launch_exec(&mut self, exec_id: u64) -> Result<usize, CUresult> {
        let Some(nodes) = self.execs.get(&exec_id) else {
            return Err(CUDA_ERROR_INVALID_HANDLE);
        };
        self.launches_executed = self.launches_executed.saturating_add(1);
        Ok(nodes.len())
    }

    /// Returns total launches executed through this manager.
    pub const fn launches_executed(&self) -> u64 {
        self.launches_executed
    }
}

/// Validates GEMM dimensions against tile-rounding overflow (`+31` / `+7`)
/// and `u32` element/byte-offset overflow (`m*n*4`, `m*k*4`, `k*n*4`).
pub const fn validate_gemm_shapes(m: u32, n: u32, k: u32, batch: u32) -> Result<(), CUresult> {
    if m == 0 || n == 0 || k == 0 || batch == 0 {
        return Err(CUDA_ERROR_INVALID_VALUE);
    }
    if m.checked_add(31).is_none() || n.checked_add(31).is_none() || k.checked_add(7).is_none() {
        return Err(CUDA_ERROR_INVALID_VALUE);
    }
    let Some(mn) = m.checked_mul(n) else {
        return Err(CUDA_ERROR_INVALID_VALUE);
    };
    let Some(mk) = m.checked_mul(k) else {
        return Err(CUDA_ERROR_INVALID_VALUE);
    };
    let Some(kn) = k.checked_mul(n) else {
        return Err(CUDA_ERROR_INVALID_VALUE);
    };
    if mn.checked_mul(4).is_none() || mk.checked_mul(4).is_none() || kn.checked_mul(4).is_none() {
        return Err(CUDA_ERROR_INVALID_VALUE);
    }
    Ok(())
}

/// Validates NCHW Conv2D dimensions and returns `(oh, ow)`.
#[allow(clippy::too_many_arguments)]
pub const fn validate_conv2d_shapes(
    n_batch: u32,
    c_in: u32,
    h_in: u32,
    w_in: u32,
    c_out: u32,
    kh: u32,
    kw: u32,
    pad: u32,
    stride: u32,
) -> Result<(u32, u32), CUresult> {
    if n_batch == 0
        || c_in == 0
        || h_in == 0
        || w_in == 0
        || c_out == 0
        || kh == 0
        || kw == 0
        || stride == 0
    {
        return Err(CUDA_ERROR_INVALID_VALUE);
    }
    let Some(pad2) = pad.checked_mul(2) else {
        return Err(CUDA_ERROR_INVALID_VALUE);
    };
    let Some(hp) = h_in.checked_add(pad2) else {
        return Err(CUDA_ERROR_INVALID_VALUE);
    };
    let Some(wp) = w_in.checked_add(pad2) else {
        return Err(CUDA_ERROR_INVALID_VALUE);
    };
    if hp < kh || wp < kw {
        return Err(CUDA_ERROR_INVALID_VALUE);
    }
    let oh = (hp - kh) / stride + 1;
    let ow = (wp - kw) / stride + 1;
    Ok((oh, ow))
}

/// Validates LayerNorm / RMSNorm / Softmax shape and optional `eps`.
pub const fn validate_norm_shapes(rows: u32, cols: u32, eps: Option<f32>) -> Result<(), CUresult> {
    if rows == 0 || cols == 0 {
        return Err(CUDA_ERROR_INVALID_VALUE);
    }
    if let Some(e) = eps
        && (!e.is_finite() || e <= 0.0)
    {
        return Err(CUDA_ERROR_INVALID_VALUE);
    }
    Ok(())
}

/// Validates scaled dot-product attention shapes (`head_dim <= 64`).
pub const fn validate_sdpa_shapes(
    batch_heads: u32,
    seq_len: u32,
    head_dim: u32,
    scale: f32,
) -> Result<(), CUresult> {
    if batch_heads == 0 || seq_len == 0 || head_dim == 0 || head_dim > ROW_BLOCK_THREADS {
        return Err(CUDA_ERROR_INVALID_VALUE);
    }
    if !scale.is_finite() {
        return Err(CUDA_ERROR_INVALID_VALUE);
    }
    Ok(())
}

struct MlRuntimeState {
    module_id: Option<u64>,
    func_cache: BTreeMap<&'static str, u64>,
    next_handle: u64,
    cublas_handles: BTreeMap<u64, u64>,
    cublas_lt_handles: BTreeMap<u64, u64>,
    cudnn_handles: BTreeMap<u64, u64>,
    managed: ManagedMemoryTracker,
    graphs: CudaGraphManager,
}

impl MlRuntimeState {
    const fn new() -> Self {
        Self {
            module_id: None,
            func_cache: BTreeMap::new(),
            next_handle: 1,
            cublas_handles: BTreeMap::new(),
            cublas_lt_handles: BTreeMap::new(),
            cudnn_handles: BTreeMap::new(),
            managed: ManagedMemoryTracker::new(),
            graphs: CudaGraphManager::new(),
        }
    }

    fn alloc_handle(&mut self) -> u64 {
        let id = self.next_handle;
        self.next_handle = self.next_handle.saturating_add(1).max(1);
        id
    }
}

fn ml_state() -> &'static Mutex<MlRuntimeState> {
    static STATE: OnceLock<Mutex<MlRuntimeState>> = OnceLock::new();
    STATE.get_or_init(|| Mutex::new(MlRuntimeState::new()))
}

fn lock_ml() -> std::sync::MutexGuard<'static, MlRuntimeState> {
    ml_state()
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

/// Ensures `ML_KERNELS_PTX` is loaded into `InnerRuntime` and returns cached `func_id`.
fn ensure_ml_func(rt: &mut InnerRuntime, entry_name: &'static str) -> Result<u64, CUresult> {
    rt.ensure_context()?;
    let mut ml = lock_ml();
    let mod_valid = matches!(ml.module_id, Some(id) if rt.parsed_modules.contains_key(&id));
    let mod_id = if mod_valid {
        ml.module_id.unwrap_or(0)
    } else {
        ml.func_cache.clear();
        let parsed = parse_ptx(ML_KERNELS_PTX).map_err(|_| CUDA_ERROR_INVALID_VALUE)?;
        let names: Vec<String> = parsed.entries.iter().map(|e| e.name.clone()).collect();
        let id = rt
            .state
            .load_module(ML_KERNELS_PTX.to_owned(), names)
            .map_err(|_| CUDA_ERROR_OUT_OF_MEMORY)?;
        rt.parsed_modules.insert(id, parsed);
        ml.module_id = Some(id);
        id
    };
    if let Some(&cached) = ml.func_cache.get(entry_name)
        && rt.state.functions.contains_key(&cached)
    {
        return Ok(cached);
    }
    let func_id = rt
        .state
        .get_function(mod_id, entry_name)
        .map_err(|_| CUDA_ERROR_INVALID_HANDLE)?;
    ml.func_cache.insert(entry_name, func_id);
    Ok(func_id)
}

/// Releases managed-memory metadata when `cudaFree` is called on a pointer.
pub(crate) fn on_device_free(dev_ptr: u64) {
    lock_ml().managed.unregister(dev_ptr);
}

/// Returns whether `stream_id` is currently capturing into a CUDA Graph.
pub(crate) fn is_stream_capturing(stream_id: u64) -> bool {
    let ml = lock_ml();
    ml.graphs.capture_status() == CaptureStatus::Capturing
        && ml.graphs.capturing_stream == stream_id
}

/// Returns whether `addr` falls within a live managed allocation range.
pub(crate) fn is_managed_ptr(addr: u64) -> bool {
    let ml = lock_ml();
    for (&base, meta) in &ml.managed.allocs {
        let end = base.saturating_add(meta.size_bytes);
        if addr >= base && addr < end {
            return true;
        }
    }
    false
}

/// Returns the stream handle associated with `cublas` handle `id`, if valid.
pub(crate) fn cublas_get_stream(id: u64) -> Option<u64> {
    lock_ml().cublas_handles.get(&id).copied()
}

/// Returns `true` if `id` is a live `cublas` handle.
pub(crate) fn cublas_has_handle(id: u64) -> bool {
    lock_ml().cublas_handles.contains_key(&id)
}

#[inline]
const fn map_cublas_err(e: CUresult) -> c_int {
    match e {
        CUDA_SUCCESS => CUBLAS_STATUS_SUCCESS,
        CUDA_ERROR_INVALID_VALUE | CUDA_ERROR_INVALID_HANDLE => CUBLAS_STATUS_INVALID_VALUE,
        CUDA_ERROR_OUT_OF_MEMORY => CUBLAS_STATUS_ALLOC_FAILED,
        _ => CUBLAS_STATUS_EXECUTION_FAILED,
    }
}

#[inline]
const fn map_cudnn_err(e: CUresult) -> c_int {
    match e {
        CUDA_SUCCESS => CUDNN_STATUS_SUCCESS,
        CUDA_ERROR_INVALID_VALUE | CUDA_ERROR_INVALID_HANDLE => CUDNN_STATUS_BAD_PARAM,
        CUDA_ERROR_OUT_OF_MEMORY => CUDNN_STATUS_ALLOC_FAILED,
        _ => CUDNN_STATUS_EXECUTION_FAILED,
    }
}

// ============================================================================
// libcublas / libcublasLt C ABI Shims
// ============================================================================

/// Creates a `libcublas` handle.
///
/// # Safety
/// `handle` must be a valid writable pointer.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cublasCreate_v2(handle: *mut CublasHandle) -> c_int {
    if handle.is_null() {
        return CUBLAS_STATUS_INVALID_VALUE;
    }
    if lock_rt().ensure_context().is_err() {
        return CUBLAS_STATUS_NOT_INITIALIZED;
    }
    let mut ml = lock_ml();
    let id = ml.alloc_handle();
    ml.cublas_handles.insert(id, 0);
    // SAFETY: Non-null caller-supplied output pointer.
    unsafe { *handle = id as usize as *mut c_void };
    CUBLAS_STATUS_SUCCESS
}

/// Destroys a `libcublas` handle.
#[unsafe(no_mangle)]
pub extern "C" fn cublasDestroy_v2(handle: CublasHandle) -> c_int {
    let id = handle as usize as u64;
    if lock_ml().cublas_handles.remove(&id).is_some() {
        CUBLAS_STATUS_SUCCESS
    } else {
        CUBLAS_STATUS_NOT_INITIALIZED
    }
}

/// Associates a stream handle with a `libcublas` handle.
#[unsafe(no_mangle)]
pub extern "C" fn cublasSetStream_v2(handle: CublasHandle, stream: CUstream) -> c_int {
    let id = handle as usize as u64;
    let mut ml = lock_ml();
    let Some(entry) = ml.cublas_handles.get_mut(&id) else {
        return CUBLAS_STATUS_NOT_INITIALIZED;
    };
    *entry = stream as usize as u64;
    CUBLAS_STATUS_SUCCESS
}

/// Row-major tiled FP32 GEMM: `C = alpha * (A @ B) + beta * C` (`M x K @ K x N`).
#[unsafe(no_mangle)]
#[allow(clippy::too_many_arguments)]
pub extern "C" fn cublasSgemm_v2(
    handle: CublasHandle,
    m: u32,
    n: u32,
    k: u32,
    alpha: f32,
    a: CUdeviceptr,
    b: CUdeviceptr,
    beta: f32,
    c: CUdeviceptr,
) -> c_int {
    let id = handle as usize as u64;
    if !lock_ml().cublas_handles.contains_key(&id) {
        return CUBLAS_STATUS_NOT_INITIALIZED;
    }
    if let Err(e) = validate_gemm_shapes(m, n, k, 1) {
        return map_cublas_err(e);
    }
    // The 32x32 2x2-register-blocked tile (16x16 threads) cuts barriers and global
    // reads across hardware GPUs (RTX 4090 / RADV) and Lavapipe alike (same-window
    // A/B showed 2.2x-2.8x speedup on RADV and Lavapipe for 256/512 GEMM).
    let use_fast_tile = m >= GEMM_FAST_BLOCK_DIM && n >= GEMM_FAST_BLOCK_DIM;
    let (entry_name, grid, block) = if use_fast_tile {
        (
            "sgemm_tiled_32x32",
            [
                n.div_ceil(GEMM_FAST_TILE_DIM),
                m.div_ceil(GEMM_FAST_TILE_DIM),
                1,
            ],
            [GEMM_FAST_BLOCK_DIM, GEMM_FAST_BLOCK_DIM, 1],
        )
    } else {
        (
            "sgemm_tiled",
            [n.div_ceil(GEMM_TILE_DIM), m.div_ceil(GEMM_TILE_DIM), 1],
            [GEMM_TILE_DIM, GEMM_TILE_DIM, 1],
        )
    };
    let mut rt = lock_rt();
    let func_id = match ensure_ml_func(&mut rt, entry_name) {
        Ok(f) => f,
        Err(e) => return map_cublas_err(e),
    };
    let mut pa = a;
    let mut pb = b;
    let mut pc = c;
    let mut pm = m;
    let mut pn = n;
    let mut pk = k;
    let mut palpha = alpha;
    let mut pbeta = beta;
    let mut params = [
        (&mut pa as *mut u64).cast::<c_void>(),
        (&mut pb as *mut u64).cast::<c_void>(),
        (&mut pc as *mut u64).cast::<c_void>(),
        (&mut pm as *mut u32).cast::<c_void>(),
        (&mut pn as *mut u32).cast::<c_void>(),
        (&mut pk as *mut u32).cast::<c_void>(),
        (&mut palpha as *mut f32).cast::<c_void>(),
        (&mut pbeta as *mut f32).cast::<c_void>(),
    ];
    // SAFETY: `params` pointers remain live and match `sgemm_tiled` / `sgemm_tiled_32x32` layout.
    let rc = unsafe {
        launch_kernel_impl(
            &mut rt,
            func_id,
            grid,
            block,
            0,
            params.as_mut_ptr(),
            ptr::null_mut(),
        )
    };
    map_cublas_err(rc)
}

/// Row-major strided batched FP32 GEMM (`grid.z = batch_count`).
#[unsafe(no_mangle)]
#[allow(clippy::too_many_arguments)]
pub extern "C" fn cublasSgemmStridedBatched(
    handle: CublasHandle,
    m: u32,
    n: u32,
    k: u32,
    alpha: f32,
    a: CUdeviceptr,
    stride_a: u32,
    b: CUdeviceptr,
    stride_b: u32,
    beta: f32,
    c: CUdeviceptr,
    stride_c: u32,
    batch_count: u32,
) -> c_int {
    let id = handle as usize as u64;
    if !lock_ml().cublas_handles.contains_key(&id) {
        return CUBLAS_STATUS_NOT_INITIALIZED;
    }
    if let Err(e) = validate_gemm_shapes(m, n, k, batch_count) {
        return map_cublas_err(e);
    }
    let mut rt = lock_rt();
    let func_id = match ensure_ml_func(&mut rt, "sgemm_batched") {
        Ok(f) => f,
        Err(e) => return map_cublas_err(e),
    };
    let mut pa = a;
    let mut pb = b;
    let mut pc = c;
    let mut pm = m;
    let mut pn = n;
    let mut pk = k;
    let mut psa = stride_a;
    let mut psb = stride_b;
    let mut psc = stride_c;
    let mut palpha = alpha;
    let mut pbeta = beta;
    let mut params = [
        (&mut pa as *mut u64).cast::<c_void>(),
        (&mut pb as *mut u64).cast::<c_void>(),
        (&mut pc as *mut u64).cast::<c_void>(),
        (&mut pm as *mut u32).cast::<c_void>(),
        (&mut pn as *mut u32).cast::<c_void>(),
        (&mut pk as *mut u32).cast::<c_void>(),
        (&mut psa as *mut u32).cast::<c_void>(),
        (&mut psb as *mut u32).cast::<c_void>(),
        (&mut psc as *mut u32).cast::<c_void>(),
        (&mut palpha as *mut f32).cast::<c_void>(),
        (&mut pbeta as *mut f32).cast::<c_void>(),
    ];
    let grid = [
        n.div_ceil(GEMM_TILE_DIM),
        m.div_ceil(GEMM_TILE_DIM),
        batch_count,
    ];
    // SAFETY: `params` pointers remain live and match `sgemm_batched` layout.
    let rc = unsafe {
        launch_kernel_impl(
            &mut rt,
            func_id,
            grid,
            [GEMM_TILE_DIM, GEMM_TILE_DIM, 1],
            0,
            params.as_mut_ptr(),
            ptr::null_mut(),
        )
    };
    map_cublas_err(rc)
}

/// Creates a `libcublasLt` handle.
///
/// # Safety
/// `handle` must be a valid writable pointer.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cublasLtCreate(handle: *mut CublasLtHandle) -> c_int {
    if handle.is_null() {
        return CUBLAS_STATUS_INVALID_VALUE;
    }
    if lock_rt().ensure_context().is_err() {
        return CUBLAS_STATUS_NOT_INITIALIZED;
    }
    let mut ml = lock_ml();
    let id = ml.alloc_handle();
    ml.cublas_lt_handles.insert(id, 0);
    // SAFETY: Non-null caller-supplied output pointer.
    unsafe { *handle = id as usize as *mut c_void };
    CUBLAS_STATUS_SUCCESS
}

/// Destroys a `libcublasLt` handle.
#[unsafe(no_mangle)]
pub extern "C" fn cublasLtDestroy(handle: CublasLtHandle) -> c_int {
    let id = handle as usize as u64;
    if lock_ml().cublas_lt_handles.remove(&id).is_some() {
        CUBLAS_STATUS_SUCCESS
    } else {
        CUBLAS_STATUS_NOT_INITIALIZED
    }
}

/// Descriptor-driven `libcublasLt` matrix multiplication routing to tiled SPIR-V compute.
///
/// # Safety
/// `desc` must be a valid readable pointer to a [`CublasLtMatmulDesc`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cublasLtMatmul(
    handle: CublasLtHandle,
    desc: *const CublasLtMatmulDesc,
    a: CUdeviceptr,
    b: CUdeviceptr,
    c: CUdeviceptr,
) -> c_int {
    let id = handle as usize as u64;
    if !lock_ml().cublas_lt_handles.contains_key(&id) {
        return CUBLAS_STATUS_NOT_INITIALIZED;
    }
    if desc.is_null() {
        return CUBLAS_STATUS_INVALID_VALUE;
    }
    // SAFETY: Caller supplies a valid descriptor pointer.
    let d = unsafe { *desc };
    if let Err(e) = validate_gemm_shapes(d.m, d.n, d.k, d.batch_count) {
        return map_cublas_err(e);
    }
    let mut rt = lock_rt();
    let func_id = match ensure_ml_func(&mut rt, "sgemm_batched") {
        Ok(f) => f,
        Err(e) => return map_cublas_err(e),
    };
    let mut pa = a;
    let mut pb = b;
    let mut pc = c;
    let mut pm = d.m;
    let mut pn = d.n;
    let mut pk = d.k;
    let mut psa = d.stride_a;
    let mut psb = d.stride_b;
    let mut psc = d.stride_c;
    let mut palpha = d.alpha;
    let mut pbeta = d.beta;
    let mut params = [
        (&mut pa as *mut u64).cast::<c_void>(),
        (&mut pb as *mut u64).cast::<c_void>(),
        (&mut pc as *mut u64).cast::<c_void>(),
        (&mut pm as *mut u32).cast::<c_void>(),
        (&mut pn as *mut u32).cast::<c_void>(),
        (&mut pk as *mut u32).cast::<c_void>(),
        (&mut psa as *mut u32).cast::<c_void>(),
        (&mut psb as *mut u32).cast::<c_void>(),
        (&mut psc as *mut u32).cast::<c_void>(),
        (&mut palpha as *mut f32).cast::<c_void>(),
        (&mut pbeta as *mut f32).cast::<c_void>(),
    ];
    let grid = [
        d.n.div_ceil(GEMM_TILE_DIM),
        d.m.div_ceil(GEMM_TILE_DIM),
        d.batch_count,
    ];
    // SAFETY: `params` pointers remain live and match `sgemm_batched` layout.
    let rc = unsafe {
        launch_kernel_impl(
            &mut rt,
            func_id,
            grid,
            [GEMM_TILE_DIM, GEMM_TILE_DIM, 1],
            0,
            params.as_mut_ptr(),
            ptr::null_mut(),
        )
    };
    map_cublas_err(rc)
}

// ============================================================================
// libcudnn C ABI Shims
// ============================================================================

/// Creates a `libcudnn` handle.
///
/// # Safety
/// `handle` must be a valid writable pointer.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cudnnCreate(handle: *mut CudnnHandle) -> c_int {
    if handle.is_null() {
        return CUDNN_STATUS_BAD_PARAM;
    }
    if lock_rt().ensure_context().is_err() {
        return CUDNN_STATUS_NOT_INITIALIZED;
    }
    let mut ml = lock_ml();
    let id = ml.alloc_handle();
    ml.cudnn_handles.insert(id, 0);
    // SAFETY: Non-null caller-supplied output pointer.
    unsafe { *handle = id as usize as *mut c_void };
    CUDNN_STATUS_SUCCESS
}

/// Destroys a `libcudnn` handle.
#[unsafe(no_mangle)]
pub extern "C" fn cudnnDestroy(handle: CudnnHandle) -> c_int {
    let id = handle as usize as u64;
    if lock_ml().cudnn_handles.remove(&id).is_some() {
        CUDNN_STATUS_SUCCESS
    } else {
        CUDNN_STATUS_NOT_INITIALIZED
    }
}

/// Associates a stream handle with a `libcudnn` handle.
#[unsafe(no_mangle)]
pub extern "C" fn cudnnSetStream(handle: CudnnHandle, stream: CUstream) -> c_int {
    let id = handle as usize as u64;
    let mut ml = lock_ml();
    let Some(entry) = ml.cudnn_handles.get_mut(&id) else {
        return CUDNN_STATUS_NOT_INITIALIZED;
    };
    *entry = stream as usize as u64;
    CUDNN_STATUS_SUCCESS
}

/// NCHW FP32 Conv2D forward shim dispatched via SPIR-V compute.
#[unsafe(no_mangle)]
#[allow(clippy::too_many_arguments)]
pub extern "C" fn cudnnConvolutionForwardF32(
    handle: CudnnHandle,
    input: CUdeviceptr,
    weight: CUdeviceptr,
    bias: CUdeviceptr,
    output: CUdeviceptr,
    n_batch: u32,
    c_in: u32,
    h_in: u32,
    w_in: u32,
    c_out: u32,
    kh: u32,
    kw: u32,
    pad: u32,
    stride: u32,
) -> c_int {
    let id = handle as usize as u64;
    if !lock_ml().cudnn_handles.contains_key(&id) {
        return CUDNN_STATUS_NOT_INITIALIZED;
    }
    let (oh, ow) =
        match validate_conv2d_shapes(n_batch, c_in, h_in, w_in, c_out, kh, kw, pad, stride) {
            Ok(v) => v,
            Err(e) => return map_cudnn_err(e),
        };
    let mut rt = lock_rt();
    let func_id = match ensure_ml_func(&mut rt, "conv2d_nchw") {
        Ok(f) => f,
        Err(e) => return map_cudnn_err(e),
    };
    let mut pin = input;
    let mut pwt = weight;
    let mut pbias = bias;
    let mut pout = output;
    let mut pcin = c_in;
    let mut phin = h_in;
    let mut pwin = w_in;
    let mut pcout = c_out;
    let mut pkh = kh;
    let mut pkw = kw;
    let mut ppad = pad;
    let mut pstride = stride;
    let mut params = [
        (&mut pin as *mut u64).cast::<c_void>(),
        (&mut pwt as *mut u64).cast::<c_void>(),
        (&mut pbias as *mut u64).cast::<c_void>(),
        (&mut pout as *mut u64).cast::<c_void>(),
        (&mut pcin as *mut u32).cast::<c_void>(),
        (&mut phin as *mut u32).cast::<c_void>(),
        (&mut pwin as *mut u32).cast::<c_void>(),
        (&mut pcout as *mut u32).cast::<c_void>(),
        (&mut pkh as *mut u32).cast::<c_void>(),
        (&mut pkw as *mut u32).cast::<c_void>(),
        (&mut ppad as *mut u32).cast::<c_void>(),
        (&mut pstride as *mut u32).cast::<c_void>(),
    ];
    let grid = [
        ow.div_ceil(CONV_BLOCK_DIM),
        oh.div_ceil(CONV_BLOCK_DIM),
        n_batch.saturating_mul(c_out),
    ];
    // SAFETY: `params` pointers remain live and match `conv2d_nchw` layout.
    let rc = unsafe {
        launch_kernel_impl(
            &mut rt,
            func_id,
            grid,
            [CONV_BLOCK_DIM, CONV_BLOCK_DIM, 1],
            0,
            params.as_mut_ptr(),
            ptr::null_mut(),
        )
    };
    map_cudnn_err(rc)
}

/// Row-wise FP32 LayerNorm forward shim dispatched via SPIR-V compute.
#[unsafe(no_mangle)]
#[allow(clippy::too_many_arguments)]
pub extern "C" fn cudnnLayerNormForwardF32(
    handle: CudnnHandle,
    x: CUdeviceptr,
    gamma: CUdeviceptr,
    beta: CUdeviceptr,
    y: CUdeviceptr,
    rows: u32,
    cols: u32,
    eps: f32,
) -> c_int {
    let id = handle as usize as u64;
    if !lock_ml().cudnn_handles.contains_key(&id) {
        return CUDNN_STATUS_NOT_INITIALIZED;
    }
    if let Err(e) = validate_norm_shapes(rows, cols, Some(eps)) {
        return map_cudnn_err(e);
    }
    let mut rt = lock_rt();
    let func_id = match ensure_ml_func(&mut rt, "layernorm_f32") {
        Ok(f) => f,
        Err(e) => return map_cudnn_err(e),
    };
    let mut px = x;
    let mut pg = gamma;
    let mut pb = beta;
    let mut py = y;
    let mut prows = rows;
    let mut pcols = cols;
    let mut peps = eps;
    let mut params = [
        (&mut px as *mut u64).cast::<c_void>(),
        (&mut pg as *mut u64).cast::<c_void>(),
        (&mut pb as *mut u64).cast::<c_void>(),
        (&mut py as *mut u64).cast::<c_void>(),
        (&mut prows as *mut u32).cast::<c_void>(),
        (&mut pcols as *mut u32).cast::<c_void>(),
        (&mut peps as *mut f32).cast::<c_void>(),
    ];
    // SAFETY: `params` pointers remain live and match `layernorm_f32` layout.
    let rc = unsafe {
        launch_kernel_impl(
            &mut rt,
            func_id,
            [rows, 1, 1],
            [ROW_BLOCK_THREADS, 1, 1],
            0,
            params.as_mut_ptr(),
            ptr::null_mut(),
        )
    };
    map_cudnn_err(rc)
}

/// Row-wise FP32 RMSNorm forward shim dispatched via SPIR-V compute.
#[unsafe(no_mangle)]
pub extern "C" fn cudnnRmsNormForwardF32(
    handle: CudnnHandle,
    x: CUdeviceptr,
    weight: CUdeviceptr,
    y: CUdeviceptr,
    rows: u32,
    cols: u32,
    eps: f32,
) -> c_int {
    let id = handle as usize as u64;
    if !lock_ml().cudnn_handles.contains_key(&id) {
        return CUDNN_STATUS_NOT_INITIALIZED;
    }
    if let Err(e) = validate_norm_shapes(rows, cols, Some(eps)) {
        return map_cudnn_err(e);
    }
    let mut rt = lock_rt();
    let func_id = match ensure_ml_func(&mut rt, "rmsnorm_f32") {
        Ok(f) => f,
        Err(e) => return map_cudnn_err(e),
    };
    let mut px = x;
    let mut pw = weight;
    let mut py = y;
    let mut prows = rows;
    let mut pcols = cols;
    let mut peps = eps;
    let mut params = [
        (&mut px as *mut u64).cast::<c_void>(),
        (&mut pw as *mut u64).cast::<c_void>(),
        (&mut py as *mut u64).cast::<c_void>(),
        (&mut prows as *mut u32).cast::<c_void>(),
        (&mut pcols as *mut u32).cast::<c_void>(),
        (&mut peps as *mut f32).cast::<c_void>(),
    ];
    // SAFETY: `params` pointers remain live and match `rmsnorm_f32` layout.
    let rc = unsafe {
        launch_kernel_impl(
            &mut rt,
            func_id,
            [rows, 1, 1],
            [ROW_BLOCK_THREADS, 1, 1],
            0,
            params.as_mut_ptr(),
            ptr::null_mut(),
        )
    };
    map_cudnn_err(rc)
}

/// Row-wise FP32 Softmax forward shim dispatched via SPIR-V compute.
#[unsafe(no_mangle)]
pub extern "C" fn cudnnSoftmaxForwardF32(
    handle: CudnnHandle,
    x: CUdeviceptr,
    y: CUdeviceptr,
    rows: u32,
    cols: u32,
) -> c_int {
    let id = handle as usize as u64;
    if !lock_ml().cudnn_handles.contains_key(&id) {
        return CUDNN_STATUS_NOT_INITIALIZED;
    }
    if let Err(e) = validate_norm_shapes(rows, cols, None) {
        return map_cudnn_err(e);
    }
    let mut rt = lock_rt();
    let func_id = match ensure_ml_func(&mut rt, "softmax_f32") {
        Ok(f) => f,
        Err(e) => return map_cudnn_err(e),
    };
    let mut px = x;
    let mut py = y;
    let mut prows = rows;
    let mut pcols = cols;
    let mut params = [
        (&mut px as *mut u64).cast::<c_void>(),
        (&mut py as *mut u64).cast::<c_void>(),
        (&mut prows as *mut u32).cast::<c_void>(),
        (&mut pcols as *mut u32).cast::<c_void>(),
    ];
    // SAFETY: `params` pointers remain live and match `softmax_f32` layout.
    let rc = unsafe {
        launch_kernel_impl(
            &mut rt,
            func_id,
            [rows, 1, 1],
            [ROW_BLOCK_THREADS, 1, 1],
            0,
            params.as_mut_ptr(),
            ptr::null_mut(),
        )
    };
    map_cudnn_err(rc)
}

/// Scaled dot-product attention forward shim (online softmax, optional causal mask).
#[unsafe(no_mangle)]
#[allow(clippy::too_many_arguments)]
pub extern "C" fn cudnnScaledDotProductAttentionF32(
    handle: CudnnHandle,
    q: CUdeviceptr,
    k: CUdeviceptr,
    v: CUdeviceptr,
    out: CUdeviceptr,
    batch_heads: u32,
    seq_len: u32,
    head_dim: u32,
    scale: f32,
    causal: u32,
) -> c_int {
    let id = handle as usize as u64;
    if !lock_ml().cudnn_handles.contains_key(&id) {
        return CUDNN_STATUS_NOT_INITIALIZED;
    }
    if let Err(e) = validate_sdpa_shapes(batch_heads, seq_len, head_dim, scale) {
        return map_cudnn_err(e);
    }
    let mut rt = lock_rt();
    let func_id = match ensure_ml_func(&mut rt, "sdpa_attention_f32") {
        Ok(f) => f,
        Err(e) => return map_cudnn_err(e),
    };
    let mut pq = q;
    let mut pk = k;
    let mut pv = v;
    let mut pout = out;
    let mut pseq = seq_len;
    let mut pdim = head_dim;
    let mut pscale = scale;
    let mut pcausal = causal;
    let mut params = [
        (&mut pq as *mut u64).cast::<c_void>(),
        (&mut pk as *mut u64).cast::<c_void>(),
        (&mut pv as *mut u64).cast::<c_void>(),
        (&mut pout as *mut u64).cast::<c_void>(),
        (&mut pseq as *mut u32).cast::<c_void>(),
        (&mut pdim as *mut u32).cast::<c_void>(),
        (&mut pscale as *mut f32).cast::<c_void>(),
        (&mut pcausal as *mut u32).cast::<c_void>(),
    ];
    // SAFETY: `params` pointers remain live and match `sdpa_attention_f32` layout.
    let rc = unsafe {
        launch_kernel_impl(
            &mut rt,
            func_id,
            [seq_len, 1, batch_heads],
            [ROW_BLOCK_THREADS, 1, 1],
            0,
            params.as_mut_ptr(),
            ptr::null_mut(),
        )
    };
    map_cudnn_err(rc)
}

// ============================================================================
// CUDA Graphs C ABI Shims
// ============================================================================

/// Begins stream capture into a CUDA Graph.
#[unsafe(no_mangle)]
pub extern "C" fn cudaStreamBeginCapture(stream: CUstream, _mode: c_int) -> cudaError_t {
    match lock_ml().graphs.begin_capture(stream as usize as u64) {
        Ok(()) => CUDA_SUCCESS,
        Err(e) => e,
    }
}

/// Ends stream capture and outputs a graph handle.
///
/// # Safety
/// `p_graph` must be a valid writable pointer.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cudaStreamEndCapture(
    stream: CUstream,
    p_graph: *mut CudaGraph,
) -> cudaError_t {
    if p_graph.is_null() {
        return CUDA_ERROR_INVALID_VALUE;
    }
    match lock_ml().graphs.end_capture(stream as usize as u64) {
        Ok(id) => {
            // SAFETY: Non-null caller-supplied output pointer.
            unsafe { *p_graph = id as usize as *mut c_void };
            CUDA_SUCCESS
        }
        Err(e) => e,
    }
}

/// Creates an empty standalone CUDA Graph.
///
/// # Safety
/// `p_graph` must be a valid writable pointer.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cudaGraphCreate(p_graph: *mut CudaGraph, _flags: u32) -> cudaError_t {
    if p_graph.is_null() {
        return CUDA_ERROR_INVALID_VALUE;
    }
    let id = lock_ml().graphs.create_graph();
    // SAFETY: Non-null caller-supplied output pointer.
    unsafe { *p_graph = id as usize as *mut c_void };
    CUDA_SUCCESS
}

/// Destroys a CUDA Graph.
#[unsafe(no_mangle)]
pub extern "C" fn cudaGraphDestroy(graph: CudaGraph) -> cudaError_t {
    match lock_ml().graphs.destroy_graph(graph as usize as u64) {
        Ok(()) => CUDA_SUCCESS,
        Err(e) => e,
    }
}

/// Instantiates an executable graph from a captured/created graph.
///
/// # Safety
/// `p_graph_exec` must be a valid writable pointer.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cudaGraphInstantiate(
    p_graph_exec: *mut CudaGraphExec,
    graph: CudaGraph,
    _flags: u64,
) -> cudaError_t {
    if p_graph_exec.is_null() {
        return CUDA_ERROR_INVALID_VALUE;
    }
    match lock_ml().graphs.instantiate(graph as usize as u64) {
        Ok(id) => {
            // SAFETY: Non-null caller-supplied output pointer.
            unsafe { *p_graph_exec = id as usize as *mut c_void };
            CUDA_SUCCESS
        }
        Err(e) => e,
    }
}

/// Destroys an instantiated executable graph.
#[unsafe(no_mangle)]
pub extern "C" fn cudaGraphExecDestroy(graph_exec: CudaGraphExec) -> cudaError_t {
    match lock_ml().graphs.destroy_exec(graph_exec as usize as u64) {
        Ok(()) => CUDA_SUCCESS,
        Err(e) => e,
    }
}

/// Launches an instantiated executable graph on `stream`.
#[unsafe(no_mangle)]
pub extern "C" fn cudaGraphLaunch(graph_exec: CudaGraphExec, _stream: CUstream) -> cudaError_t {
    match lock_ml().graphs.launch_exec(graph_exec as usize as u64) {
        Ok(_) => CUDA_SUCCESS,
        Err(e) => e,
    }
}

// ============================================================================
// Unified / Managed Memory C ABI Shims
// ============================================================================

/// Allocates unified/managed memory backed by a Vulkan host-visible coherent buffer.
///
/// # Safety
/// `dev_ptr` must be a valid writable pointer.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cudaMallocManaged(
    dev_ptr: *mut *mut c_void,
    size: usize,
    _flags: u32,
) -> cudaError_t {
    if dev_ptr.is_null() || size == 0 {
        return CUDA_ERROR_INVALID_VALUE;
    }
    let mut ptr_u64: CUdeviceptr = 0;
    // SAFETY: `ptr_u64` is a valid stack pointer.
    let r = unsafe { crate::cuMemAlloc_v2(&mut ptr_u64, size) };
    if r != CUDA_SUCCESS {
        return r;
    }
    if let Err(e) = lock_ml().managed.register(ptr_u64, size as u64) {
        let _ = crate::cuMemFree_v2(ptr_u64);
        return e;
    }
    // SAFETY: Non-null caller-supplied output pointer.
    unsafe { *dev_ptr = ptr_u64 as usize as *mut c_void };
    CUDA_SUCCESS
}

/// Advises driver locality for a managed allocation range.
#[unsafe(no_mangle)]
pub extern "C" fn cudaMemAdvise(
    dev_ptr: *const c_void,
    count: usize,
    advice: c_int,
    device: c_int,
) -> cudaError_t {
    match lock_ml()
        .managed
        .advise(dev_ptr as usize as u64, count as u64, advice, device)
    {
        Ok(()) => CUDA_SUCCESS,
        Err(e) => e,
    }
}

/// Records an asynchronous prefetch for a managed allocation range.
#[unsafe(no_mangle)]
pub extern "C" fn cudaMemPrefetchAsync(
    dev_ptr: *const c_void,
    count: usize,
    dst_device: c_int,
    _stream: CUstream,
) -> cudaError_t {
    match lock_ml()
        .managed
        .record_prefetch(dev_ptr as usize as u64, count as u64, dst_device)
    {
        Ok(()) => CUDA_SUCCESS,
        Err(e) => e,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(not(miri))]
    use crate::cuda_rust::{TileKernelDesc, compile_cuda_oxide_ptx, compile_tile_to_spirv};
    #[cfg(not(miri))]
    use crate::ml_kernels::ML_KERNEL_NAMES;

    #[test]
    fn managed_memory_tracker_enforces_non_overlap_and_metadata() {
        let mut t = ManagedMemoryTracker::new();
        assert!(t.is_empty());
        assert_eq!(t.register(0, 64), Err(CUDA_ERROR_INVALID_VALUE));
        assert_eq!(t.register(0x1000, 0), Err(CUDA_ERROR_INVALID_VALUE));
        assert_eq!(t.register(0x1000, 128), Ok(()));
        assert_eq!(t.register(0x1040, 64), Err(CUDA_ERROR_OUT_OF_MEMORY));
        assert_eq!(t.register(0x1080, 64), Ok(()));
        assert_eq!(t.len(), 2);

        assert_eq!(
            t.advise(0x1000, 64, CUDA_MEM_ADVISE_SET_READ_MOSTLY, 0),
            Ok(())
        );
        assert_eq!(
            t.advise(0x1000, 64, CUDA_MEM_ADVISE_SET_PREFERRED_LOCATION, -1),
            Ok(())
        );
        assert_eq!(t.record_prefetch(0x1000, 128, 0), Ok(()));
        let meta = t.get(0x1000).unwrap();
        assert!(meta.read_mostly);
        assert_eq!(meta.preferred_device, -1);
        assert_eq!(meta.prefetch_count, 1);

        assert!(t.unregister(0x1000));
        assert!(!t.unregister(0x1000));
        assert_eq!(t.len(), 1);
    }

    #[test]
    fn graph_manager_enforces_lifecycle_invariants() {
        let mut mgr = CudaGraphManager::new();
        assert_eq!(mgr.capture_status(), CaptureStatus::Idle);
        assert_eq!(mgr.end_capture(1), Err(CUDA_ERROR_INVALID_VALUE));
        assert_eq!(mgr.begin_capture(1), Ok(()));
        assert_eq!(mgr.begin_capture(1), Err(CUDA_ERROR_NOT_READY));
        assert_eq!(
            mgr.record_node(2, GraphNodeKind::Empty),
            Err(CUDA_ERROR_NOT_READY)
        );
        assert_eq!(mgr.record_node(1, GraphNodeKind::Empty), Ok(()));
        assert_eq!(
            mgr.record_node(
                1,
                GraphNodeKind::KernelLaunch {
                    func_id: 7,
                    grid: [1, 1, 1],
                    block: [64, 1, 1],
                }
            ),
            Ok(())
        );
        let g = mgr.end_capture(1).unwrap();
        let ex = mgr.instantiate(g).unwrap();
        assert_eq!(mgr.launch_exec(ex), Ok(2));
        assert_eq!(mgr.launches_executed(), 1);
        assert_eq!(mgr.destroy_exec(ex), Ok(()));
        assert_eq!(mgr.launch_exec(ex), Err(CUDA_ERROR_INVALID_HANDLE));
        assert_eq!(mgr.destroy_graph(g), Ok(()));
    }

    #[test]
    fn shape_validators_reject_invalid_and_overflow() {
        assert_eq!(
            validate_gemm_shapes(0, 4, 4, 1),
            Err(CUDA_ERROR_INVALID_VALUE)
        );
        assert_eq!(
            validate_gemm_shapes(u32::MAX, 2, 1, 1),
            Err(CUDA_ERROR_INVALID_VALUE)
        );
        assert_eq!(
            validate_conv2d_shapes(1, 1, 6, 6, 2, 3, 3, 1, 1),
            Ok((6, 6))
        );
        assert_eq!(
            validate_conv2d_shapes(1, 1, 2, 2, 1, 5, 5, 0, 1),
            Err(CUDA_ERROR_INVALID_VALUE)
        );
        assert_eq!(
            validate_norm_shapes(4, 16, Some(0.0)),
            Err(CUDA_ERROR_INVALID_VALUE)
        );
        assert_eq!(
            validate_sdpa_shapes(1, 8, 65, 0.25),
            Err(CUDA_ERROR_INVALID_VALUE)
        );
    }

    #[cfg(not(miri))]
    #[test]
    fn all_ml_and_cutile_kernels_compile_to_spirv() {
        let dump_dir = std::env::var("ELYSIAN_CUDA_VK_DUMP_SPV_DIR").ok();
        let dump = |name: &str, words: &[u32]| {
            if let Some(dir) = dump_dir.as_deref()
                && !dir.is_empty()
            {
                let _ = std::fs::create_dir_all(dir);
                let mut bytes = Vec::with_capacity(words.len() * 4);
                for w in words {
                    bytes.extend_from_slice(&w.to_le_bytes());
                }
                let path = std::path::Path::new(dir).join(format!("{name}.spv"));
                std::fs::write(&path, bytes).expect("write spv dump");
            }
        };

        for &name in ML_KERNEL_NAMES {
            let local = match name {
                "sgemm_tiled" | "sgemm_batched" | "conv2d_nchw" => [8, 8, 1],
                "sgemm_tiled_32x32" => [16, 16, 1],
                _ => [64, 1, 1],
            };
            let k = compile_cuda_oxide_ptx(ML_KERNELS_PTX, name, local)
                .unwrap_or_else(|e| panic!("compile {name} failed: {e:?}"));
            assert!(k.spirv_words.len() > 20, "{name} emitted empty SPIR-V");
            assert!(
                k.push_constant_size <= 128,
                "{name} push constants {} > 128",
                k.push_constant_size
            );
            dump(name, &k.spirv_words);
        }

        let gemm = compile_tile_to_spirv(&TileKernelDesc::gemm_8x8_f32()).expect("cutile gemm");
        dump("cutile_gemm_f32", &gemm.spirv_words);
        let flash = compile_tile_to_spirv(&TileKernelDesc::flash_attention_f32(16))
            .expect("cutile flash attn");
        dump("cutile_flash_attn_f32", &flash.spirv_words);
    }

    #[cfg(not(miri))]
    #[test]
    fn live_lavapipe_ml_shims_and_cuda_rust_tracks() {
        use crate::cuda_rust::{DisjointSliceDesc, validate_disjoint_slices};
        use crate::ml_kernels::SIMT_BLOCK_THREADS;
        use crate::{
            cuCtxSynchronize, cuMemAlloc_v2, cuMemFree_v2, cuMemcpyDtoH_v2, cuMemcpyHtoD_v2,
            cudaFree,
        };

        let mut blas: CublasHandle = ptr::null_mut();
        // SAFETY: Valid stack output pointer.
        if unsafe { cublasCreate_v2(&mut blas) } != CUBLAS_STATUS_SUCCESS {
            eprintln!("SKIP: Vulkan backend unavailable");
            return;
        }
        let mut blas_lt: CublasLtHandle = ptr::null_mut();
        let mut dnn: CudnnHandle = ptr::null_mut();
        // SAFETY: Valid stack output pointers.
        unsafe {
            assert_eq!(cublasLtCreate(&mut blas_lt), CUBLAS_STATUS_SUCCESS);
            assert_eq!(cudnnCreate(&mut dnn), CUDNN_STATUS_SUCCESS);
        }

        let alloc_f32 = |data: &[f32]| -> u64 {
            let mut d = 0u64;
            let bytes = core::mem::size_of_val(data);
            // SAFETY: Valid stack pointer and host slice.
            unsafe {
                assert_eq!(cuMemAlloc_v2(&mut d, bytes), CUDA_SUCCESS);
                assert_eq!(
                    cuMemcpyHtoD_v2(d, data.as_ptr().cast::<c_void>(), bytes),
                    CUDA_SUCCESS
                );
            }
            d
        };
        let read_f32 = |d: u64, len: usize| -> Vec<f32> {
            let mut out = vec![0f32; len];
            let bytes = len * 4;
            // SAFETY: Valid host buffer and device pointer.
            unsafe {
                assert_eq!(
                    cuMemcpyDtoH_v2(out.as_mut_ptr().cast::<c_void>(), d, bytes),
                    CUDA_SUCCESS
                );
            }
            out
        };
        let assert_close = |name: &str, got: &[f32], want: &[f32], tol: f32| {
            assert_eq!(got.len(), want.len(), "{name} length mismatch");
            let mut max_err = 0f32;
            for (i, (&g, &w)) in got.iter().zip(want.iter()).enumerate() {
                let err = (g - w).abs();
                if err > max_err {
                    max_err = err;
                }
                assert!(
                    g.is_finite() && err <= tol,
                    "{name}[{i}]: got={g} want={w} err={err} > tol={tol}"
                );
            }
            eprintln!("PASS {name}: len={} max_err={max_err:.2e}", got.len());
        };

        // 1. cublasSgemm_v2 (16x16, alpha=1.5, beta=0.5)
        let (m, n, k) = (16usize, 16usize, 16usize);
        let a: Vec<f32> = (0..m * k).map(|i| ((i % 7) as f32) * 0.25 - 0.5).collect();
        let b: Vec<f32> = (0..k * n).map(|i| ((i % 5) as f32) * 0.3 - 0.4).collect();
        let c0: Vec<f32> = (0..m * n).map(|i| (i as f32) * 0.01).collect();
        let (alpha, beta) = (1.5f32, 0.5f32);
        let mut c_ref = vec![0f32; m * n];
        for r in 0..m {
            for col in 0..n {
                let mut acc = 0f32;
                for kk in 0..k {
                    acc += a[r * k + kk] * b[kk * n + col];
                }
                c_ref[r * n + col] = alpha * acc + beta * c0[r * n + col];
            }
        }
        let da = alloc_f32(&a);
        let db = alloc_f32(&b);
        let dc = alloc_f32(&c0);
        assert_eq!(
            cublasSgemm_v2(blas, m as u32, n as u32, k as u32, alpha, da, db, beta, dc),
            CUBLAS_STATUS_SUCCESS
        );
        assert_eq!(cuCtxSynchronize(), CUDA_SUCCESS);
        assert_close("cublasSgemm_v2", &read_f32(dc, m * n), &c_ref, 1e-4);
        let _ = cuMemFree_v2(da);
        let _ = cuMemFree_v2(db);
        let _ = cuMemFree_v2(dc);

        // 2. cublasSgemmStridedBatched & cublasLtMatmul (batch=2, 8x8)
        let batch = 2usize;
        let (bm, bn, bk) = (8usize, 8usize, 8usize);
        let sa = bm * bk;
        let sb = bk * bn;
        let sc = bm * bn;
        let ba: Vec<f32> = (0..batch * sa)
            .map(|i| ((i % 9) as f32) * 0.2 - 0.6)
            .collect();
        let bb: Vec<f32> = (0..batch * sb)
            .map(|i| ((i % 6) as f32) * 0.25 - 0.3)
            .collect();
        let bc0 = vec![0f32; batch * sc];
        let mut bc_ref = vec![0f32; batch * sc];
        for bi in 0..batch {
            for r in 0..bm {
                for col in 0..bn {
                    let mut acc = 0f32;
                    for kk in 0..bk {
                        acc += ba[bi * sa + r * bk + kk] * bb[bi * sb + kk * bn + col];
                    }
                    bc_ref[bi * sc + r * bn + col] = acc;
                }
            }
        }
        let dba = alloc_f32(&ba);
        let dbb = alloc_f32(&bb);
        let dbc = alloc_f32(&bc0);
        assert_eq!(
            cublasSgemmStridedBatched(
                blas,
                bm as u32,
                bn as u32,
                bk as u32,
                1.0,
                dba,
                sa as u32,
                dbb,
                sb as u32,
                0.0,
                dbc,
                sc as u32,
                batch as u32
            ),
            CUBLAS_STATUS_SUCCESS
        );
        assert_close(
            "cublasSgemmStridedBatched",
            &read_f32(dbc, batch * sc),
            &bc_ref,
            1e-4,
        );
        let lt_desc = CublasLtMatmulDesc {
            m: bm as u32,
            n: bn as u32,
            k: bk as u32,
            batch_count: batch as u32,
            stride_a: sa as u32,
            stride_b: sb as u32,
            stride_c: sc as u32,
            alpha: 1.0,
            beta: 0.0,
        };
        // SAFETY: Stack descriptor pointer is valid.
        unsafe {
            assert_eq!(
                cublasLtMatmul(blas_lt, &lt_desc, dba, dbb, dbc),
                CUBLAS_STATUS_SUCCESS
            );
        }
        assert_close("cublasLtMatmul", &read_f32(dbc, batch * sc), &bc_ref, 1e-4);
        let _ = cuMemFree_v2(dba);
        let _ = cuMemFree_v2(dbb);
        let _ = cuMemFree_v2(dbc);

        // 3. cudnnConvolutionForwardF32 (NCHW N=2, C_in=2, H=6, W=6, C_out=2, 3x3, pad=1, stride=1)
        let (nb, ci, hi, wi, co, kh, kw, pad, stride) = (2, 2, 6, 6, 2, 3, 3, 1, 1);
        let cin_data: Vec<f32> = (0..nb * ci * hi * wi)
            .map(|i| ((i % 11) as f32) * 0.1 - 0.5)
            .collect();
        let wt_data: Vec<f32> = (0..co * ci * kh * kw)
            .map(|i| ((i % 7) as f32) * 0.15 - 0.3)
            .collect();
        let bias_data = vec![0.25f32, -0.5f32];
        let mut conv_ref = vec![0f32; nb * co * hi * wi];
        for b_i in 0..nb {
            for co_i in 0..co {
                for oy in 0..hi {
                    for ox in 0..wi {
                        let mut acc = bias_data[co_i];
                        for ci_i in 0..ci {
                            for ky in 0..kh {
                                for kx in 0..kw {
                                    let iy = oy as isize + ky as isize - pad as isize;
                                    let ix = ox as isize + kx as isize - pad as isize;
                                    if iy >= 0 && iy < hi as isize && ix >= 0 && ix < wi as isize {
                                        let iv = cin_data[((b_i * ci + ci_i) * hi + iy as usize)
                                            * wi
                                            + ix as usize];
                                        let wv = wt_data[((co_i * ci + ci_i) * kh + ky) * kw + kx];
                                        acc += iv * wv;
                                    }
                                }
                            }
                        }
                        conv_ref[((b_i * co + co_i) * hi + oy) * wi + ox] = acc;
                    }
                }
            }
        }
        let dcin = alloc_f32(&cin_data);
        let dwt = alloc_f32(&wt_data);
        let dbias = alloc_f32(&bias_data);
        let dcout = alloc_f32(&vec![0f32; conv_ref.len()]);
        assert_eq!(
            cudnnConvolutionForwardF32(
                dnn,
                dcin,
                dwt,
                dbias,
                dcout,
                nb as u32,
                ci as u32,
                hi as u32,
                wi as u32,
                co as u32,
                kh as u32,
                kw as u32,
                pad as u32,
                stride as u32
            ),
            CUDNN_STATUS_SUCCESS
        );
        assert_close(
            "cudnnConvolutionForwardF32",
            &read_f32(dcout, conv_ref.len()),
            &conv_ref,
            1e-4,
        );
        let _ = cuMemFree_v2(dcin);
        let _ = cuMemFree_v2(dwt);
        let _ = cuMemFree_v2(dbias);
        let _ = cuMemFree_v2(dcout);

        // 4. LayerNorm, RMSNorm, Softmax (2x16)
        let (rows, cols, eps) = (2usize, 16usize, 1e-5f32);
        let x: Vec<f32> = (0..rows * cols)
            .map(|i| ((i % 9) as f32) * 0.4 - 1.5)
            .collect();
        let gamma: Vec<f32> = (0..cols).map(|i| 0.5 + (i as f32) * 0.05).collect();
        let beta_ln: Vec<f32> = (0..cols).map(|i| -0.2 + (i as f32) * 0.02).collect();
        let mut ln_ref = vec![0f32; rows * cols];
        let mut rms_ref = vec![0f32; rows * cols];
        let mut sm_ref = vec![0f32; rows * cols];
        for r in 0..rows {
            let row = &x[r * cols..(r + 1) * cols];
            let mean: f32 = row.iter().sum::<f32>() / cols as f32;
            let var: f32 = row.iter().map(|v| (v - mean) * (v - mean)).sum::<f32>() / cols as f32;
            let inv_std = 1.0 / (var + eps).sqrt();
            let ms: f32 = row.iter().map(|v| v * v).sum::<f32>() / cols as f32;
            let inv_rms = 1.0 / (ms + eps).sqrt();
            let max_v = row.iter().copied().fold(f32::NEG_INFINITY, f32::max);
            let exps: Vec<f32> = row.iter().map(|v| (v - max_v).exp()).collect();
            let sum_e: f32 = exps.iter().sum();
            for c in 0..cols {
                ln_ref[r * cols + c] = (row[c] - mean) * inv_std * gamma[c] + beta_ln[c];
                rms_ref[r * cols + c] = row[c] * inv_rms * gamma[c];
                sm_ref[r * cols + c] = exps[c] / sum_e;
            }
        }
        let dx = alloc_f32(&x);
        let dgamma = alloc_f32(&gamma);
        let dbeta = alloc_f32(&beta_ln);
        let dy = alloc_f32(&vec![0f32; rows * cols]);
        assert_eq!(
            cudnnLayerNormForwardF32(dnn, dx, dgamma, dbeta, dy, rows as u32, cols as u32, eps),
            CUDNN_STATUS_SUCCESS
        );
        assert_close(
            "cudnnLayerNormForwardF32",
            &read_f32(dy, rows * cols),
            &ln_ref,
            1e-4,
        );
        assert_eq!(
            cudnnRmsNormForwardF32(dnn, dx, dgamma, dy, rows as u32, cols as u32, eps),
            CUDNN_STATUS_SUCCESS
        );
        assert_close(
            "cudnnRmsNormForwardF32",
            &read_f32(dy, rows * cols),
            &rms_ref,
            1e-4,
        );
        assert_eq!(
            cudnnSoftmaxForwardF32(dnn, dx, dy, rows as u32, cols as u32),
            CUDNN_STATUS_SUCCESS
        );
        assert_close(
            "cudnnSoftmaxForwardF32",
            &read_f32(dy, rows * cols),
            &sm_ref,
            1e-5,
        );
        let _ = cuMemFree_v2(dx);
        let _ = cuMemFree_v2(dgamma);
        let _ = cuMemFree_v2(dbeta);
        let _ = cuMemFree_v2(dy);

        // 5. Scaled dot-product attention (batch_heads=2, seq_len=8, head_dim=16, causal & non-causal)
        let (bh, seq, dim) = (2usize, 8usize, 16usize);
        let scale = 1.0f32 / (dim as f32).sqrt();
        let q: Vec<f32> = (0..bh * seq * dim)
            .map(|i| ((i % 7) as f32) * 0.2 - 0.6)
            .collect();
        let k_t: Vec<f32> = (0..bh * seq * dim)
            .map(|i| ((i % 5) as f32) * 0.25 - 0.5)
            .collect();
        let v: Vec<f32> = (0..bh * seq * dim)
            .map(|i| ((i % 11) as f32) * 0.1 - 0.4)
            .collect();
        let dq = alloc_f32(&q);
        let dk = alloc_f32(&k_t);
        let dv = alloc_f32(&v);
        let dout = alloc_f32(&vec![0f32; bh * seq * dim]);
        for causal in [0u32, 1u32] {
            let mut ref_o = vec![0f32; bh * seq * dim];
            for b_i in 0..bh {
                let base = b_i * seq * dim;
                for qi in 0..seq {
                    let j_end = if causal != 0 { qi + 1 } else { seq };
                    let mut scores = vec![0f32; j_end];
                    let mut max_s = f32::NEG_INFINITY;
                    for (j, slot) in scores.iter_mut().enumerate() {
                        let mut dot = 0f32;
                        for d in 0..dim {
                            dot += q[base + qi * dim + d] * k_t[base + j * dim + d];
                        }
                        let s = dot * scale;
                        *slot = s;
                        if s > max_s {
                            max_s = s;
                        }
                    }
                    let exps: Vec<f32> = scores.iter().map(|s| (s - max_s).exp()).collect();
                    let denom: f32 = exps.iter().sum();
                    for d in 0..dim {
                        let mut acc = 0f32;
                        for j in 0..j_end {
                            acc += (exps[j] / denom) * v[base + j * dim + d];
                        }
                        ref_o[base + qi * dim + d] = acc;
                    }
                }
            }
            assert_eq!(
                cudnnScaledDotProductAttentionF32(
                    dnn, dq, dk, dv, dout, bh as u32, seq as u32, dim as u32, scale, causal
                ),
                CUDNN_STATUS_SUCCESS
            );
            let label = if causal != 0 {
                "sdpa_attention_causal"
            } else {
                "sdpa_attention_full"
            };
            assert_close(label, &read_f32(dout, ref_o.len()), &ref_o, 1e-4);
        }
        let _ = cuMemFree_v2(dq);
        let _ = cuMemFree_v2(dk);
        let _ = cuMemFree_v2(dv);
        let _ = cuMemFree_v2(dout);

        // 6. Managed memory + CUDA Graph C ABI round-trip
        let mut mptr: *mut c_void = ptr::null_mut();
        // SAFETY: Valid stack pointer.
        unsafe {
            assert_eq!(cudaMallocManaged(&mut mptr, 1024, 0), CUDA_SUCCESS);
        }
        assert_eq!(
            cudaMemAdvise(mptr, 1024, CUDA_MEM_ADVISE_SET_READ_MOSTLY, 0),
            CUDA_SUCCESS
        );
        assert_eq!(
            cudaMemPrefetchAsync(mptr, 1024, 0, ptr::null_mut()),
            CUDA_SUCCESS
        );
        assert_eq!(cudaFree(mptr), CUDA_SUCCESS);

        let mut graph: CudaGraph = ptr::null_mut();
        let mut exec: CudaGraphExec = ptr::null_mut();
        assert_eq!(cudaStreamBeginCapture(ptr::null_mut(), 0), CUDA_SUCCESS);
        // SAFETY: Valid stack output pointers.
        unsafe {
            assert_eq!(
                cudaStreamEndCapture(ptr::null_mut(), &mut graph),
                CUDA_SUCCESS
            );
            assert_eq!(cudaGraphInstantiate(&mut exec, graph, 0), CUDA_SUCCESS);
        }
        assert_eq!(cudaGraphLaunch(exec, ptr::null_mut()), CUDA_SUCCESS);
        assert_eq!(cudaGraphExecDestroy(exec), CUDA_SUCCESS);
        assert_eq!(cudaGraphDestroy(graph), CUDA_SUCCESS);

        // 7. cuda-oxide DisjointSlice SAXPY executed live on Lavapipe
        let len = 128usize;
        let sx: Vec<f32> = (0..len).map(|i| i as f32 * 0.5).collect();
        let sy0: Vec<f32> = (0..len).map(|i| -(i as f32) * 0.25).collect();
        let alpha_sx = 2.0f32;
        let sy_ref: Vec<f32> = sx
            .iter()
            .zip(sy0.iter())
            .map(|(xv, yv)| alpha_sx * xv + yv)
            .collect();
        let dx = alloc_f32(&sx);
        let dy = alloc_f32(&sy0);
        validate_disjoint_slices(&[
            DisjointSliceDesc {
                base_ptr: dx,
                len: len as u64,
                elem_size: 4,
                mutable: false,
            },
            DisjointSliceDesc {
                base_ptr: dy,
                len: len as u64,
                elem_size: 4,
                mutable: true,
            },
        ])
        .expect("disjoint slices valid");
        {
            let mut rt = lock_rt();
            let fid = ensure_ml_func(&mut rt, "cuda_oxide_saxpy").expect("load cuda_oxide_saxpy");
            let mut px = dx;
            let mut py = dy;
            let mut plen = len as u32;
            let mut pa = alpha_sx;
            let mut params = [
                (&mut px as *mut u64).cast::<c_void>(),
                (&mut py as *mut u64).cast::<c_void>(),
                (&mut plen as *mut u32).cast::<c_void>(),
                (&mut pa as *mut f32).cast::<c_void>(),
            ];
            let grid = [(len as u32).div_ceil(SIMT_BLOCK_THREADS), 1, 1];
            // SAFETY: Valid kernel parameter pointers.
            let rc = unsafe {
                launch_kernel_impl(
                    &mut rt,
                    fid,
                    grid,
                    [SIMT_BLOCK_THREADS, 1, 1],
                    0,
                    params.as_mut_ptr(),
                    ptr::null_mut(),
                )
            };
            assert_eq!(rc, CUDA_SUCCESS);
        }
        assert_close("cuda_oxide_saxpy", &read_f32(dy, len), &sy_ref, 1e-5);
        let _ = cuMemFree_v2(dx);
        let _ = cuMemFree_v2(dy);

        // 8. cuTile Tile-track lowered GEMM and Flash-Attention executed live on Lavapipe
        let (gemm_entry, gemm_ptx, gemm_local) =
            crate::cuda_rust::lower_tile_to_ptx(&TileKernelDesc::gemm_8x8_f32())
                .expect("lower cutile gemm");
        let (flash_entry, flash_ptx, flash_local) =
            crate::cuda_rust::lower_tile_to_ptx(&TileKernelDesc::flash_attention_f32(16))
                .expect("lower cutile flash attn");
        let da8 = alloc_f32(&ba[..64]);
        let db8 = alloc_f32(&bb[..64]);
        let dc8 = alloc_f32(&vec![0f32; 64]);
        {
            let mut rt = lock_rt();
            let p_mod = parse_ptx(&gemm_ptx).expect("parse cutile gemm");
            let names: Vec<String> = p_mod.entries.iter().map(|e| e.name.clone()).collect();
            let mid = rt
                .state
                .load_module(gemm_ptx, names)
                .expect("load cutile gemm");
            rt.parsed_modules.insert(mid, p_mod);
            let fid = rt
                .state
                .get_function(mid, gemm_entry)
                .expect("get cutile gemm");
            let mut pa = da8;
            let mut pb = db8;
            let mut pc = dc8;
            let mut pm = 8u32;
            let mut pn = 8u32;
            let mut pk = 8u32;
            let mut palpha = 1.0f32;
            let mut pbeta = 0.0f32;
            let mut params = [
                (&mut pa as *mut u64).cast::<c_void>(),
                (&mut pb as *mut u64).cast::<c_void>(),
                (&mut pc as *mut u64).cast::<c_void>(),
                (&mut pm as *mut u32).cast::<c_void>(),
                (&mut pn as *mut u32).cast::<c_void>(),
                (&mut pk as *mut u32).cast::<c_void>(),
                (&mut palpha as *mut f32).cast::<c_void>(),
                (&mut pbeta as *mut f32).cast::<c_void>(),
            ];
            // SAFETY: Valid parameter pointers matching `cutile_gemm_f32`.
            let rc = unsafe {
                launch_kernel_impl(
                    &mut rt,
                    fid,
                    [1, 1, 1],
                    gemm_local,
                    0,
                    params.as_mut_ptr(),
                    ptr::null_mut(),
                )
            };
            assert_eq!(rc, CUDA_SUCCESS);
        }
        assert_close("cutile_gemm_f32", &read_f32(dc8, 64), &bc_ref[..64], 1e-4);
        let _ = cuMemFree_v2(da8);
        let _ = cuMemFree_v2(db8);
        let _ = cuMemFree_v2(dc8);

        let dq_f = alloc_f32(&q);
        let dk_f = alloc_f32(&k_t);
        let dv_f = alloc_f32(&v);
        let dout_f = alloc_f32(&vec![0f32; bh * seq * dim]);
        let mut flash_ref = vec![0f32; bh * seq * dim];
        for b_i in 0..bh {
            let base = b_i * seq * dim;
            for qi in 0..seq {
                let mut scores = vec![0f32; seq];
                let mut max_s = f32::NEG_INFINITY;
                for (j, slot) in scores.iter_mut().enumerate() {
                    let mut dot = 0f32;
                    for d in 0..dim {
                        dot += q[base + qi * dim + d] * k_t[base + j * dim + d];
                    }
                    let s = dot * scale;
                    *slot = s;
                    if s > max_s {
                        max_s = s;
                    }
                }
                let exps: Vec<f32> = scores.iter().map(|s| (s - max_s).exp()).collect();
                let denom: f32 = exps.iter().sum();
                for d in 0..dim {
                    let mut acc = 0f32;
                    for j in 0..seq {
                        acc += (exps[j] / denom) * v[base + j * dim + d];
                    }
                    flash_ref[base + qi * dim + d] = acc;
                }
            }
        }
        {
            let mut rt = lock_rt();
            let p_mod = parse_ptx(&flash_ptx).expect("parse cutile flash");
            let names: Vec<String> = p_mod.entries.iter().map(|e| e.name.clone()).collect();
            let mid = rt
                .state
                .load_module(flash_ptx, names)
                .expect("load cutile flash");
            rt.parsed_modules.insert(mid, p_mod);
            let fid = rt
                .state
                .get_function(mid, flash_entry)
                .expect("get cutile flash");
            let mut pq = dq_f;
            let mut pk = dk_f;
            let mut pv = dv_f;
            let mut po = dout_f;
            let mut pseq = seq as u32;
            let mut pdim = dim as u32;
            let mut ps = scale;
            let mut pc = 0u32;
            let mut params = [
                (&mut pq as *mut u64).cast::<c_void>(),
                (&mut pk as *mut u64).cast::<c_void>(),
                (&mut pv as *mut u64).cast::<c_void>(),
                (&mut po as *mut u64).cast::<c_void>(),
                (&mut pseq as *mut u32).cast::<c_void>(),
                (&mut pdim as *mut u32).cast::<c_void>(),
                (&mut ps as *mut f32).cast::<c_void>(),
                (&mut pc as *mut u32).cast::<c_void>(),
            ];
            // SAFETY: Valid parameter pointers matching `cutile_flash_attn_f32`.
            let rc = unsafe {
                launch_kernel_impl(
                    &mut rt,
                    fid,
                    [seq as u32, 1, bh as u32],
                    flash_local,
                    0,
                    params.as_mut_ptr(),
                    ptr::null_mut(),
                )
            };
            assert_eq!(rc, CUDA_SUCCESS);
        }
        assert_close(
            "cutile_flash_attn_f32",
            &read_f32(dout_f, flash_ref.len()),
            &flash_ref,
            1e-4,
        );
        let _ = cuMemFree_v2(dq_f);
        let _ = cuMemFree_v2(dk_f);
        let _ = cuMemFree_v2(dv_f);
        let _ = cuMemFree_v2(dout_f);

        assert_eq!(cublasDestroy_v2(blas), CUBLAS_STATUS_SUCCESS);
        assert_eq!(cublasLtDestroy(blas_lt), CUBLAS_STATUS_SUCCESS);
        assert_eq!(cudnnDestroy(dnn), CUDNN_STATUS_SUCCESS);
    }
}
