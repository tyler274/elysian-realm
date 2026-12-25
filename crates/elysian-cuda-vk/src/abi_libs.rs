//! Additional CUDA ecosystem C ABI library shims (`DAB-787`):
//! - **cuBLAS / cuBLASLt**: stream/version queries, `cublasHgemm`, `cublasGemmEx`,
//!   `cublasGemmStridedBatchedEx`, and descriptor/layout/preference lifecycle APIs.
//! - **NVRTC**: pure-Rust PTX pass-through frontend and syntax validation backed by
//!   `elysian-cuda-vk-core::ptx::parse_ptx` (zero proprietary `libnvrtc` dependency).
//! - **NVML**: refcounted init/shutdown lifecycle and device/memory/UUID/version
//!   queries backed by the crate's Vulkan device enumeration.

use core::ffi::{CStr, c_char, c_int, c_uint, c_void};
use core::ptr;
#[cfg(not(loom))]
use core::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::collections::BTreeMap;
use std::sync::{Mutex, OnceLock};

#[cfg(loom)]
use loom::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

use elysian_cuda_vk_core::ptx::parse_ptx;

use crate::ml_runtime::{
    CUBLAS_STATUS_INVALID_VALUE, CUBLAS_STATUS_NOT_INITIALIZED, CUBLAS_STATUS_SUCCESS,
    CublasHandle, cublas_get_stream, cublas_has_handle, cublasSgemm_v2, cublasSgemmStridedBatched,
    validate_gemm_shapes,
};
use crate::{
    CUDA_SUCCESS, CUdevice, CUdeviceptr, CUstream, cuDeviceGetCount, cuDeviceGetName,
    cuDeviceTotalMem_v2, cuDriverGetVersion, cuInit,
};

// ============================================================================
// Shared constants & data types
// ============================================================================

/// Reported cuBLAS version matching CUDA 12.6 (`120600`).
pub const CUBLAS_VERSION: c_int = 120_600;
/// `CUBLAS_STATUS_NOT_SUPPORTED` status code.
pub const CUBLAS_STATUS_NOT_SUPPORTED: c_int = 15;
/// `CUBLAS_STATUS_ALLOC_FAILED` status code.
pub const CUBLAS_STATUS_ALLOC_FAILED: c_int = 3;

/// CUDA data type: 32-bit IEEE float (`CUDA_R_32F`).
pub const CUDA_R_32F: c_int = 0;
/// CUDA data type: 16-bit IEEE float (`CUDA_R_16F`).
pub const CUDA_R_16F: c_int = 2;
/// CUDA data type: 16-bit bfloat (`CUDA_R_16BF`).
pub const CUDA_R_16BF: c_int = 14;

/// NVRTC major/minor version matching CUDA 12.6.
pub const NVRTC_VERSION_MAJOR: c_int = 12;
pub const NVRTC_VERSION_MINOR: c_int = 6;

/// NVRTC result codes.
pub const NVRTC_SUCCESS: c_int = 0;
pub const NVRTC_ERROR_OUT_OF_MEMORY: c_int = 1;
pub const NVRTC_ERROR_PROGRAM_CREATION_FAILURE: c_int = 2;
pub const NVRTC_ERROR_INVALID_INPUT: c_int = 3;
pub const NVRTC_ERROR_INVALID_PROGRAM: c_int = 4;
pub const NVRTC_ERROR_INVALID_OPTION: c_int = 5;
pub const NVRTC_ERROR_COMPILATION: c_int = 6;

/// NVML result codes.
pub const NVML_SUCCESS: c_int = 0;
pub const NVML_ERROR_UNINITIALIZED: c_int = 1;
pub const NVML_ERROR_INVALID_ARGUMENT: c_int = 2;
pub const NVML_ERROR_NOT_SUPPORTED: c_int = 3;
pub const NVML_ERROR_NOT_FOUND: c_int = 6;
pub const NVML_ERROR_INSUFFICIENT_SIZE: c_int = 7;
pub const NVML_ERROR_DRIVER_NOT_LOADED: c_int = 9;
pub const NVML_ERROR_UNKNOWN: c_int = 999;

/// Opaque cuBLASLt descriptor, layout, and preference handles.
pub type CublasLtMatmulDescHandle = *mut c_void;
pub type CublasLtMatrixLayoutHandle = *mut c_void;
pub type CublasLtMatmulPreferenceHandle = *mut c_void;
/// Opaque NVRTC program handle.
pub type NvrtcProgram = *mut c_void;
/// Opaque NVML device handle.
pub type NvmlDevice = *mut c_void;

/// NVML device memory information (`nvmlMemory_t`).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct NvmlMemory {
    /// Total installed device memory in bytes.
    pub total: u64,
    /// Unallocated device memory in bytes.
    pub free: u64,
    /// Allocated device memory in bytes.
    pub used: u64,
}

/// Pure-safe `nvmlInit`/`nvmlShutdown` atomic reference counter.
pub struct NvmlRefcount {
    refs: AtomicUsize,
}

impl Default for NvmlRefcount {
    fn default() -> Self {
        Self::new()
    }
}

impl NvmlRefcount {
    /// Creates an uninitialized refcount (`refs == 0`).
    #[cfg(not(loom))]
    pub const fn new() -> Self {
        Self {
            refs: AtomicUsize::new(0),
        }
    }

    /// Creates an uninitialized refcount (`refs == 0`) under `cfg(loom)`.
    #[cfg(loom)]
    pub fn new() -> Self {
        Self {
            refs: AtomicUsize::new(0),
        }
    }

    /// Increments the active init count, saturating against overflow.
    /// Returns the previous reference count (`0` means caller transitioned uninit -> init).
    pub fn acquire(&self) -> Option<usize> {
        let mut cur = self.refs.load(Ordering::Acquire);
        loop {
            let next = cur.checked_add(1)?;
            match self
                .refs
                .compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Acquire)
            {
                Ok(prev) => return Some(prev),
                Err(actual) => cur = actual,
            }
        }
    }

    /// Decrements the active init count if initialized (`refs > 0`).
    /// Returns `Some(new_refs)` on success or `None` if already uninitialized.
    pub fn release(&self) -> Option<usize> {
        let mut cur = self.refs.load(Ordering::Acquire);
        loop {
            if cur == 0 {
                return None;
            }
            let next = cur - 1;
            match self
                .refs
                .compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Acquire)
            {
                Ok(_) => return Some(next),
                Err(actual) => cur = actual,
            }
        }
    }

    /// Returns `true` if at least one active initialization exists.
    pub fn is_initialized(&self) -> bool {
        self.refs.load(Ordering::Acquire) > 0
    }

    /// Returns the current reference count snapshot.
    pub fn count(&self) -> usize {
        self.refs.load(Ordering::Acquire)
    }
}

/// Lock-free monotonic handle ID generator (never returns `0`).
pub struct MonotonicHandleGen {
    next: AtomicU64,
}

impl Default for MonotonicHandleGen {
    fn default() -> Self {
        Self::new()
    }
}

impl MonotonicHandleGen {
    /// Creates a generator starting at ID `1`.
    #[cfg(not(loom))]
    pub const fn new() -> Self {
        Self {
            next: AtomicU64::new(1),
        }
    }

    /// Creates a generator starting at ID `1` under `cfg(loom)`.
    #[cfg(loom)]
    pub fn new() -> Self {
        Self {
            next: AtomicU64::new(1),
        }
    }

    /// Allocates the next non-zero unique handle ID, or `None` if exhausted.
    pub fn alloc(&self) -> Option<u64> {
        let mut cur = self.next.load(Ordering::Acquire);
        loop {
            if cur == 0 || cur == u64::MAX {
                return None;
            }
            match self
                .next
                .compare_exchange_weak(cur, cur + 1, Ordering::AcqRel, Ordering::Acquire)
            {
                Ok(id) => return Some(id),
                Err(actual) => cur = actual,
            }
        }
    }
}

// ============================================================================
// Internal handle tables
// ============================================================================

const MAX_ATTR_BYTES: usize = 64;

#[derive(Clone, Debug)]
struct LtMatmulDescState {
    compute_type: c_int,
    scale_type: c_int,
    attrs: BTreeMap<c_int, Vec<u8>>,
}

#[derive(Clone, Copy, Debug)]
struct LtMatrixLayoutState {
    data_type: c_int,
    rows: u64,
    cols: u64,
    ld: i64,
}

#[derive(Clone, Copy, Debug, Default)]
struct LtPreferenceState {
    _reserved: u64,
}

#[derive(Clone, Debug)]
struct NvrtcProgramState {
    source: String,
    _name: String,
    ptx: Option<String>,
    log: String,
}

struct AbiLibsState {
    lt_descs: BTreeMap<u64, LtMatmulDescState>,
    lt_layouts: BTreeMap<u64, LtMatrixLayoutState>,
    lt_prefs: BTreeMap<u64, LtPreferenceState>,
    nvrtc_programs: BTreeMap<u64, NvrtcProgramState>,
}

impl AbiLibsState {
    const fn new() -> Self {
        Self {
            lt_descs: BTreeMap::new(),
            lt_layouts: BTreeMap::new(),
            lt_prefs: BTreeMap::new(),
            nvrtc_programs: BTreeMap::new(),
        }
    }
}

fn libs_state() -> &'static Mutex<AbiLibsState> {
    static STATE: OnceLock<Mutex<AbiLibsState>> = OnceLock::new();
    STATE.get_or_init(|| Mutex::new(AbiLibsState::new()))
}

fn lock_libs() -> std::sync::MutexGuard<'static, AbiLibsState> {
    libs_state()
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

#[cfg(not(loom))]
fn next_lib_handle() -> Option<u64> {
    static GEN: MonotonicHandleGen = MonotonicHandleGen::new();
    GEN.alloc()
}

#[cfg(loom)]
fn next_lib_handle() -> Option<u64> {
    None
}

#[cfg(not(loom))]
static NVML_REFS: NvmlRefcount = NvmlRefcount::new();

#[cfg(not(loom))]
fn nvml_refs() -> &'static NvmlRefcount {
    &NVML_REFS
}

/// Validates matrix dimensions and returns `true` if `data_type` is supported for
/// execution by the current FP32 tiled SPIR-V kernels.
pub const fn is_gemm_dtype_supported(a_type: c_int, b_type: c_int, c_type: c_int) -> bool {
    a_type == CUDA_R_32F && b_type == CUDA_R_32F && c_type == CUDA_R_32F
}

/// Writes a NUL-terminated ASCII/UTF-8 string into `dst` (up to `dst_len` bytes).
///
/// # Safety
/// `dst` must be valid and writable for `dst_len` bytes when non-null.
unsafe fn copy_cstr_bounded(dst: *mut c_char, dst_len: usize, src: &str) -> c_int {
    if dst.is_null() || dst_len == 0 {
        return NVML_ERROR_INVALID_ARGUMENT;
    }
    let bytes = src.as_bytes();
    if bytes.len() + 1 > dst_len {
        return NVML_ERROR_INSUFFICIENT_SIZE;
    }
    // SAFETY: Caller guarantees `dst` is writable for `dst_len >= bytes.len() + 1`.
    unsafe {
        ptr::copy_nonoverlapping(bytes.as_ptr(), dst.cast::<u8>(), bytes.len());
        *dst.add(bytes.len()) = 0;
    }
    NVML_SUCCESS
}

/// Copies a caller-supplied NUL-terminated C string safely.
///
/// # Safety
/// `ptr` must be null or point to a valid NUL-terminated C string.
unsafe fn read_opt_cstr(ptr: *const c_char, fallback: &str) -> Result<String, c_int> {
    if ptr.is_null() {
        return Ok(fallback.to_owned());
    }
    // SAFETY: Caller guarantees valid NUL-terminated string.
    let s = unsafe { CStr::from_ptr(ptr) }
        .to_str()
        .map_err(|_| NVRTC_ERROR_INVALID_INPUT)?;
    Ok(s.to_owned())
}

// ============================================================================
// cuBLAS / cuBLASLt C ABI Extensions
// ============================================================================

/// Retrieves the stream handle currently associated with `handle`.
///
/// # Safety
/// `stream_id` must be a valid writable pointer.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cublasGetStream_v2(
    handle: CublasHandle,
    stream_id: *mut CUstream,
) -> c_int {
    if stream_id.is_null() {
        return CUBLAS_STATUS_INVALID_VALUE;
    }
    let id = handle.addr() as u64;
    let Some(stream) = cublas_get_stream(id) else {
        return CUBLAS_STATUS_NOT_INITIALIZED;
    };
    // SAFETY: Non-null caller-supplied output pointer.
    unsafe { *stream_id = ptr::without_provenance_mut(stream as usize) };
    CUBLAS_STATUS_SUCCESS
}

/// Returns the cuBLAS library version (`120600` for CUDA 12.6).
///
/// # Safety
/// `version` must be a valid writable pointer.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cublasGetVersion_v2(handle: CublasHandle, version: *mut c_int) -> c_int {
    if version.is_null() {
        return CUBLAS_STATUS_INVALID_VALUE;
    }
    let id = handle.addr() as u64;
    if !cublas_has_handle(id) {
        return CUBLAS_STATUS_NOT_INITIALIZED;
    }
    // SAFETY: Non-null caller-supplied output pointer.
    unsafe { *version = CUBLAS_VERSION };
    CUBLAS_STATUS_SUCCESS
}

/// Half-precision GEMM (`cublasHgemm`).
///
/// Validates handle and matrix dimensions, then fails closed with
/// `CUBLAS_STATUS_NOT_SUPPORTED` until FP16 GEMM SPIR-V kernels are wired.
#[unsafe(no_mangle)]
#[allow(clippy::too_many_arguments)]
pub extern "C" fn cublasHgemm(
    handle: CublasHandle,
    _transa: c_int,
    _transb: c_int,
    m: c_int,
    n: c_int,
    k: c_int,
    alpha: *const u16,
    _a: CUdeviceptr,
    _lda: c_int,
    _b: CUdeviceptr,
    _ldb: c_int,
    beta: *const u16,
    _c: CUdeviceptr,
    _ldc: c_int,
) -> c_int {
    if !cublas_has_handle(handle.addr() as u64) {
        return CUBLAS_STATUS_NOT_INITIALIZED;
    }
    if alpha.is_null() || beta.is_null() || m < 0 || n < 0 || k < 0 {
        return CUBLAS_STATUS_INVALID_VALUE;
    }
    if validate_gemm_shapes(m as u32, n as u32, k as u32, 1).is_err() {
        return CUBLAS_STATUS_INVALID_VALUE;
    }
    CUBLAS_STATUS_NOT_SUPPORTED
}

/// Generic typed GEMM (`cublasGemmEx`). Dispatches `CUDA_R_32F` directly to
/// [`cublasSgemm_v2`] and rejects unsupported data types fail-closed.
///
/// # Safety
/// `alpha` and `beta` must point to readable scalars of the matching compute type.
#[unsafe(no_mangle)]
#[allow(clippy::too_many_arguments)]
pub unsafe extern "C" fn cublasGemmEx(
    handle: CublasHandle,
    _transa: c_int,
    _transb: c_int,
    m: c_int,
    n: c_int,
    k: c_int,
    alpha: *const c_void,
    a: CUdeviceptr,
    a_type: c_int,
    _lda: c_int,
    b: CUdeviceptr,
    b_type: c_int,
    _ldb: c_int,
    beta: *const c_void,
    c: CUdeviceptr,
    c_type: c_int,
    _ldc: c_int,
    _compute_type: c_int,
    _algo: c_int,
) -> c_int {
    if !cublas_has_handle(handle.addr() as u64) {
        return CUBLAS_STATUS_NOT_INITIALIZED;
    }
    if alpha.is_null() || beta.is_null() || m < 0 || n < 0 || k < 0 {
        return CUBLAS_STATUS_INVALID_VALUE;
    }
    if !is_gemm_dtype_supported(a_type, b_type, c_type) {
        return CUBLAS_STATUS_NOT_SUPPORTED;
    }
    // SAFETY: Caller guarantees `alpha` and `beta` point to readable `f32` values for `CUDA_R_32F`.
    let alpha_f32 = unsafe { *alpha.cast::<f32>() };
    let beta_f32 = unsafe { *beta.cast::<f32>() };
    cublasSgemm_v2(
        handle, m as u32, n as u32, k as u32, alpha_f32, a, b, beta_f32, c,
    )
}

/// Strided batched typed GEMM (`cublasGemmStridedBatchedEx`). Dispatches
/// `CUDA_R_32F` directly to [`cublasSgemmStridedBatched`] and rejects
/// unsupported data types fail-closed.
///
/// # Safety
/// `alpha` and `beta` must point to readable scalars of the matching compute type.
#[unsafe(no_mangle)]
#[allow(clippy::too_many_arguments)]
pub unsafe extern "C" fn cublasGemmStridedBatchedEx(
    handle: CublasHandle,
    _transa: c_int,
    _transb: c_int,
    m: c_int,
    n: c_int,
    k: c_int,
    alpha: *const c_void,
    a: CUdeviceptr,
    a_type: c_int,
    _lda: c_int,
    stride_a: i64,
    b: CUdeviceptr,
    b_type: c_int,
    _ldb: c_int,
    stride_b: i64,
    beta: *const c_void,
    c: CUdeviceptr,
    c_type: c_int,
    _ldc: c_int,
    stride_c: i64,
    batch_count: c_int,
    _compute_type: c_int,
    _algo: c_int,
) -> c_int {
    if !cublas_has_handle(handle.addr() as u64) {
        return CUBLAS_STATUS_NOT_INITIALIZED;
    }
    if alpha.is_null()
        || beta.is_null()
        || m < 0
        || n < 0
        || k < 0
        || stride_a < 0
        || stride_b < 0
        || stride_c < 0
        || batch_count < 0
    {
        return CUBLAS_STATUS_INVALID_VALUE;
    }
    if !is_gemm_dtype_supported(a_type, b_type, c_type) {
        return CUBLAS_STATUS_NOT_SUPPORTED;
    }
    let (Ok(sa), Ok(sb), Ok(sc)) = (
        u32::try_from(stride_a),
        u32::try_from(stride_b),
        u32::try_from(stride_c),
    ) else {
        return CUBLAS_STATUS_INVALID_VALUE;
    };
    // SAFETY: Caller guarantees `alpha` and `beta` point to readable `f32` values for `CUDA_R_32F`.
    let alpha_f32 = unsafe { *alpha.cast::<f32>() };
    let beta_f32 = unsafe { *beta.cast::<f32>() };
    cublasSgemmStridedBatched(
        handle,
        m as u32,
        n as u32,
        k as u32,
        alpha_f32,
        a,
        sa,
        b,
        sb,
        beta_f32,
        c,
        sc,
        batch_count as u32,
    )
}

/// Creates a `cublasLt` matmul descriptor.
///
/// # Safety
/// `matmul_desc` must be a valid writable pointer.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cublasLtMatmulDescCreate(
    matmul_desc: *mut CublasLtMatmulDescHandle,
    compute_type: c_int,
    scale_type: c_int,
) -> c_int {
    if matmul_desc.is_null() {
        return CUBLAS_STATUS_INVALID_VALUE;
    }
    let Some(id) = next_lib_handle() else {
        return CUBLAS_STATUS_ALLOC_FAILED;
    };
    lock_libs().lt_descs.insert(
        id,
        LtMatmulDescState {
            compute_type,
            scale_type,
            attrs: BTreeMap::new(),
        },
    );
    // SAFETY: Non-null caller-supplied output pointer.
    unsafe { *matmul_desc = ptr::without_provenance_mut(id as usize) };
    CUBLAS_STATUS_SUCCESS
}

/// Destroys a `cublasLt` matmul descriptor.
#[unsafe(no_mangle)]
pub extern "C" fn cublasLtMatmulDescDestroy(matmul_desc: CublasLtMatmulDescHandle) -> c_int {
    let id = matmul_desc.addr() as u64;
    if lock_libs().lt_descs.remove(&id).is_some() {
        CUBLAS_STATUS_SUCCESS
    } else {
        CUBLAS_STATUS_INVALID_VALUE
    }
}

/// Sets an attribute payload on a `cublasLt` matmul descriptor.
///
/// # Safety
/// `buf` must be readable for `size_in_bytes` bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cublasLtMatmulDescSetAttribute(
    matmul_desc: CublasLtMatmulDescHandle,
    attr: c_int,
    buf: *const c_void,
    size_in_bytes: usize,
) -> c_int {
    if buf.is_null() || size_in_bytes == 0 || size_in_bytes > MAX_ATTR_BYTES {
        return CUBLAS_STATUS_INVALID_VALUE;
    }
    let id = matmul_desc.addr() as u64;
    let mut state = lock_libs();
    let Some(desc) = state.lt_descs.get_mut(&id) else {
        return CUBLAS_STATUS_INVALID_VALUE;
    };
    // SAFETY: Caller guarantees `buf` is readable for `size_in_bytes`.
    let bytes = unsafe { core::slice::from_raw_parts(buf.cast::<u8>(), size_in_bytes) };
    desc.attrs.insert(attr, bytes.to_vec());
    let _ = (desc.compute_type, desc.scale_type);
    CUBLAS_STATUS_SUCCESS
}

/// Creates a `cublasLt` matrix layout descriptor.
///
/// # Safety
/// `mat_layout` must be a valid writable pointer.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cublasLtMatrixLayoutCreate(
    mat_layout: *mut CublasLtMatrixLayoutHandle,
    data_type: c_int,
    rows: u64,
    cols: u64,
    ld: i64,
) -> c_int {
    if mat_layout.is_null() || rows == 0 || cols == 0 || ld < 0 {
        return CUBLAS_STATUS_INVALID_VALUE;
    }
    let Some(id) = next_lib_handle() else {
        return CUBLAS_STATUS_ALLOC_FAILED;
    };
    lock_libs().lt_layouts.insert(
        id,
        LtMatrixLayoutState {
            data_type,
            rows,
            cols,
            ld,
        },
    );
    // SAFETY: Non-null caller-supplied output pointer.
    unsafe { *mat_layout = ptr::without_provenance_mut(id as usize) };
    CUBLAS_STATUS_SUCCESS
}

/// Destroys a `cublasLt` matrix layout descriptor.
#[unsafe(no_mangle)]
pub extern "C" fn cublasLtMatrixLayoutDestroy(mat_layout: CublasLtMatrixLayoutHandle) -> c_int {
    let id = mat_layout.addr() as u64;
    if let Some(removed) = lock_libs().lt_layouts.remove(&id) {
        let _ = (removed.data_type, removed.rows, removed.cols, removed.ld);
        CUBLAS_STATUS_SUCCESS
    } else {
        CUBLAS_STATUS_INVALID_VALUE
    }
}

/// Creates a `cublasLt` matmul preference descriptor.
///
/// # Safety
/// `pref` must be a valid writable pointer.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cublasLtMatmulPreferenceCreate(
    pref: *mut CublasLtMatmulPreferenceHandle,
) -> c_int {
    if pref.is_null() {
        return CUBLAS_STATUS_INVALID_VALUE;
    }
    let Some(id) = next_lib_handle() else {
        return CUBLAS_STATUS_ALLOC_FAILED;
    };
    lock_libs()
        .lt_prefs
        .insert(id, LtPreferenceState::default());
    // SAFETY: Non-null caller-supplied output pointer.
    unsafe { *pref = ptr::without_provenance_mut(id as usize) };
    CUBLAS_STATUS_SUCCESS
}

/// Destroys a `cublasLt` matmul preference descriptor.
#[unsafe(no_mangle)]
pub extern "C" fn cublasLtMatmulPreferenceDestroy(pref: CublasLtMatmulPreferenceHandle) -> c_int {
    let id = pref.addr() as u64;
    if lock_libs().lt_prefs.remove(&id).is_some() {
        CUBLAS_STATUS_SUCCESS
    } else {
        CUBLAS_STATUS_INVALID_VALUE
    }
}

// ============================================================================
// NVRTC C ABI (pure-Rust PTX pass-through & validation)
// ============================================================================

/// Returns the reported NVRTC version (`major = 12`, `minor = 6`).
///
/// # Safety
/// `major` and `minor` must be valid writable pointers.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nvrtcVersion(major: *mut c_int, minor: *mut c_int) -> c_int {
    if major.is_null() || minor.is_null() {
        return NVRTC_ERROR_INVALID_INPUT;
    }
    // SAFETY: Non-null caller-supplied output pointers.
    unsafe {
        *major = NVRTC_VERSION_MAJOR;
        *minor = NVRTC_VERSION_MINOR;
    }
    NVRTC_SUCCESS
}

/// Creates an NVRTC program holding PTX source text (zero proprietary `libnvrtc`).
///
/// # Safety
/// `prog` must be writable; `src` must be a valid NUL-terminated C string;
/// `name` may be null or a valid NUL-terminated C string.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nvrtcCreateProgram(
    prog: *mut NvrtcProgram,
    src: *const c_char,
    name: *const c_char,
    _num_headers: c_int,
    _headers: *const *const c_char,
    _include_names: *const *const c_char,
) -> c_int {
    if prog.is_null() || src.is_null() {
        return NVRTC_ERROR_INVALID_INPUT;
    }
    // SAFETY: Caller guarantees valid NUL-terminated pointers.
    let Ok(source) = (unsafe { read_opt_cstr(src, "") }) else {
        return NVRTC_ERROR_PROGRAM_CREATION_FAILURE;
    };
    // SAFETY: Caller guarantees `name` is null or valid NUL-terminated string.
    let Ok(prog_name) = (unsafe { read_opt_cstr(name, "program.ptx") }) else {
        return NVRTC_ERROR_PROGRAM_CREATION_FAILURE;
    };
    let Some(id) = next_lib_handle() else {
        return NVRTC_ERROR_OUT_OF_MEMORY;
    };
    lock_libs().nvrtc_programs.insert(
        id,
        NvrtcProgramState {
            source,
            _name: prog_name,
            ptx: None,
            log: String::new(),
        },
    );
    // SAFETY: Non-null caller-supplied output pointer.
    unsafe { *prog = ptr::without_provenance_mut(id as usize) };
    NVRTC_SUCCESS
}

/// Destroys an NVRTC program handle.
///
/// # Safety
/// `prog` must be a valid pointer to a program handle created by [`nvrtcCreateProgram`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nvrtcDestroyProgram(prog: *mut NvrtcProgram) -> c_int {
    if prog.is_null() {
        return NVRTC_ERROR_INVALID_PROGRAM;
    }
    // SAFETY: Non-null caller-supplied handle pointer.
    let id = unsafe { *prog }.addr() as u64;
    if lock_libs().nvrtc_programs.remove(&id).is_none() {
        return NVRTC_ERROR_INVALID_PROGRAM;
    }
    // SAFETY: Clear caller's handle slot to prevent accidental reuse.
    unsafe { *prog = ptr::null_mut() };
    NVRTC_SUCCESS
}

/// Validates PTX pass-through program text via `elysian_cuda_vk_core::ptx::parse_ptx`.
///
/// Non-PTX raw CUDA C++ source fails closed with `NVRTC_ERROR_COMPILATION` and
/// records a diagnostic message retrievable via [`nvrtcGetProgramLog`].
///
/// # Safety
/// `options` must contain `num_options` valid NUL-terminated C strings when `num_options > 0`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nvrtcCompileProgram(
    prog: NvrtcProgram,
    num_options: c_int,
    options: *const *const c_char,
) -> c_int {
    if num_options < 0 || (num_options > 0 && options.is_null()) {
        return NVRTC_ERROR_INVALID_OPTION;
    }
    let id = prog.addr() as u64;
    let mut state = lock_libs();
    let Some(entry) = state.nvrtc_programs.get_mut(&id) else {
        return NVRTC_ERROR_INVALID_PROGRAM;
    };
    match parse_ptx(&entry.source) {
        Ok(parsed) if !parsed.entries.is_empty() => {
            entry.ptx = Some(entry.source.clone());
            entry.log = format!(
                "ptx-passthrough ok: {} entry point(s)\n",
                parsed.entries.len()
            );
            NVRTC_SUCCESS
        }
        Ok(_) => {
            entry.ptx = None;
            entry.log = "error: pure-Rust NVRTC frontend supports validated PTX pass-through only (no .entry found)\n".to_owned();
            NVRTC_ERROR_COMPILATION
        }
        Err(err) => {
            entry.ptx = None;
            entry.log = format!(
                "error: pure-Rust NVRTC frontend supports validated PTX pass-through only: {err:?}\n"
            );
            NVRTC_ERROR_COMPILATION
        }
    }
}

/// Returns the byte length (including trailing NUL) of compiled PTX output.
///
/// # Safety
/// `ptx_size_ret` must be a valid writable pointer.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nvrtcGetPTXSize(prog: NvrtcProgram, ptx_size_ret: *mut usize) -> c_int {
    if ptx_size_ret.is_null() {
        return NVRTC_ERROR_INVALID_INPUT;
    }
    let id = prog.addr() as u64;
    let state = lock_libs();
    let Some(entry) = state.nvrtc_programs.get(&id) else {
        return NVRTC_ERROR_INVALID_PROGRAM;
    };
    let Some(ptx) = entry.ptx.as_deref() else {
        return NVRTC_ERROR_INVALID_PROGRAM;
    };
    // SAFETY: Non-null caller-supplied output pointer.
    unsafe { *ptx_size_ret = ptx.len() + 1 };
    NVRTC_SUCCESS
}

/// Copies the compiled NUL-terminated PTX output into `ptx_out`.
///
/// # Safety
/// `ptx_out` must be writable for at least the size returned by [`nvrtcGetPTXSize`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nvrtcGetPTX(prog: NvrtcProgram, ptx_out: *mut c_char) -> c_int {
    if ptx_out.is_null() {
        return NVRTC_ERROR_INVALID_INPUT;
    }
    let id = prog.addr() as u64;
    let state = lock_libs();
    let Some(entry) = state.nvrtc_programs.get(&id) else {
        return NVRTC_ERROR_INVALID_PROGRAM;
    };
    let Some(ptx) = entry.ptx.as_deref() else {
        return NVRTC_ERROR_INVALID_PROGRAM;
    };
    // SAFETY: Caller sizes `ptx_out` via `nvrtcGetPTXSize`.
    unsafe {
        ptr::copy_nonoverlapping(ptx.as_ptr(), ptx_out.cast::<u8>(), ptx.len());
        *ptx_out.add(ptx.len()) = 0;
    }
    NVRTC_SUCCESS
}

/// Returns the byte length (including trailing NUL) of the program log.
///
/// # Safety
/// `log_size_ret` must be a valid writable pointer.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nvrtcGetProgramLogSize(
    prog: NvrtcProgram,
    log_size_ret: *mut usize,
) -> c_int {
    if log_size_ret.is_null() {
        return NVRTC_ERROR_INVALID_INPUT;
    }
    let id = prog.addr() as u64;
    let state = lock_libs();
    let Some(entry) = state.nvrtc_programs.get(&id) else {
        return NVRTC_ERROR_INVALID_PROGRAM;
    };
    // SAFETY: Non-null caller-supplied output pointer.
    unsafe { *log_size_ret = entry.log.len() + 1 };
    NVRTC_SUCCESS
}

/// Copies the NUL-terminated program diagnostic log into `log_out`.
///
/// # Safety
/// `log_out` must be writable for at least the size returned by [`nvrtcGetProgramLogSize`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nvrtcGetProgramLog(prog: NvrtcProgram, log_out: *mut c_char) -> c_int {
    if log_out.is_null() {
        return NVRTC_ERROR_INVALID_INPUT;
    }
    let id = prog.addr() as u64;
    let state = lock_libs();
    let Some(entry) = state.nvrtc_programs.get(&id) else {
        return NVRTC_ERROR_INVALID_PROGRAM;
    };
    // SAFETY: Caller sizes `log_out` via `nvrtcGetProgramLogSize`.
    unsafe {
        ptr::copy_nonoverlapping(entry.log.as_ptr(), log_out.cast::<u8>(), entry.log.len());
        *log_out.add(entry.log.len()) = 0;
    }
    NVRTC_SUCCESS
}

/// Returns a static NUL-terminated error message for an NVRTC result code.
#[unsafe(no_mangle)]
pub extern "C" fn nvrtcGetErrorString(result: c_int) -> *const c_char {
    let msg: &'static [u8] = match result {
        NVRTC_SUCCESS => b"NVRTC_SUCCESS\0",
        NVRTC_ERROR_OUT_OF_MEMORY => b"NVRTC_ERROR_OUT_OF_MEMORY\0",
        NVRTC_ERROR_PROGRAM_CREATION_FAILURE => b"NVRTC_ERROR_PROGRAM_CREATION_FAILURE\0",
        NVRTC_ERROR_INVALID_INPUT => b"NVRTC_ERROR_INVALID_INPUT\0",
        NVRTC_ERROR_INVALID_PROGRAM => b"NVRTC_ERROR_INVALID_PROGRAM\0",
        NVRTC_ERROR_INVALID_OPTION => b"NVRTC_ERROR_INVALID_OPTION\0",
        NVRTC_ERROR_COMPILATION => b"NVRTC_ERROR_COMPILATION\0",
        _ => b"NVRTC_ERROR_UNKNOWN\0",
    };
    msg.as_ptr().cast::<c_char>()
}

// ============================================================================
// NVML C ABI (refcounted lifecycle + Vulkan device queries)
// ============================================================================

/// Initializes NVML with flags, incrementing the atomic reference count.
#[unsafe(no_mangle)]
pub extern "C" fn nvmlInitWithFlags(_flags: c_uint) -> c_int {
    let rc = cuInit(0);
    if rc != CUDA_SUCCESS {
        return NVML_ERROR_DRIVER_NOT_LOADED;
    }
    #[cfg(not(loom))]
    if nvml_refs().acquire().is_none() {
        return NVML_ERROR_UNKNOWN;
    }
    NVML_SUCCESS
}

/// Initializes NVML (`nvmlInit_v2`).
#[unsafe(no_mangle)]
pub extern "C" fn nvmlInit_v2() -> c_int {
    nvmlInitWithFlags(0)
}

/// Shuts down one NVML reference, failing cleanly if not initialized.
#[unsafe(no_mangle)]
pub extern "C" fn nvmlShutdown() -> c_int {
    #[cfg(not(loom))]
    if nvml_refs().release().is_none() {
        return NVML_ERROR_UNINITIALIZED;
    }
    NVML_SUCCESS
}

fn require_nvml_init() -> Result<(), c_int> {
    #[cfg(not(loom))]
    if !nvml_refs().is_initialized() {
        return Err(NVML_ERROR_UNINITIALIZED);
    }
    Ok(())
}

/// Returns the number of available compute devices (`nvmlDeviceGetCount_v2`).
///
/// # Safety
/// `device_count` must be a valid writable pointer.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nvmlDeviceGetCount_v2(device_count: *mut c_uint) -> c_int {
    if device_count.is_null() {
        return NVML_ERROR_INVALID_ARGUMENT;
    }
    if let Err(e) = require_nvml_init() {
        return e;
    }
    let mut count: c_int = 0;
    // SAFETY: Stack-allocated `count` pointer is valid and writable.
    let rc = unsafe { cuDeviceGetCount(&mut count) };
    if rc != CUDA_SUCCESS || count < 0 {
        return NVML_ERROR_UNKNOWN;
    }
    // SAFETY: Non-null caller-supplied output pointer.
    unsafe { *device_count = count as c_uint };
    NVML_SUCCESS
}

/// Maps device ordinal `index` to an opaque `NvmlDevice` handle.
///
/// # Safety
/// `device` must be a valid writable pointer.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nvmlDeviceGetHandleByIndex_v2(
    index: c_uint,
    device: *mut NvmlDevice,
) -> c_int {
    if device.is_null() {
        return NVML_ERROR_INVALID_ARGUMENT;
    }
    if let Err(e) = require_nvml_init() {
        return e;
    }
    let mut count: c_int = 0;
    // SAFETY: Stack-allocated `count` pointer is valid and writable.
    let rc = unsafe { cuDeviceGetCount(&mut count) };
    if rc != CUDA_SUCCESS || count < 0 {
        return NVML_ERROR_UNKNOWN;
    }
    if index >= count as c_uint {
        return NVML_ERROR_NOT_FOUND;
    }
    // Encode ordinal + 1 so handle 0 stays reserved for null/invalid.
    // SAFETY: Non-null caller-supplied output pointer.
    unsafe { *device = ptr::without_provenance_mut(index as usize + 1) };
    NVML_SUCCESS
}

fn decode_nvml_device(device: NvmlDevice) -> Result<CUdevice, c_int> {
    let raw = device.addr();
    if raw == 0 {
        return Err(NVML_ERROR_INVALID_ARGUMENT);
    }
    c_int::try_from(raw - 1).map_err(|_| NVML_ERROR_INVALID_ARGUMENT)
}

/// Queries the device name string (`nvmlDeviceGetName`).
///
/// # Safety
/// `name` must be writable for at least `length` bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nvmlDeviceGetName(
    device: NvmlDevice,
    name: *mut c_char,
    length: c_uint,
) -> c_int {
    if name.is_null() || length == 0 {
        return NVML_ERROR_INVALID_ARGUMENT;
    }
    if let Err(e) = require_nvml_init() {
        return e;
    }
    let dev = match decode_nvml_device(device) {
        Ok(d) => d,
        Err(e) => return e,
    };
    let len_i32 = match c_int::try_from(length) {
        Ok(v) if v > 0 => v,
        _ => return NVML_ERROR_INVALID_ARGUMENT,
    };
    // SAFETY: Caller guarantees `name` has capacity `length`.
    let rc = unsafe { cuDeviceGetName(name, len_i32, dev) };
    if rc == CUDA_SUCCESS {
        NVML_SUCCESS
    } else {
        NVML_ERROR_NOT_FOUND
    }
}

/// Queries device total/free/used memory (`nvmlDeviceGetMemoryInfo`).
///
/// # Safety
/// `memory` must be a valid writable pointer.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nvmlDeviceGetMemoryInfo(
    device: NvmlDevice,
    memory: *mut NvmlMemory,
) -> c_int {
    if memory.is_null() {
        return NVML_ERROR_INVALID_ARGUMENT;
    }
    if let Err(e) = require_nvml_init() {
        return e;
    }
    let dev = match decode_nvml_device(device) {
        Ok(d) => d,
        Err(e) => return e,
    };
    let mut total_bytes: usize = 0;
    // SAFETY: Stack-allocated `total_bytes` pointer is valid and writable.
    let rc = unsafe { cuDeviceTotalMem_v2(&mut total_bytes, dev) };
    if rc != CUDA_SUCCESS {
        return NVML_ERROR_NOT_FOUND;
    }
    let total = total_bytes as u64;
    // SAFETY: Non-null caller-supplied output pointer.
    unsafe {
        *memory = NvmlMemory {
            total,
            free: total,
            used: 0,
        };
    }
    NVML_SUCCESS
}

/// Returns a deterministic synthetic UUID for the Vulkan-backed device (`nvmlDeviceGetUUID`).
///
/// # Safety
/// `uuid` must be writable for at least `length` bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nvmlDeviceGetUUID(
    device: NvmlDevice,
    uuid: *mut c_char,
    length: c_uint,
) -> c_int {
    if uuid.is_null() || length == 0 {
        return NVML_ERROR_INVALID_ARGUMENT;
    }
    if let Err(e) = require_nvml_init() {
        return e;
    }
    let dev = match decode_nvml_device(device) {
        Ok(d) => d,
        Err(e) => return e,
    };
    let text = format!("GPU-elysian-vk-{dev:08x}-0000-0000-000000000000");
    // SAFETY: Caller guarantees `uuid` has capacity `length`.
    unsafe { copy_cstr_bounded(uuid, length as usize, &text) }
}

/// Queries the reported driver version string (`nvmlSystemGetDriverVersion`).
///
/// # Safety
/// `version` must be writable for at least `length` bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nvmlSystemGetDriverVersion(version: *mut c_char, length: c_uint) -> c_int {
    if version.is_null() || length == 0 {
        return NVML_ERROR_INVALID_ARGUMENT;
    }
    if let Err(e) = require_nvml_init() {
        return e;
    }
    let mut raw: c_int = 0;
    // SAFETY: Stack-allocated `raw` pointer is valid and writable.
    let rc = unsafe { cuDriverGetVersion(&mut raw) };
    if rc != CUDA_SUCCESS {
        return NVML_ERROR_UNKNOWN;
    }
    let major = raw / 1000;
    let minor = (raw % 1000) / 10;
    let text = format!("elysian-cuda-vk-{major}.{minor}");
    // SAFETY: Caller guarantees `version` has capacity `length`.
    unsafe { copy_cstr_bounded(version, length as usize, &text) }
}

/// Returns a static NUL-terminated error string for an NVML result code.
#[unsafe(no_mangle)]
pub extern "C" fn nvmlErrorString(result: c_int) -> *const c_char {
    let msg: &'static [u8] = match result {
        NVML_SUCCESS => b"Success\0",
        NVML_ERROR_UNINITIALIZED => b"Uninitialized\0",
        NVML_ERROR_INVALID_ARGUMENT => b"Invalid Argument\0",
        NVML_ERROR_NOT_SUPPORTED => b"Not Supported\0",
        NVML_ERROR_NOT_FOUND => b"Not Found\0",
        NVML_ERROR_INSUFFICIENT_SIZE => b"Insufficient Size\0",
        NVML_ERROR_DRIVER_NOT_LOADED => b"Driver Not Loaded\0",
        _ => b"Unknown Error\0",
    };
    msg.as_ptr().cast::<c_char>()
}

#[cfg(all(test, not(loom)))]
mod tests {
    use super::*;
    use std::ffi::CString;

    #[test]
    fn nvrtc_validates_ptx_passthrough_and_rejects_raw_cpp() {
        let valid_ptx = CString::new(
            ".version 7.0\n.target sm_75\n.address_size 64\n.visible .entry noop() { ret; }\n",
        )
        .unwrap();
        let mut prog: NvrtcProgram = ptr::null_mut();
        // SAFETY: Valid pointers for test call.
        unsafe {
            assert_eq!(
                nvrtcCreateProgram(
                    &mut prog,
                    valid_ptx.as_ptr(),
                    ptr::null(),
                    0,
                    ptr::null(),
                    ptr::null()
                ),
                NVRTC_SUCCESS
            );
            assert_eq!(nvrtcCompileProgram(prog, 0, ptr::null()), NVRTC_SUCCESS);
            let mut sz: usize = 0;
            assert_eq!(nvrtcGetPTXSize(prog, &mut sz), NVRTC_SUCCESS);
            assert!(sz > 1);
            let mut buf = vec![0i8; sz];
            assert_eq!(nvrtcGetPTX(prog, buf.as_mut_ptr()), NVRTC_SUCCESS);
            assert_eq!(nvrtcDestroyProgram(&mut prog), NVRTC_SUCCESS);
            assert!(prog.is_null());
        }

        let bad_src = CString::new("__global__ void k() {}").unwrap();
        // SAFETY: Valid pointers for test call.
        unsafe {
            assert_eq!(
                nvrtcCreateProgram(
                    &mut prog,
                    bad_src.as_ptr(),
                    ptr::null(),
                    0,
                    ptr::null(),
                    ptr::null()
                ),
                NVRTC_SUCCESS
            );
            assert_eq!(
                nvrtcCompileProgram(prog, 0, ptr::null()),
                NVRTC_ERROR_COMPILATION
            );
            let mut log_sz: usize = 0;
            assert_eq!(nvrtcGetProgramLogSize(prog, &mut log_sz), NVRTC_SUCCESS);
            assert!(log_sz > 1);
            let mut log = vec![0i8; log_sz];
            assert_eq!(nvrtcGetProgramLog(prog, log.as_mut_ptr()), NVRTC_SUCCESS);
            assert_eq!(nvrtcDestroyProgram(&mut prog), NVRTC_SUCCESS);
        }
    }

    #[test]
    fn cublas_lt_descriptors_lifecycle_and_validation() {
        let mut desc: CublasLtMatmulDescHandle = ptr::null_mut();
        let mut layout: CublasLtMatrixLayoutHandle = ptr::null_mut();
        let mut pref: CublasLtMatmulPreferenceHandle = ptr::null_mut();
        let val: c_int = 1;
        // SAFETY: Valid pointers for test call.
        unsafe {
            assert_eq!(
                cublasLtMatmulDescCreate(&mut desc, CUDA_R_32F, CUDA_R_32F),
                CUBLAS_STATUS_SUCCESS
            );
            assert_eq!(
                cublasLtMatmulDescSetAttribute(
                    desc,
                    0,
                    (&val as *const c_int).cast::<c_void>(),
                    core::mem::size_of::<c_int>()
                ),
                CUBLAS_STATUS_SUCCESS
            );
            assert_eq!(cublasLtMatmulDescDestroy(desc), CUBLAS_STATUS_SUCCESS);
            assert_eq!(cublasLtMatmulDescDestroy(desc), CUBLAS_STATUS_INVALID_VALUE);

            assert_eq!(
                cublasLtMatrixLayoutCreate(&mut layout, CUDA_R_32F, 4, 4, 4),
                CUBLAS_STATUS_SUCCESS
            );
            assert_eq!(cublasLtMatrixLayoutDestroy(layout), CUBLAS_STATUS_SUCCESS);

            assert_eq!(
                cublasLtMatmulPreferenceCreate(&mut pref),
                CUBLAS_STATUS_SUCCESS
            );
            assert_eq!(cublasLtMatmulPreferenceDestroy(pref), CUBLAS_STATUS_SUCCESS);
        }
    }

    #[test]
    fn nvml_refcount_balances_and_rejects_underflow() {
        let rc = NvmlRefcount::new();
        assert!(!rc.is_initialized());
        assert_eq!(rc.release(), None);
        assert_eq!(rc.acquire(), Some(0));
        assert_eq!(rc.acquire(), Some(1));
        assert!(rc.is_initialized());
        assert_eq!(rc.release(), Some(1));
        assert!(rc.is_initialized());
        assert_eq!(rc.release(), Some(0));
        assert!(!rc.is_initialized());
        assert_eq!(rc.release(), None);
    }

    #[test]
    fn gemm_dtype_support_matches_fp32_kernels() {
        assert!(is_gemm_dtype_supported(CUDA_R_32F, CUDA_R_32F, CUDA_R_32F));
        assert!(!is_gemm_dtype_supported(CUDA_R_16F, CUDA_R_16F, CUDA_R_16F));
        assert!(!is_gemm_dtype_supported(
            CUDA_R_16BF,
            CUDA_R_16BF,
            CUDA_R_32F
        ));
    }
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    #[kani::proof]
    fn kani_gemm_dtype_gate_fail_closed() {
        let a: c_int = kani::any();
        let b: c_int = kani::any();
        let c: c_int = kani::any();
        let ok = is_gemm_dtype_supported(a, b, c);
        assert_eq!(ok, a == CUDA_R_32F && b == CUDA_R_32F && c == CUDA_R_32F);
    }

    #[kani::proof]
    fn kani_nvml_device_handle_roundtrip() {
        let index: u32 = kani::any();
        let encoded = (index as usize).checked_add(1);
        if let Some(raw) = encoded {
            if raw > 0 && raw - 1 <= c_int::MAX as usize {
                let decoded = decode_nvml_device(ptr::without_provenance_mut(raw));
                assert_eq!(decoded, Ok(index as c_int));
            }
        }
        assert_eq!(
            decode_nvml_device(ptr::null_mut()),
            Err(NVML_ERROR_INVALID_ARGUMENT)
        );
    }
}
