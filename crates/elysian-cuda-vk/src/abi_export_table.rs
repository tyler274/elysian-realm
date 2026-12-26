//! Clean-room `cuGetExportTable` UUID registry, per-thread default stream
//! (`_ptds` / `_ptsz`) driver variants, and legacy unversioned `_v2` aliases
//! (`DAB-799`).
//!
//! # Observed behavior note
//! `cuGetExportTable` is an undocumented CUDA Driver entry point queried by
//! static `cudart` (`11.x`-`13.x`) using 128-bit GUIDs. Only publicly observed,
//! clean-room interfaces are registered here with safe fail-closed handlers
//! (zero copied NVIDIA code or headers). Any unknown UUID fails closed with
//! `CUDA_ERROR_NOT_SUPPORTED` and logs a single-line hex UUID to `stderr` so
//! the `cuda-vk-compat-e2e` harness can record exact missing GUIDs per toolkit.

use core::ffi::{c_char, c_int, c_uchar, c_uint, c_void};
use core::ptr;
#[cfg(not(loom))]
use core::sync::atomic::{AtomicU64, Ordering};

#[cfg(loom)]
use loom::sync::atomic::{AtomicU64, Ordering};

use crate::abi_driver::{
    cuCtxPopCurrent_v2, cuCtxPushCurrent_v2, cuDevicePrimaryCtxReset_v2,
    cuDevicePrimaryCtxSetFlags_v2, cuLinkAddData_v2, cuLinkCreate_v2, cuMemAllocHost_v2,
    cuMemGetAddressRange_v2, cuMemGetInfo_v2, cuMemcpyDtoDAsync_v2, cuMemcpyDtoHAsync_v2,
    cuMemcpyHtoDAsync_v2, cuMemsetD8Async, cuMemsetD32Async, cuModuleGetGlobal_v2,
    cuStreamBeginCapture_v2, cuStreamQuery, cuStreamWaitEvent,
};
use crate::abi_types::{CUDA_ERROR_NOT_SUPPORTED, CUuuid};
use crate::{
    CUDA_ERROR_INVALID_VALUE, CUDA_SUCCESS, CUcontext, CUdevice, CUdeviceptr, CUevent, CUfunction,
    CUlinkState, CUmodule, CUresult, CUstream, cuCtxCreate_v2, cuCtxDestroy_v2, cuCtxSynchronize,
    cuDevicePrimaryCtxRelease_v2, cuDeviceTotalMem_v2, cuEventDestroy_v2, cuEventRecord,
    cuLaunchKernel, cuMemAlloc_v2, cuMemFree_v2, cuMemcpyDtoD_v2, cuMemcpyDtoH_v2, cuMemcpyHtoD_v2,
    cuMemsetD8_v2, cuMemsetD32_v2, cuStreamDestroy_v2, cuStreamSynchronize,
};

// ============================================================================
// Per-thread default stream (`cudaStreamLegacy` / `cudaStreamPerThread`)
// ============================================================================

/// Sentinel handle for the legacy default stream (`cudaStreamLegacy`).
pub const CUDA_STREAM_LEGACY: usize = 0x1;
/// Sentinel handle for the per-thread default stream (`cudaStreamPerThread`).
pub const CUDA_STREAM_PER_THREAD: usize = 0x2;

/// High-bit tag separating synthetic per-thread default stream IDs from explicit streams.
pub const PER_THREAD_STREAM_TAG: u64 = 1u64 << 63;

/// Classification of a raw `CUstream` handle.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StreamKind {
    /// Legacy default stream (`0` or `CUDA_STREAM_LEGACY`).
    LegacyDefault,
    /// Per-thread default stream (`CUDA_STREAM_PER_THREAD`).
    PerThreadDefault,
    /// Caller-created explicit stream handle.
    Explicit(u64),
}

/// Classifies a raw `CUstream` handle using strict-provenance `.addr()`.
#[inline]
pub fn classify_stream(h_stream: CUstream) -> StreamKind {
    classify_stream_addr(h_stream.addr())
}

/// Pure address classification matching [`classify_stream`].
#[inline]
pub const fn classify_stream_addr(addr: usize) -> StreamKind {
    match addr {
        0 | CUDA_STREAM_LEGACY => StreamKind::LegacyDefault,
        CUDA_STREAM_PER_THREAD => StreamKind::PerThreadDefault,
        other => StreamKind::Explicit(other as u64),
    }
}

/// Pure mapping from `(StreamKind, thread_id)` to canonical logical stream ID.
///
/// - `LegacyDefault` maps to `0` for all threads (shared legacy synchronization domain).
/// - `PerThreadDefault` maps to `PER_THREAD_STREAM_TAG | thread_id` (isolated per thread).
/// - `Explicit(id)` preserves `id`.
#[inline]
pub const fn resolve_stream_id(kind: StreamKind, thread_id: u64) -> u64 {
    match kind {
        StreamKind::LegacyDefault => 0,
        StreamKind::PerThreadDefault => {
            PER_THREAD_STREAM_TAG | (thread_id & !PER_THREAD_STREAM_TAG)
        }
        StreamKind::Explicit(id) => id,
    }
}

/// Atomic tracker for per-thread default stream assignments (Loom-compatible).
pub struct PerThreadStreamTracker {
    legacy_epoch: AtomicU64,
    next_thread_slot: AtomicU64,
}

impl Default for PerThreadStreamTracker {
    fn default() -> Self {
        Self::new()
    }
}

impl PerThreadStreamTracker {
    /// Creates a new tracker with legacy epoch `0` and thread slot counter `1`.
    #[cfg(not(loom))]
    pub const fn new() -> Self {
        Self {
            legacy_epoch: AtomicU64::new(0),
            next_thread_slot: AtomicU64::new(1),
        }
    }

    /// Creates a new tracker under `cfg(loom)`.
    #[cfg(loom)]
    pub fn new() -> Self {
        Self {
            legacy_epoch: AtomicU64::new(0),
            next_thread_slot: AtomicU64::new(1),
        }
    }

    /// Allocates a unique non-zero logical thread slot ID (`1..`).
    pub fn alloc_thread_slot(&self) -> Option<u64> {
        let mut cur = self.next_thread_slot.load(Ordering::Acquire);
        loop {
            if cur == 0 || cur >= PER_THREAD_STREAM_TAG {
                return None;
            }
            match self.next_thread_slot.compare_exchange_weak(
                cur,
                cur + 1,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(id) => return Some(id),
                Err(actual) => cur = actual,
            }
        }
    }

    /// Advances the shared legacy stream epoch and returns the new epoch.
    pub fn bump_legacy_epoch(&self) -> u64 {
        self.legacy_epoch
            .fetch_add(1, Ordering::AcqRel)
            .wrapping_add(1)
    }

    /// Reads the shared legacy stream epoch.
    pub fn legacy_epoch(&self) -> u64 {
        self.legacy_epoch.load(Ordering::Acquire)
    }
}

// ============================================================================
// Clean-room `cuGetExportTable` UUID registry
// ============================================================================

/// Observed `cudart_interface` GUID `{6BD5FB6C-5BF4-E74A-8987-D93912FD9DF9}`
/// encoded in little-endian Microsoft/CUDA `GUID` byte layout.
pub const UUID_CUDART_INTERFACE: [u8; 16] = [
    0x6c, 0xfb, 0xd5, 0x6b, 0xf4, 0x5b, 0x4a, 0xe7, 0x89, 0x87, 0xd9, 0x39, 0x12, 0xfd, 0x9d, 0xf9,
];

/// Fail-closed stub slot placed inside clean-room export tables for unverified
/// internal driver callbacks until live `nvcc -cudart=static` traces confirm them.
extern "C" fn unsupported_export_slot() -> CUresult {
    CUDA_ERROR_NOT_SUPPORTED
}

/// Static clean-room vtable header for `UUID_CUDART_INTERFACE`.
/// Slot 0 records byte size (`sizeof(table)`); remaining slots fail closed.
#[repr(C)]
struct CudartInterfaceTable {
    size_bytes: usize,
    unverified_slot_1: extern "C" fn() -> CUresult,
}

static CUDART_INTERFACE_TABLE: CudartInterfaceTable = CudartInterfaceTable {
    size_bytes: core::mem::size_of::<CudartInterfaceTable>(),
    unverified_slot_1: unsupported_export_slot,
};

/// Metadata descriptor for one registered export table entry.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ExportTableEntry {
    /// 16-byte GUID identifying the requested internal table.
    pub uuid: [u8; 16],
    /// Human-readable name for diagnostics and README documentation.
    pub name: &'static str,
    /// Table byte length header value.
    pub size_bytes: usize,
}

/// Result classification for a clean-room `cuGetExportTable` lookup.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ExportTableLookupStatus {
    /// Entry matched, unique, and has a non-zero header size.
    Found,
    /// UUID is not registered (fails closed with `CUDA_ERROR_NOT_SUPPORTED`).
    NotFound,
    /// Registry failed validation (duplicate UUID or zero-sized table).
    InvalidRegistry,
}

impl ExportTableEntry {
    /// Returns `true` iff this entry has a non-empty name and non-zero size.
    #[must_use]
    pub const fn is_valid(&self) -> bool {
        !self.name.is_empty() && self.size_bytes >= core::mem::size_of::<usize>()
    }
}

/// Pure-safe lookup registry over known clean-room export table UUIDs.
pub struct ExportTableRegistry<'a> {
    entries: &'a [ExportTableEntry],
}

impl<'a> ExportTableRegistry<'a> {
    /// Constructs a registry over `entries`.
    pub const fn new(entries: &'a [ExportTableEntry]) -> Self {
        Self { entries }
    }

    /// Returns the number of registered UUID entries.
    pub const fn len(&self) -> usize {
        self.entries.len()
    }

    /// Returns `true` if no entries are registered.
    pub const fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Looks up `uuid` and returns its matching entry, or `None` if unknown.
    pub fn lookup(&self, uuid: &[u8; 16]) -> Option<&'a ExportTableEntry> {
        self.entries.iter().find(|e| &e.uuid == uuid)
    }

    /// Returns `true` iff every entry is valid and all UUIDs are pairwise distinct.
    #[must_use]
    pub const fn validate_all(&self) -> bool {
        let mut i = 0usize;
        while i < self.entries.len() {
            if !self.entries[i].is_valid() {
                return false;
            }
            i += 1;
        }
        self.has_unique_uuids()
    }

    /// Fail-closed lookup returning `(status, Option<entry>)`.
    #[must_use]
    pub fn lookup_checked(
        &self,
        uuid: &[u8; 16],
    ) -> (ExportTableLookupStatus, Option<&'a ExportTableEntry>) {
        if !self.validate_all() {
            return (ExportTableLookupStatus::InvalidRegistry, None);
        }
        match self.lookup(uuid) {
            Some(entry) => (ExportTableLookupStatus::Found, Some(entry)),
            None => (ExportTableLookupStatus::NotFound, None),
        }
    }

    /// Returns `true` iff all registered UUIDs are pairwise distinct.
    pub const fn has_unique_uuids(&self) -> bool {
        let mut i = 0usize;
        while i < self.entries.len() {
            let mut j = i + 1;
            while j < self.entries.len() {
                let mut same = true;
                let mut k = 0usize;
                while k < 16 {
                    if self.entries[i].uuid[k] != self.entries[j].uuid[k] {
                        same = false;
                        break;
                    }
                    k += 1;
                }
                if same {
                    return false;
                }
                j += 1;
            }
            i += 1;
        }
        true
    }
}

/// Built-in clean-room export table metadata.
pub const KNOWN_EXPORT_TABLES: &[ExportTableEntry] = &[ExportTableEntry {
    uuid: UUID_CUDART_INTERFACE,
    name: "cudart_interface",
    size_bytes: core::mem::size_of::<CudartInterfaceTable>(),
}];

/// Formats a 16-byte UUID as lowercase hex for single-line diagnostic logging.
pub fn format_uuid_hex(bytes: &[u8; 16]) -> String {
    let mut out = String::with_capacity(32);
    for b in bytes {
        use core::fmt::Write;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

/// Parses a 32-character hexadecimal UUID string into raw 16-byte form.
/// Rejects wrong lengths and any non-hex ASCII character fail-closed.
#[must_use]
pub const fn parse_uuid_hex(hex: &str) -> Option<[u8; 16]> {
    let bytes = hex.as_bytes();
    if bytes.len() != 32 {
        return None;
    }
    let mut out = [0u8; 16];
    let mut i = 0usize;
    while i < 16 {
        let Some(hi) = hex_nibble(bytes[i * 2]) else {
            return None;
        };
        let Some(lo) = hex_nibble(bytes[i * 2 + 1]) else {
            return None;
        };
        out[i] = (hi << 4) | lo;
        i += 1;
    }
    Some(out)
}

#[inline]
const fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn is_supported_export_table(uuid: &[u8; 16]) -> bool {
    let registry = ExportTableRegistry::new(KNOWN_EXPORT_TABLES);
    matches!(
        registry.lookup_checked(uuid),
        (ExportTableLookupStatus::Found, Some(_))
    ) && *uuid == UUID_CUDART_INTERFACE
}

/// Queries an internal CUDA Driver export table by 128-bit UUID.
///
/// Unknown UUIDs fail closed with `CUDA_ERROR_NOT_SUPPORTED` and emit a
/// single-line hex UUID log to `stderr`.
///
/// # Safety
/// `pp_export_table` and `p_export_table_id` must be valid pointers.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cuGetExportTable(
    pp_export_table: *mut *const c_void,
    p_export_table_id: *const CUuuid,
) -> CUresult {
    if pp_export_table.is_null() || p_export_table_id.is_null() {
        return CUDA_ERROR_INVALID_VALUE;
    }
    // SAFETY: Non-null caller-supplied `CUuuid` pointer.
    let uuid = unsafe { (*p_export_table_id).bytes };
    if is_supported_export_table(&uuid) {
        let table_ptr: *const c_void =
            (&CUDART_INTERFACE_TABLE as *const CudartInterfaceTable).cast();
        // SAFETY: Non-null caller-supplied output pointer.
        unsafe { *pp_export_table = table_ptr };
        return CUDA_SUCCESS;
    }
    // SAFETY: Clear output pointer before returning error.
    unsafe { *pp_export_table = ptr::null() };
    let hex = format_uuid_hex(&uuid);
    eprintln!("elysian-cuda-vk: unsupported cuGetExportTable UUID {hex}");
    CUDA_ERROR_NOT_SUPPORTED
}

// ============================================================================
// Per-thread default stream (`_ptds` / `_ptsz`) driver variants
// ============================================================================

/// Normalizes `CUDA_STREAM_LEGACY` / `CUDA_STREAM_PER_THREAD` to null default
/// stream for forwarding to the current synchronous Vulkan backend.
#[inline]
fn normalize_stream_for_dispatch(h_stream: CUstream) -> CUstream {
    match classify_stream(h_stream) {
        StreamKind::LegacyDefault | StreamKind::PerThreadDefault => ptr::null_mut(),
        StreamKind::Explicit(_) => h_stream,
    }
}

/// `cuCtxSynchronize_ptds`
#[unsafe(no_mangle)]
pub extern "C" fn cuCtxSynchronize_ptds() -> CUresult {
    cuCtxSynchronize()
}

/// `cuStreamSynchronize_ptsz`
#[unsafe(no_mangle)]
pub extern "C" fn cuStreamSynchronize_ptsz(h_stream: CUstream) -> CUresult {
    cuStreamSynchronize(normalize_stream_for_dispatch(h_stream))
}

/// `cuStreamQuery_ptsz`
#[unsafe(no_mangle)]
pub extern "C" fn cuStreamQuery_ptsz(h_stream: CUstream) -> CUresult {
    cuStreamQuery(normalize_stream_for_dispatch(h_stream))
}

/// `cuStreamWaitEvent_ptsz`
#[unsafe(no_mangle)]
pub extern "C" fn cuStreamWaitEvent_ptsz(
    h_stream: CUstream,
    h_event: CUevent,
    flags: c_uint,
) -> CUresult {
    cuStreamWaitEvent(normalize_stream_for_dispatch(h_stream), h_event, flags)
}

/// `cuEventRecord_ptsz`
#[unsafe(no_mangle)]
pub extern "C" fn cuEventRecord_ptsz(h_event: CUevent, h_stream: CUstream) -> CUresult {
    cuEventRecord(h_event, normalize_stream_for_dispatch(h_stream))
}

/// `cuLaunchKernel_ptsz`
///
/// # Safety
/// Identical safety contract to [`cuLaunchKernel`].
#[unsafe(no_mangle)]
#[allow(clippy::too_many_arguments)]
pub unsafe extern "C" fn cuLaunchKernel_ptsz(
    f: CUfunction,
    grid_dim_x: c_uint,
    grid_dim_y: c_uint,
    grid_dim_z: c_uint,
    block_dim_x: c_uint,
    block_dim_y: c_uint,
    block_dim_z: c_uint,
    shared_mem_bytes: c_uint,
    h_stream: CUstream,
    kernel_params: *mut *mut c_void,
    extra: *mut *mut c_void,
) -> CUresult {
    // SAFETY: Caller upholds `cuLaunchKernel` safety requirements.
    unsafe {
        cuLaunchKernel(
            f,
            grid_dim_x,
            grid_dim_y,
            grid_dim_z,
            block_dim_x,
            block_dim_y,
            block_dim_z,
            shared_mem_bytes,
            normalize_stream_for_dispatch(h_stream),
            kernel_params,
            extra,
        )
    }
}

/// `cuMemcpyHtoDAsync_v2_ptsz`
///
/// # Safety
/// Identical safety contract to [`cuMemcpyHtoDAsync_v2`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cuMemcpyHtoDAsync_v2_ptsz(
    dst_device: CUdeviceptr,
    src_host: *const c_void,
    byte_count: usize,
    h_stream: CUstream,
) -> CUresult {
    // SAFETY: Caller upholds `cuMemcpyHtoDAsync_v2` safety requirements.
    unsafe {
        cuMemcpyHtoDAsync_v2(
            dst_device,
            src_host,
            byte_count,
            normalize_stream_for_dispatch(h_stream),
        )
    }
}

/// `cuMemcpyDtoHAsync_v2_ptsz`
///
/// # Safety
/// Identical safety contract to [`cuMemcpyDtoHAsync_v2`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cuMemcpyDtoHAsync_v2_ptsz(
    dst_host: *mut c_void,
    src_device: CUdeviceptr,
    byte_count: usize,
    h_stream: CUstream,
) -> CUresult {
    // SAFETY: Caller upholds `cuMemcpyDtoHAsync_v2` safety requirements.
    unsafe {
        cuMemcpyDtoHAsync_v2(
            dst_host,
            src_device,
            byte_count,
            normalize_stream_for_dispatch(h_stream),
        )
    }
}

/// `cuMemcpyDtoDAsync_v2_ptsz`
#[unsafe(no_mangle)]
pub extern "C" fn cuMemcpyDtoDAsync_v2_ptsz(
    dst_device: CUdeviceptr,
    src_device: CUdeviceptr,
    byte_count: usize,
    h_stream: CUstream,
) -> CUresult {
    cuMemcpyDtoDAsync_v2(
        dst_device,
        src_device,
        byte_count,
        normalize_stream_for_dispatch(h_stream),
    )
}

/// `cuMemsetD8Async_ptsz`
#[unsafe(no_mangle)]
pub extern "C" fn cuMemsetD8Async_ptsz(
    dst_device: CUdeviceptr,
    uc: c_uchar,
    n: usize,
    h_stream: CUstream,
) -> CUresult {
    cuMemsetD8Async(dst_device, uc, n, normalize_stream_for_dispatch(h_stream))
}

/// `cuMemsetD32Async_ptsz`
#[unsafe(no_mangle)]
pub extern "C" fn cuMemsetD32Async_ptsz(
    dst_device: CUdeviceptr,
    ui: c_uint,
    n: usize,
    h_stream: CUstream,
) -> CUresult {
    cuMemsetD32Async(dst_device, ui, n, normalize_stream_for_dispatch(h_stream))
}

/// `cuMemcpyHtoD_v2_ptds`
///
/// # Safety
/// Identical safety contract to [`cuMemcpyHtoD_v2`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cuMemcpyHtoD_v2_ptds(
    dst_device: CUdeviceptr,
    src_host: *const c_void,
    byte_count: usize,
) -> CUresult {
    // SAFETY: Caller upholds `cuMemcpyHtoD_v2` safety requirements.
    unsafe { cuMemcpyHtoD_v2(dst_device, src_host, byte_count) }
}

/// `cuMemcpyDtoH_v2_ptds`
///
/// # Safety
/// Identical safety contract to [`cuMemcpyDtoH_v2`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cuMemcpyDtoH_v2_ptds(
    dst_host: *mut c_void,
    src_device: CUdeviceptr,
    byte_count: usize,
) -> CUresult {
    // SAFETY: Caller upholds `cuMemcpyDtoH_v2` safety requirements.
    unsafe { cuMemcpyDtoH_v2(dst_host, src_device, byte_count) }
}

/// `cuMemcpyDtoD_v2_ptds`
#[unsafe(no_mangle)]
pub extern "C" fn cuMemcpyDtoD_v2_ptds(
    dst_device: CUdeviceptr,
    src_device: CUdeviceptr,
    byte_count: usize,
) -> CUresult {
    cuMemcpyDtoD_v2(dst_device, src_device, byte_count)
}

/// `cuMemsetD8_v2_ptds`
#[unsafe(no_mangle)]
pub extern "C" fn cuMemsetD8_v2_ptds(dst_device: CUdeviceptr, uc: c_uchar, n: usize) -> CUresult {
    cuMemsetD8_v2(dst_device, uc, n)
}

/// `cuMemsetD32_v2_ptds`
#[unsafe(no_mangle)]
pub extern "C" fn cuMemsetD32_v2_ptds(dst_device: CUdeviceptr, ui: c_uint, n: usize) -> CUresult {
    cuMemsetD32_v2(dst_device, ui, n)
}

// ============================================================================
// Legacy unversioned aliases forwarding to `_v2` driver exports
// ============================================================================

/// Legacy alias for [`cuCtxCreate_v2`].
///
/// # Safety
/// Identical safety contract to [`cuCtxCreate_v2`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cuCtxCreate(
    pctx: *mut CUcontext,
    flags: c_uint,
    dev: CUdevice,
) -> CUresult {
    // SAFETY: Caller upholds `cuCtxCreate_v2` safety requirements.
    unsafe { cuCtxCreate_v2(pctx, flags, dev) }
}

/// Legacy alias for [`cuCtxDestroy_v2`].
#[unsafe(no_mangle)]
pub extern "C" fn cuCtxDestroy(ctx: CUcontext) -> CUresult {
    cuCtxDestroy_v2(ctx)
}

/// Legacy alias for [`cuCtxPushCurrent_v2`].
#[unsafe(no_mangle)]
pub extern "C" fn cuCtxPushCurrent(ctx: CUcontext) -> CUresult {
    cuCtxPushCurrent_v2(ctx)
}

/// Legacy alias for [`cuCtxPopCurrent_v2`].
///
/// # Safety
/// Identical safety contract to [`cuCtxPopCurrent_v2`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cuCtxPopCurrent(pctx: *mut CUcontext) -> CUresult {
    // SAFETY: Caller upholds `cuCtxPopCurrent_v2` safety requirements.
    unsafe { cuCtxPopCurrent_v2(pctx) }
}

/// Legacy alias for [`cuDeviceTotalMem_v2`].
///
/// # Safety
/// Identical safety contract to [`cuDeviceTotalMem_v2`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cuDeviceTotalMem(bytes: *mut usize, dev: CUdevice) -> CUresult {
    // SAFETY: Caller upholds `cuDeviceTotalMem_v2` safety requirements.
    unsafe { cuDeviceTotalMem_v2(bytes, dev) }
}

/// Legacy alias for [`cuDevicePrimaryCtxRelease_v2`].
#[unsafe(no_mangle)]
pub extern "C" fn cuDevicePrimaryCtxRelease(dev: CUdevice) -> CUresult {
    cuDevicePrimaryCtxRelease_v2(dev)
}

/// Legacy alias for [`cuDevicePrimaryCtxReset_v2`].
#[unsafe(no_mangle)]
pub extern "C" fn cuDevicePrimaryCtxReset(dev: CUdevice) -> CUresult {
    cuDevicePrimaryCtxReset_v2(dev)
}

/// Legacy alias for [`cuDevicePrimaryCtxSetFlags_v2`].
#[unsafe(no_mangle)]
pub extern "C" fn cuDevicePrimaryCtxSetFlags(dev: CUdevice, flags: c_uint) -> CUresult {
    cuDevicePrimaryCtxSetFlags_v2(dev, flags)
}

/// Legacy alias for [`cuMemAlloc_v2`].
///
/// # Safety
/// Identical safety contract to [`cuMemAlloc_v2`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cuMemAlloc(dptr: *mut CUdeviceptr, bytesize: usize) -> CUresult {
    // SAFETY: Caller upholds `cuMemAlloc_v2` safety requirements.
    unsafe { cuMemAlloc_v2(dptr, bytesize) }
}

/// Legacy alias for [`cuMemFree_v2`].
#[unsafe(no_mangle)]
pub extern "C" fn cuMemFree(dptr: CUdeviceptr) -> CUresult {
    cuMemFree_v2(dptr)
}

/// Legacy alias for [`cuMemGetInfo_v2`].
///
/// # Safety
/// Identical safety contract to [`cuMemGetInfo_v2`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cuMemGetInfo(free: *mut usize, total: *mut usize) -> CUresult {
    // SAFETY: Caller upholds `cuMemGetInfo_v2` safety requirements.
    unsafe { cuMemGetInfo_v2(free, total) }
}

/// Legacy alias for [`cuMemAllocHost_v2`].
///
/// # Safety
/// Identical safety contract to [`cuMemAllocHost_v2`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cuMemAllocHost(pp: *mut *mut c_void, bytesize: usize) -> CUresult {
    // SAFETY: Caller upholds `cuMemAllocHost_v2` safety requirements.
    unsafe { cuMemAllocHost_v2(pp, bytesize) }
}

/// Legacy alias for [`cuMemGetAddressRange_v2`].
///
/// # Safety
/// Identical safety contract to [`cuMemGetAddressRange_v2`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cuMemGetAddressRange(
    pbase: *mut CUdeviceptr,
    psize: *mut usize,
    dptr: CUdeviceptr,
) -> CUresult {
    // SAFETY: Caller upholds `cuMemGetAddressRange_v2` safety requirements.
    unsafe { cuMemGetAddressRange_v2(pbase, psize, dptr) }
}

/// Legacy alias for [`cuMemcpyHtoD_v2`].
///
/// # Safety
/// Identical safety contract to [`cuMemcpyHtoD_v2`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cuMemcpyHtoD(
    dst_device: CUdeviceptr,
    src_host: *const c_void,
    byte_count: usize,
) -> CUresult {
    // SAFETY: Caller upholds `cuMemcpyHtoD_v2` safety requirements.
    unsafe { cuMemcpyHtoD_v2(dst_device, src_host, byte_count) }
}

/// Legacy alias for [`cuMemcpyDtoH_v2`].
///
/// # Safety
/// Identical safety contract to [`cuMemcpyDtoH_v2`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cuMemcpyDtoH(
    dst_host: *mut c_void,
    src_device: CUdeviceptr,
    byte_count: usize,
) -> CUresult {
    // SAFETY: Caller upholds `cuMemcpyDtoH_v2` safety requirements.
    unsafe { cuMemcpyDtoH_v2(dst_host, src_device, byte_count) }
}

/// Legacy alias for [`cuMemcpyDtoD_v2`].
#[unsafe(no_mangle)]
pub extern "C" fn cuMemcpyDtoD(
    dst_device: CUdeviceptr,
    src_device: CUdeviceptr,
    byte_count: usize,
) -> CUresult {
    cuMemcpyDtoD_v2(dst_device, src_device, byte_count)
}

/// Legacy alias for [`cuMemcpyHtoDAsync_v2`].
///
/// # Safety
/// Identical safety contract to [`cuMemcpyHtoDAsync_v2`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cuMemcpyHtoDAsync(
    dst_device: CUdeviceptr,
    src_host: *const c_void,
    byte_count: usize,
    h_stream: CUstream,
) -> CUresult {
    // SAFETY: Caller upholds `cuMemcpyHtoDAsync_v2` safety requirements.
    unsafe { cuMemcpyHtoDAsync_v2(dst_device, src_host, byte_count, h_stream) }
}

/// Legacy alias for [`cuMemcpyDtoHAsync_v2`].
///
/// # Safety
/// Identical safety contract to [`cuMemcpyDtoHAsync_v2`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cuMemcpyDtoHAsync(
    dst_host: *mut c_void,
    src_device: CUdeviceptr,
    byte_count: usize,
    h_stream: CUstream,
) -> CUresult {
    // SAFETY: Caller upholds `cuMemcpyDtoHAsync_v2` safety requirements.
    unsafe { cuMemcpyDtoHAsync_v2(dst_host, src_device, byte_count, h_stream) }
}

/// Legacy alias for [`cuMemcpyDtoDAsync_v2`].
#[unsafe(no_mangle)]
pub extern "C" fn cuMemcpyDtoDAsync(
    dst_device: CUdeviceptr,
    src_device: CUdeviceptr,
    byte_count: usize,
    h_stream: CUstream,
) -> CUresult {
    cuMemcpyDtoDAsync_v2(dst_device, src_device, byte_count, h_stream)
}

/// Legacy alias for [`cuMemsetD8_v2`].
#[unsafe(no_mangle)]
pub extern "C" fn cuMemsetD8(dst_device: CUdeviceptr, uc: c_uchar, n: usize) -> CUresult {
    cuMemsetD8_v2(dst_device, uc, n)
}

/// Legacy alias for [`cuMemsetD32_v2`].
#[unsafe(no_mangle)]
pub extern "C" fn cuMemsetD32(dst_device: CUdeviceptr, ui: c_uint, n: usize) -> CUresult {
    cuMemsetD32_v2(dst_device, ui, n)
}

/// Legacy alias for [`cuModuleGetGlobal_v2`].
///
/// # Safety
/// Identical safety contract to [`cuModuleGetGlobal_v2`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cuModuleGetGlobal(
    dptr: *mut CUdeviceptr,
    bytes: *mut usize,
    hmod: CUmodule,
    name: *const c_char,
) -> CUresult {
    // SAFETY: Caller upholds `cuModuleGetGlobal_v2` safety requirements.
    unsafe { cuModuleGetGlobal_v2(dptr, bytes, hmod, name) }
}

/// Legacy alias for [`cuStreamDestroy_v2`].
#[unsafe(no_mangle)]
pub extern "C" fn cuStreamDestroy(h_stream: CUstream) -> CUresult {
    cuStreamDestroy_v2(h_stream)
}

/// Legacy alias for [`cuStreamBeginCapture_v2`].
#[unsafe(no_mangle)]
pub extern "C" fn cuStreamBeginCapture(h_stream: CUstream, mode: c_int) -> CUresult {
    cuStreamBeginCapture_v2(h_stream, mode)
}

/// Legacy alias for [`cuEventDestroy_v2`].
#[unsafe(no_mangle)]
pub extern "C" fn cuEventDestroy(h_event: CUevent) -> CUresult {
    cuEventDestroy_v2(h_event)
}

/// Legacy alias for [`cuLinkCreate_v2`].
///
/// # Safety
/// Identical safety contract to [`cuLinkCreate_v2`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cuLinkCreate(
    num_options: c_uint,
    options: *mut c_int,
    option_values: *mut *mut c_void,
    state_out: *mut CUlinkState,
) -> CUresult {
    // SAFETY: Caller upholds `cuLinkCreate_v2` safety requirements.
    unsafe { cuLinkCreate_v2(num_options, options, option_values, state_out) }
}

/// Legacy alias for [`cuLinkAddData_v2`].
///
/// # Safety
/// Identical safety contract to [`cuLinkAddData_v2`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cuLinkAddData(
    state: CUlinkState,
    input_type: c_int,
    data: *mut c_void,
    size: usize,
    name: *const c_char,
    num_options: c_uint,
    options: *mut c_int,
    option_values: *mut *mut c_void,
) -> CUresult {
    // SAFETY: Caller upholds `cuLinkAddData_v2` safety requirements.
    unsafe {
        cuLinkAddData_v2(
            state,
            input_type,
            data,
            size,
            name,
            num_options,
            options,
            option_values,
        )
    }
}

#[cfg(all(test, not(loom)))]
mod tests {
    use super::*;

    #[test]
    fn export_table_known_uuid_resolves_and_unknown_fails_closed() {
        let registry = ExportTableRegistry::new(KNOWN_EXPORT_TABLES);
        assert!(registry.has_unique_uuids());
        assert_eq!(
            registry.lookup(&UUID_CUDART_INTERFACE).unwrap().name,
            "cudart_interface"
        );

        let mut table: *const c_void = ptr::null();
        let known = CUuuid {
            bytes: UUID_CUDART_INTERFACE,
        };
        // SAFETY: Valid stack pointers for test call.
        let rc = unsafe { cuGetExportTable(&mut table, &known) };
        assert_eq!(rc, CUDA_SUCCESS);
        assert!(!table.is_null());

        let unknown = CUuuid { bytes: [0xaa; 16] };
        // SAFETY: Valid stack pointers for test call.
        let rc_unk = unsafe { cuGetExportTable(&mut table, &unknown) };
        assert_eq!(rc_unk, CUDA_ERROR_NOT_SUPPORTED);
        assert!(table.is_null());

        // SAFETY: Null pointer rejection.
        assert_eq!(
            unsafe { cuGetExportTable(ptr::null_mut(), &known) },
            CUDA_ERROR_INVALID_VALUE
        );
    }

    #[test]
    fn stream_classification_and_isolation_semantics() {
        assert_eq!(classify_stream_addr(0), StreamKind::LegacyDefault);
        assert_eq!(
            classify_stream_addr(CUDA_STREAM_LEGACY),
            StreamKind::LegacyDefault
        );
        assert_eq!(
            classify_stream_addr(CUDA_STREAM_PER_THREAD),
            StreamKind::PerThreadDefault
        );
        assert_eq!(classify_stream_addr(0x100), StreamKind::Explicit(0x100));

        // Legacy default aliases across threads; per-thread default isolates.
        assert_eq!(
            resolve_stream_id(StreamKind::LegacyDefault, 1),
            resolve_stream_id(StreamKind::LegacyDefault, 2)
        );
        let p1 = resolve_stream_id(StreamKind::PerThreadDefault, 1);
        let p2 = resolve_stream_id(StreamKind::PerThreadDefault, 2);
        assert_ne!(p1, p2);
        assert_ne!(p1, 0);
        assert_ne!(p2, 0);
        assert_ne!(p1, 0x100);
    }

    #[test]
    fn export_table_validation_and_uuid_hex_roundtrip() {
        let hex = format_uuid_hex(&UUID_CUDART_INTERFACE);
        assert_eq!(parse_uuid_hex(&hex), Some(UUID_CUDART_INTERFACE));
        assert!(parse_uuid_hex("too-short").is_none());
        assert!(parse_uuid_hex("zz000000000000000000000000000000").is_none());

        let reg = ExportTableRegistry::new(KNOWN_EXPORT_TABLES);
        assert!(reg.validate_all());
        assert_eq!(
            reg.lookup_checked(&UUID_CUDART_INTERFACE).0,
            ExportTableLookupStatus::Found
        );
        assert_eq!(
            reg.lookup_checked(&[0u8; 16]),
            (ExportTableLookupStatus::NotFound, None)
        );

        let invalid = [ExportTableEntry {
            uuid: UUID_CUDART_INTERFACE,
            name: "bad",
            size_bytes: 0,
        }];
        let bad_reg = ExportTableRegistry::new(&invalid);
        assert!(!bad_reg.validate_all());
        assert_eq!(
            bad_reg.lookup_checked(&UUID_CUDART_INTERFACE),
            (ExportTableLookupStatus::InvalidRegistry, None)
        );
    }
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    #[kani::proof]
    fn kani_stream_kind_and_per_thread_isolation() {
        let t1: u64 = kani::any();
        let t2: u64 = kani::any();
        assert_eq!(
            resolve_stream_id(StreamKind::LegacyDefault, t1),
            resolve_stream_id(StreamKind::LegacyDefault, t2)
        );
        let s1 = resolve_stream_id(StreamKind::PerThreadDefault, t1);
        let s2 = resolve_stream_id(StreamKind::PerThreadDefault, t2);
        assert_ne!(s1, 0);
        assert_ne!(s2, 0);
        if (t1 & !PER_THREAD_STREAM_TAG) != (t2 & !PER_THREAD_STREAM_TAG) {
            assert_ne!(s1, s2);
        }
    }

    #[kani::proof]
    fn kani_export_table_registry_unique_and_fail_closed() {
        let registry = ExportTableRegistry::new(KNOWN_EXPORT_TABLES);
        assert!(registry.has_unique_uuids());
        let b0: u8 = kani::any();
        let mut probe = UUID_CUDART_INTERFACE;
        probe[0] = b0;
        let hit = registry.lookup(&probe).is_some();
        assert_eq!(hit, b0 == UUID_CUDART_INTERFACE[0]);
    }
}
