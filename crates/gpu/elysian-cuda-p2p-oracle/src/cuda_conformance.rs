//! Pure-safe CUDA SDK conformance model covering RTX 5090 (`sm_120`) and
//! RTX 2000 Ada (`sm_89`) launch bounds, memory accounting, and stream ordering.

/// Minimum CUDA device pointer alignment (256 bytes).
pub const CUDA_ALLOC_ALIGN: u64 = 256;
/// Maximum number of concurrent simulated allocations tracked in fixed table.
pub const MAX_CUDA_ALLOCS: usize = 32;
/// Maximum number of concurrent streams tracked in fixed table.
pub const MAX_CUDA_STREAMS: usize = 8;

/// Hardware capability envelope for a CUDA target architecture.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GpuDeviceSpec {
    /// Compute capability major version (`12` for Blackwell, `8` for Ada).
    pub sm_major: u8,
    /// Compute capability minor version.
    pub sm_minor: u8,
    /// Total device VRAM budget in bytes.
    pub total_vram_bytes: u64,
    /// Maximum threads allowed per block (`block_x * block_y * block_z`).
    pub max_threads_per_block: u32,
    /// Maximum grid X dimension.
    pub max_grid_x: u32,
    /// Maximum grid Y dimension.
    pub max_grid_y: u32,
    /// Maximum grid Z dimension.
    pub max_grid_z: u32,
    /// Maximum dynamic shared memory per block in bytes.
    pub max_shared_mem_per_block: u32,
}

impl GpuDeviceSpec {
    /// RTX 5090 (`GB202`, `sm_120`, 32 GiB VRAM) reference envelope.
    #[must_use]
    pub const fn rtx_5090_sm120() -> Self {
        Self {
            sm_major: 12,
            sm_minor: 0,
            total_vram_bytes: 32 * 1024 * 1024 * 1024,
            max_threads_per_block: 1024,
            max_grid_x: u32::MAX / 2,
            max_grid_y: 65_535,
            max_grid_z: 65_535,
            max_shared_mem_per_block: 48 * 1024,
        }
    }

    /// RTX 2000 Ada Laptop (`AD107`, `sm_89`, 8 GiB VRAM) reference envelope.
    #[must_use]
    pub const fn rtx_2000_ada_sm89() -> Self {
        Self {
            sm_major: 8,
            sm_minor: 9,
            total_vram_bytes: 8 * 1024 * 1024 * 1024,
            max_threads_per_block: 1024,
            max_grid_x: u32::MAX / 2,
            max_grid_y: 65_535,
            max_grid_z: 65_535,
            max_shared_mem_per_block: 48 * 1024,
        }
    }
}

/// 3D launch geometry matching CUDA `dim3`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Dim3 {
    /// X dimension.
    pub x: u32,
    /// Y dimension.
    pub y: u32,
    /// Z dimension.
    pub z: u32,
}

/// Kernel launch descriptor.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LaunchConfig {
    /// Grid dimensions.
    pub grid: Dim3,
    /// Block dimensions.
    pub block: Dim3,
    /// Dynamic shared memory bytes per block.
    pub shared_mem_bytes: u32,
    /// Target stream identifier.
    pub stream_id: usize,
}

/// Errors produced by CUDA conformance checks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CudaError {
    /// Zero-sized grid/block dimension or zero-byte allocation.
    ZeroDimension,
    /// Grid or block dimension exceeded device capability.
    LaunchBoundsExceeded,
    /// Dynamic shared memory exceeded block limit.
    SharedMemExceeded,
    /// Allocation would overflow address space or device VRAM budget.
    OutOfMemory,
    /// Fixed allocation table is full.
    TableFull,
    /// Allocation handle was unknown or already freed.
    InvalidHandle,
    /// Pointer or size was not aligned to [`CUDA_ALLOC_ALIGN`].
    Misaligned,
    /// Stream index out of bounds or invalid event sequence.
    InvalidStream,
}

/// Computes `x * y * z` with overflow checking and returns total threads per block.
#[must_use]
pub const fn checked_thread_count(dim: Dim3) -> Option<u32> {
    let Some(xy) = dim.x.checked_mul(dim.y) else {
        return None;
    };
    xy.checked_mul(dim.z)
}

/// Validates a kernel launch configuration strictly against `spec`.
pub const fn validate_launch(spec: &GpuDeviceSpec, cfg: &LaunchConfig) -> Result<u32, CudaError> {
    if cfg.grid.x == 0
        || cfg.grid.y == 0
        || cfg.grid.z == 0
        || cfg.block.x == 0
        || cfg.block.y == 0
        || cfg.block.z == 0
    {
        return Err(CudaError::ZeroDimension);
    }
    if cfg.stream_id >= MAX_CUDA_STREAMS {
        return Err(CudaError::InvalidStream);
    }
    if cfg.grid.x > spec.max_grid_x || cfg.grid.y > spec.max_grid_y || cfg.grid.z > spec.max_grid_z
    {
        return Err(CudaError::LaunchBoundsExceeded);
    }
    let Some(threads) = checked_thread_count(cfg.block) else {
        return Err(CudaError::LaunchBoundsExceeded);
    };
    if threads == 0 || threads > spec.max_threads_per_block {
        return Err(CudaError::LaunchBoundsExceeded);
    }
    if cfg.shared_mem_bytes > spec.max_shared_mem_per_block {
        return Err(CudaError::SharedMemExceeded);
    }
    Ok(threads)
}

/// Rounds `size` up to a multiple of [`CUDA_ALLOC_ALIGN`] without overflow.
#[must_use]
pub const fn align_up_256(size: u64) -> Option<u64> {
    let mask = CUDA_ALLOC_ALIGN - 1;
    let Some(sum) = size.checked_add(mask) else {
        return None;
    };
    Some(sum & !mask)
}

/// Memory transfer direction for unified/device copy conformance checks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MemcpyKind {
    /// Host -> Device.
    HostToDevice,
    /// Device -> Host.
    DeviceToHost,
    /// Device -> Device (intra-GPU or NVLink/PCIe peer).
    DeviceToDevice,
    /// NVMe -> Device via zero-copy P2P `dma-buf`.
    NvmeP2pToDevice,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct AllocSlot {
    active: bool,
    id: u32,
    bytes: u64,
}

impl AllocSlot {
    const EMPTY: Self = Self {
        active: false,
        id: 0,
        bytes: 0,
    };
}

/// Deterministic, fixed-capacity CUDA device context conformance tracker.
#[derive(Debug, Clone)]
pub struct CudaContextModel {
    spec: GpuDeviceSpec,
    next_id: u32,
    used_bytes: u64,
    allocs: [AllocSlot; MAX_CUDA_ALLOCS],
    stream_seq: [u64; MAX_CUDA_STREAMS],
    stream_completed: [u64; MAX_CUDA_STREAMS],
}

impl CudaContextModel {
    /// Creates a new empty context bound to `spec`.
    #[must_use]
    pub const fn new(spec: GpuDeviceSpec) -> Self {
        Self {
            spec,
            next_id: 1,
            used_bytes: 0,
            allocs: [AllocSlot::EMPTY; MAX_CUDA_ALLOCS],
            stream_seq: [0; MAX_CUDA_STREAMS],
            stream_completed: [0; MAX_CUDA_STREAMS],
        }
    }

    /// Returns currently allocated VRAM bytes (always `<= spec.total_vram_bytes`).
    #[must_use]
    pub const fn used_bytes(&self) -> u64 {
        self.used_bytes
    }

    /// Allocates `size` bytes rounded up to [`CUDA_ALLOC_ALIGN`].
    pub fn alloc(&mut self, size: u64) -> Result<u32, CudaError> {
        if size == 0 {
            return Err(CudaError::ZeroDimension);
        }
        let aligned = align_up_256(size).ok_or(CudaError::OutOfMemory)?;
        let new_used = self
            .used_bytes
            .checked_add(aligned)
            .ok_or(CudaError::OutOfMemory)?;
        if new_used > self.spec.total_vram_bytes {
            return Err(CudaError::OutOfMemory);
        }
        let mut idx = 0;
        while idx < MAX_CUDA_ALLOCS {
            if !self.allocs[idx].active {
                let id = self.next_id;
                self.next_id = self.next_id.wrapping_add(1).max(1);
                self.allocs[idx] = AllocSlot {
                    active: true,
                    id,
                    bytes: aligned,
                };
                self.used_bytes = new_used;
                return Ok(id);
            }
            idx += 1;
        }
        Err(CudaError::TableFull)
    }

    /// Frees a live allocation handle, returning conserved VRAM bytes.
    pub fn free(&mut self, handle: u32) -> Result<u64, CudaError> {
        let mut idx = 0;
        while idx < MAX_CUDA_ALLOCS {
            if self.allocs[idx].active && self.allocs[idx].id == handle {
                let bytes = self.allocs[idx].bytes;
                self.allocs[idx] = AllocSlot::EMPTY;
                self.used_bytes = self.used_bytes.saturating_sub(bytes);
                return Ok(bytes);
            }
            idx += 1;
        }
        Err(CudaError::InvalidHandle)
    }

    /// Records a validated kernel launch on `cfg.stream_id` and returns its event sequence.
    pub fn record_launch(&mut self, cfg: &LaunchConfig) -> Result<u64, CudaError> {
        let _threads = validate_launch(&self.spec, cfg)?;
        let next = self.stream_seq[cfg.stream_id]
            .checked_add(1)
            .ok_or(CudaError::InvalidStream)?;
        self.stream_seq[cfg.stream_id] = next;
        Ok(next)
    }

    /// Synchronizes `stream_id` up to `event_seq`, enforcing monotonic event ordering.
    pub fn wait_event(&mut self, stream_id: usize, event_seq: u64) -> Result<(), CudaError> {
        if stream_id >= MAX_CUDA_STREAMS {
            return Err(CudaError::InvalidStream);
        }
        if event_seq > self.stream_seq[stream_id] {
            return Err(CudaError::InvalidStream);
        }
        if event_seq > self.stream_completed[stream_id] {
            self.stream_completed[stream_id] = event_seq;
        }
        Ok(())
    }

    /// Returns whether all recorded launches on `stream_id` have completed.
    #[must_use]
    pub const fn is_stream_idle(&self, stream_id: usize) -> bool {
        if stream_id >= MAX_CUDA_STREAMS {
            return false;
        }
        self.stream_completed[stream_id] == self.stream_seq[stream_id]
    }
}
