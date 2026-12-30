//! Pure-safe CUDA runtime handle table and non-overlapping `CUdeviceptr`
//! range allocator with `dma-buf` external memory metadata.

use std::collections::BTreeMap;

/// Vulkan external memory handle type bit for Linux `dma-buf` fds
/// (`VK_EXTERNAL_MEMORY_HANDLE_TYPE_DMA_BUF_BIT_EXT`).
pub const VK_EXTERNAL_MEMORY_HANDLE_TYPE_DMA_BUF_BIT_EXT: u32 = 0x0000_0200;

/// Default base virtual device address for synthetic `CUdeviceptr` allocations.
pub const DEFAULT_DEVICE_VA_BASE: u64 = 0x0000_0001_0000_0000;

/// Default alignment (4 KiB page) applied to every `CUdeviceptr` allocation.
pub const DEFAULT_ALLOC_ALIGN: u64 = 4096;

/// Errors returned by [`AddressTable`] and [`RuntimeState`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StateError {
    /// Zero-size or invalid alignment requested.
    InvalidSize,
    /// Virtual address space overflow or exhausted.
    OutOfMemory,
    /// Pointer or handle was not found or already freed.
    InvalidHandle,
    /// Requested byte range extends past the backing allocation.
    OutOfBounds,
    /// Allocation overlaps an existing live range.
    Overlap,
    /// Handle already exists or context is not initialized.
    InvalidState,
    /// Negative or invalid `dma-buf` file descriptor.
    InvalidFd,
}

/// Metadata describing one live device memory allocation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BufferAlloc {
    /// Unique monotonic allocation ID (correlates with backend `VkBuffer`).
    pub id: u64,
    /// Starting synthetic `CUdeviceptr`.
    pub base_ptr: u64,
    /// Allocation size in bytes (always `> 0`).
    pub size: u64,
    /// Optional imported/exported `dma-buf` fd for `io_uring` P2P interop.
    pub dma_buf_fd: Option<i32>,
    /// Vulkan external memory handle bitmask (`0` or
    /// [`VK_EXTERNAL_MEMORY_HANDLE_TYPE_DMA_BUF_BIT_EXT`]).
    pub external_handle_type: u32,
}

/// Result of resolving an arbitrary `CUdeviceptr` (including `base + offset`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ResolvedPtr {
    /// Backing allocation identifier.
    pub alloc_id: u64,
    /// Starting `CUdeviceptr` of the backing allocation.
    pub base_ptr: u64,
    /// Byte offset from `base_ptr` (`ptr - base_ptr`).
    pub offset_bytes: u64,
    /// Remaining bytes in the allocation starting at `ptr`.
    pub remaining_bytes: u64,
}

/// Aligns `value` up to a power-of-two `align`, returning `None` on overflow or
/// invalid alignment.
#[must_use]
pub const fn align_up_checked(value: u64, align: u64) -> Option<u64> {
    if align == 0 || !align.is_power_of_two() {
        return None;
    }
    let mask = align - 1;
    match value.checked_add(mask) {
        Some(v) => Some(v & !mask),
        None => None,
    }
}

/// Checks whether two half-open ranges `[a_start, a_start + a_len)` and
/// `[b_start, b_start + b_len)` overlap (overflow-safe).
#[must_use]
pub const fn ranges_overlap(a_start: u64, a_len: u64, b_start: u64, b_len: u64) -> bool {
    if a_len == 0 || b_len == 0 {
        return false;
    }
    let Some(a_end) = a_start.checked_add(a_len) else {
        return true;
    };
    let Some(b_end) = b_start.checked_add(b_len) else {
        return true;
    };
    a_start < b_end && b_start < a_end
}

/// Non-overlapping `CUdeviceptr` range allocator supporting `base + offset`
/// pointer arithmetic and `dma-buf` metadata tracking.
#[derive(Clone, Debug)]
pub struct AddressTable {
    next_id: u64,
    next_addr: u64,
    allocs: BTreeMap<u64, BufferAlloc>,
}

impl Default for AddressTable {
    fn default() -> Self {
        Self::new(DEFAULT_DEVICE_VA_BASE)
    }
}

impl AddressTable {
    /// Creates an empty table allocating upward from `base_addr`.
    #[must_use]
    pub const fn new(base_addr: u64) -> Self {
        let start = if base_addr == 0 {
            DEFAULT_ALLOC_ALIGN
        } else {
            base_addr
        };
        Self {
            next_id: 1,
            next_addr: start,
            allocs: BTreeMap::new(),
        }
    }

    /// Allocates a new non-overlapping device pointer range of `size` bytes
    /// aligned to [`DEFAULT_ALLOC_ALIGN`].
    pub fn alloc(&mut self, size: u64) -> Result<BufferAlloc, StateError> {
        self.alloc_aligned(size, DEFAULT_ALLOC_ALIGN)
    }

    /// Allocates a new non-overlapping device pointer range with explicit
    /// power-of-two `align`.
    pub fn alloc_aligned(&mut self, size: u64, align: u64) -> Result<BufferAlloc, StateError> {
        if size == 0 || align == 0 || !align.is_power_of_two() {
            return Err(StateError::InvalidSize);
        }
        let base_ptr = align_up_checked(self.next_addr, align).ok_or(StateError::OutOfMemory)?;
        let end = base_ptr.checked_add(size).ok_or(StateError::OutOfMemory)?;
        let padded_end =
            align_up_checked(end, DEFAULT_ALLOC_ALIGN).ok_or(StateError::OutOfMemory)?;

        // Defensive non-overlap check against all live entries.
        for existing in self.allocs.values() {
            if ranges_overlap(base_ptr, size, existing.base_ptr, existing.size) {
                return Err(StateError::Overlap);
            }
        }

        let id = self.next_id;
        self.next_id = self.next_id.checked_add(1).ok_or(StateError::OutOfMemory)?;
        let alloc = BufferAlloc {
            id,
            base_ptr,
            size,
            dma_buf_fd: None,
            external_handle_type: 0,
        };
        self.allocs.insert(base_ptr, alloc);
        self.next_addr = padded_end;
        Ok(alloc)
    }

    /// Frees the allocation whose exact start address is `base_ptr`.
    pub fn free(&mut self, base_ptr: u64) -> Result<BufferAlloc, StateError> {
        self.allocs
            .remove(&base_ptr)
            .ok_or(StateError::InvalidHandle)
    }

    /// Resolves any live `CUdeviceptr` (exact base or `base + offset` strictly
    /// inside `[base_ptr, base_ptr + size)`).
    pub fn resolve(&self, ptr: u64) -> Result<ResolvedPtr, StateError> {
        if ptr == 0 {
            return Err(StateError::InvalidHandle);
        }
        let (_, alloc) = self
            .allocs
            .range(..=ptr)
            .next_back()
            .ok_or(StateError::InvalidHandle)?;
        let offset = ptr
            .checked_sub(alloc.base_ptr)
            .ok_or(StateError::InvalidHandle)?;
        if offset >= alloc.size {
            return Err(StateError::OutOfBounds);
        }
        Ok(ResolvedPtr {
            alloc_id: alloc.id,
            base_ptr: alloc.base_ptr,
            offset_bytes: offset,
            remaining_bytes: alloc.size - offset,
        })
    }

    /// Resolves `[ptr, ptr + len)` and checks the entire range fits inside the
    /// backing allocation without overflow.
    pub fn resolve_range(&self, ptr: u64, len: u64) -> Result<ResolvedPtr, StateError> {
        if len == 0 {
            return self.resolve(ptr);
        }
        let res = self.resolve(ptr)?;
        if len > res.remaining_bytes {
            return Err(StateError::OutOfBounds);
        }
        Ok(res)
    }

    /// Attaches Linux `dma-buf` external memory metadata to `base_ptr`.
    pub fn attach_dmabuf(&mut self, base_ptr: u64, fd: i32) -> Result<(), StateError> {
        if fd < 0 {
            return Err(StateError::InvalidFd);
        }
        let alloc = self
            .allocs
            .get_mut(&base_ptr)
            .ok_or(StateError::InvalidHandle)?;
        alloc.dma_buf_fd = Some(fd);
        alloc.external_handle_type |= VK_EXTERNAL_MEMORY_HANDLE_TYPE_DMA_BUF_BIT_EXT;
        Ok(())
    }

    /// Looks up allocation metadata by exact `base_ptr`.
    #[must_use]
    pub fn get(&self, base_ptr: u64) -> Option<BufferAlloc> {
        self.allocs.get(&base_ptr).copied()
    }

    /// Number of currently live allocations.
    #[must_use]
    pub fn len(&self) -> usize {
        self.allocs.len()
    }

    /// Returns `true` if no allocations are live.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.allocs.is_empty()
    }

    /// Total bytes across all live allocations.
    #[must_use]
    pub fn total_allocated_bytes(&self) -> u64 {
        self.allocs
            .values()
            .fold(0u64, |acc, a| acc.saturating_add(a.size))
    }

    /// Returns `true` iff all live allocations are strictly non-overlapping.
    #[must_use]
    pub fn invariants_hold(&self) -> bool {
        let mut prev_end = 0u64;
        for (&base, alloc) in &self.allocs {
            if base != alloc.base_ptr || alloc.size == 0 || base < prev_end {
                return false;
            }
            let Some(end) = base.checked_add(alloc.size) else {
                return false;
            };
            prev_end = end;
        }
        true
    }

    /// Validates a `VK_KHR_buffer_device_address` access `[ptr, ptr + access_bytes)`
    /// against live non-overlapping allocations using overflow-safe bounds checks.
    pub fn validate_bda_access(
        &self,
        ptr: u64,
        access_bytes: u64,
    ) -> Result<BdaPointerRange, StateError> {
        if ptr == 0 || access_bytes == 0 {
            return Err(StateError::InvalidHandle);
        }
        let res = self.resolve_range(ptr, access_bytes)?;
        let alloc = self.get(res.base_ptr).ok_or(StateError::InvalidHandle)?;
        if !is_bda_access_in_bounds(alloc.base_ptr, alloc.size, ptr, access_bytes) {
            return Err(StateError::OutOfBounds);
        }
        Ok(BdaPointerRange {
            alloc_id: alloc.id,
            base_va: alloc.base_ptr,
            size_bytes: alloc.size,
        })
    }

    /// Returns a sorted snapshot of all live `VK_KHR_buffer_device_address`
    /// allocation ranges for shader or host bounds-check binding tables.
    #[must_use]
    pub fn bda_table_snapshot(&self) -> Vec<BdaPointerRange> {
        self.allocs
            .values()
            .map(|a| BdaPointerRange {
                alloc_id: a.id,
                base_va: a.base_ptr,
                size_bytes: a.size,
            })
            .collect()
    }
}

/// Live `VK_KHR_buffer_device_address` allocation range descriptor.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BdaPointerRange {
    /// Backing allocation ID matching [`BufferAlloc::id`].
    pub alloc_id: u64,
    /// Non-zero 64-bit device virtual base address.
    pub base_va: u64,
    /// Allocation length in bytes (always `> 0`).
    pub size_bytes: u64,
}

/// Overflow-safe bounds check verifying `[ptr, ptr + access_bytes)` lies
/// completely inside `[base_va, base_va + size_bytes)`.
#[must_use]
pub const fn is_bda_access_in_bounds(
    base_va: u64,
    size_bytes: u64,
    ptr: u64,
    access_bytes: u64,
) -> bool {
    if base_va == 0 || size_bytes == 0 || ptr == 0 || access_bytes == 0 {
        return false;
    }
    let Some(end) = base_va.checked_add(size_bytes) else {
        return false;
    };
    let Some(access_end) = ptr.checked_add(access_bytes) else {
        return false;
    };
    ptr >= base_va && access_end <= end
}

/// Handle state for a CUDA context (`CUcontext`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ContextState {
    /// Context handle ID.
    pub id: u64,
    /// Owning device ordinal.
    pub device: i32,
    /// Creation flags.
    pub flags: u32,
    /// Reference count for primary context retain/release.
    pub primary_refcount: u32,
}

/// Handle state for a loaded PTX module (`CUmodule`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ModuleState {
    /// Module handle ID.
    pub id: u64,
    /// Extracted raw PTX text.
    pub ptx_source: String,
    /// Entry point names discovered in the module.
    pub entry_names: Vec<String>,
}

/// Handle state for a CUDA kernel function (`CUfunction`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FunctionState {
    /// Function handle ID.
    pub id: u64,
    /// Owning module ID.
    pub module_id: u64,
    /// Kernel entry symbol name.
    pub entry_name: String,
}

/// Handle state for a CUDA stream (`CUstream`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StreamState {
    /// Stream handle ID.
    pub id: u64,
    /// Creation flags.
    pub flags: u32,
}

/// Handle state for a CUDA event (`CUevent`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EventState {
    /// Event handle ID.
    pub id: u64,
    /// Creation flags.
    pub flags: u32,
    /// Timestamp in nanoseconds when last recorded (`None` if unrecorded).
    pub recorded_ns: Option<u64>,
}

/// Pure-safe CUDA Driver/Runtime object and address-table state.
#[derive(Clone, Debug)]
pub struct RuntimeState {
    initialized: bool,
    device_count: i32,
    current_ctx: Option<u64>,
    primary_ctx_by_dev: BTreeMap<i32, u64>,
    next_handle: u64,
    /// Live contexts keyed by handle ID.
    pub contexts: BTreeMap<u64, ContextState>,
    /// Live modules keyed by handle ID.
    pub modules: BTreeMap<u64, ModuleState>,
    /// Live functions keyed by handle ID.
    pub functions: BTreeMap<u64, FunctionState>,
    /// Live streams keyed by handle ID.
    pub streams: BTreeMap<u64, StreamState>,
    /// Live events keyed by handle ID.
    pub events: BTreeMap<u64, EventState>,
    /// Non-overlapping synthetic `CUdeviceptr` allocator.
    pub memory: AddressTable,
    /// Most recent CUDA runtime error code (`0` = `cudaSuccess`).
    pub last_error: u32,
}

impl Default for RuntimeState {
    fn default() -> Self {
        Self::new()
    }
}

impl RuntimeState {
    /// Creates an uninitialized runtime state.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            initialized: false,
            device_count: 0,
            current_ctx: None,
            primary_ctx_by_dev: BTreeMap::new(),
            next_handle: 1,
            contexts: BTreeMap::new(),
            modules: BTreeMap::new(),
            functions: BTreeMap::new(),
            streams: BTreeMap::new(),
            events: BTreeMap::new(),
            memory: AddressTable::new(DEFAULT_DEVICE_VA_BASE),
            last_error: 0,
        }
    }

    /// Marks the runtime initialized with `device_count` Vulkan devices.
    pub fn init(&mut self, device_count: i32) {
        self.initialized = true;
        self.device_count = device_count.max(0);
    }

    /// Returns whether `cuInit` has completed.
    #[must_use]
    pub const fn is_initialized(&self) -> bool {
        self.initialized
    }

    /// Returns discovered Vulkan physical device count.
    #[must_use]
    pub const fn device_count(&self) -> i32 {
        self.device_count
    }

    /// Returns the active context handle, if any.
    #[must_use]
    pub const fn current_context(&self) -> Option<u64> {
        self.current_ctx
    }

    fn alloc_handle(&mut self) -> Result<u64, StateError> {
        let id = self.next_handle;
        self.next_handle = self
            .next_handle
            .checked_add(1)
            .ok_or(StateError::OutOfMemory)?;
        Ok(id)
    }

    /// Creates a new context on `device` and makes it current.
    pub fn create_context(&mut self, device: i32, flags: u32) -> Result<u64, StateError> {
        if !self.initialized || device < 0 || device >= self.device_count {
            return Err(StateError::InvalidHandle);
        }
        let id = self.alloc_handle()?;
        self.contexts.insert(
            id,
            ContextState {
                id,
                device,
                flags,
                primary_refcount: 0,
            },
        );
        self.current_ctx = Some(id);
        Ok(id)
    }

    /// Destroys a context handle.
    pub fn destroy_context(&mut self, id: u64) -> Result<(), StateError> {
        self.contexts.remove(&id).ok_or(StateError::InvalidHandle)?;
        if self.current_ctx == Some(id) {
            self.current_ctx = None;
        }
        self.primary_ctx_by_dev.retain(|_, &mut v| v != id);
        Ok(())
    }

    /// Sets the current active context (`0` clears current context).
    pub fn set_current_context(&mut self, id: u64) -> Result<(), StateError> {
        if id == 0 {
            self.current_ctx = None;
            return Ok(());
        }
        if !self.contexts.contains_key(&id) {
            return Err(StateError::InvalidHandle);
        }
        self.current_ctx = Some(id);
        Ok(())
    }

    /// Retains the primary context for `device` (creating on first retain).
    pub fn retain_primary_context(&mut self, device: i32) -> Result<u64, StateError> {
        if !self.initialized || device < 0 || device >= self.device_count {
            return Err(StateError::InvalidHandle);
        }
        if let Some(&existing) = self.primary_ctx_by_dev.get(&device)
            && let Some(ctx) = self.contexts.get_mut(&existing)
        {
            ctx.primary_refcount = ctx
                .primary_refcount
                .checked_add(1)
                .ok_or(StateError::InvalidState)?;
            return Ok(existing);
        }
        let id = self.alloc_handle()?;
        self.contexts.insert(
            id,
            ContextState {
                id,
                device,
                flags: 0,
                primary_refcount: 1,
            },
        );
        self.primary_ctx_by_dev.insert(device, id);
        Ok(id)
    }

    /// Releases the primary context for `device`.
    pub fn release_primary_context(&mut self, device: i32) -> Result<(), StateError> {
        let Some(&id) = self.primary_ctx_by_dev.get(&device) else {
            return Err(StateError::InvalidHandle);
        };
        let remove = if let Some(ctx) = self.contexts.get_mut(&id) {
            if ctx.primary_refcount > 0 {
                ctx.primary_refcount -= 1;
            }
            ctx.primary_refcount == 0
        } else {
            true
        };
        if remove {
            self.primary_ctx_by_dev.remove(&device);
            self.contexts.remove(&id);
            if self.current_ctx == Some(id) {
                self.current_ctx = None;
            }
        }
        Ok(())
    }

    /// Registers a parsed PTX module.
    pub fn load_module(
        &mut self,
        ptx_source: String,
        entry_names: Vec<String>,
    ) -> Result<u64, StateError> {
        let id = self.alloc_handle()?;
        self.modules.insert(
            id,
            ModuleState {
                id,
                ptx_source,
                entry_names,
            },
        );
        Ok(id)
    }

    /// Unloads a module and removes all functions associated with it.
    pub fn unload_module(&mut self, id: u64) -> Result<(), StateError> {
        self.modules.remove(&id).ok_or(StateError::InvalidHandle)?;
        self.functions.retain(|_, f| f.module_id != id);
        Ok(())
    }

    /// Looks up or creates a `CUfunction` handle for `entry_name` in `module_id`.
    pub fn get_function(&mut self, module_id: u64, entry_name: &str) -> Result<u64, StateError> {
        let module = self
            .modules
            .get(&module_id)
            .ok_or(StateError::InvalidHandle)?;
        if !module.entry_names.iter().any(|n| n == entry_name) {
            return Err(StateError::InvalidHandle);
        }
        if let Some((&fid, _)) = self
            .functions
            .iter()
            .find(|(_, f)| f.module_id == module_id && f.entry_name == entry_name)
        {
            return Ok(fid);
        }
        let id = self.alloc_handle()?;
        self.functions.insert(
            id,
            FunctionState {
                id,
                module_id,
                entry_name: entry_name.to_owned(),
            },
        );
        Ok(id)
    }

    /// Creates a stream handle.
    pub fn create_stream(&mut self, flags: u32) -> Result<u64, StateError> {
        let id = self.alloc_handle()?;
        self.streams.insert(id, StreamState { id, flags });
        Ok(id)
    }

    /// Destroys a stream handle.
    pub fn destroy_stream(&mut self, id: u64) -> Result<(), StateError> {
        self.streams.remove(&id).ok_or(StateError::InvalidHandle)?;
        Ok(())
    }

    /// Creates an event handle.
    pub fn create_event(&mut self, flags: u32) -> Result<u64, StateError> {
        let id = self.alloc_handle()?;
        self.events.insert(
            id,
            EventState {
                id,
                flags,
                recorded_ns: None,
            },
        );
        Ok(id)
    }

    /// Destroys an event handle.
    pub fn destroy_event(&mut self, id: u64) -> Result<(), StateError> {
        self.events.remove(&id).ok_or(StateError::InvalidHandle)?;
        Ok(())
    }

    /// Records a monotonic nanosecond timestamp on `event_id`.
    pub fn record_event(&mut self, id: u64, timestamp_ns: u64) -> Result<(), StateError> {
        let ev = self.events.get_mut(&id).ok_or(StateError::InvalidHandle)?;
        ev.recorded_ns = Some(timestamp_ns);
        Ok(())
    }

    /// Computes elapsed milliseconds between two recorded events.
    pub fn event_elapsed_ms(&self, start_id: u64, end_id: u64) -> Result<f32, StateError> {
        let s = self
            .events
            .get(&start_id)
            .and_then(|e| e.recorded_ns)
            .ok_or(StateError::InvalidState)?;
        let e = self
            .events
            .get(&end_id)
            .and_then(|e| e.recorded_ns)
            .ok_or(StateError::InvalidState)?;
        let delta_ns = e.saturating_sub(s);
        Ok((delta_ns as f64 / 1_000_000.0) as f32)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn address_table_non_overlap_offset_and_dmabuf() {
        let mut tbl = AddressTable::default();
        let a = tbl.alloc(1024).unwrap();
        let b = tbl.alloc(4096).unwrap();
        assert!(tbl.invariants_hold());
        assert!(!ranges_overlap(a.base_ptr, a.size, b.base_ptr, b.size));

        let mid = tbl.resolve(a.base_ptr + 256).unwrap();
        assert_eq!(mid.alloc_id, a.id);
        assert_eq!(mid.offset_bytes, 256);
        assert_eq!(mid.remaining_bytes, 768);
        assert_eq!(tbl.resolve_range(a.base_ptr + 256, 768), Ok(mid));
        assert_eq!(
            tbl.resolve_range(a.base_ptr + 256, 769),
            Err(StateError::OutOfBounds)
        );
        assert_eq!(tbl.resolve(a.base_ptr + 1024), Err(StateError::OutOfBounds));

        assert_eq!(
            tbl.attach_dmabuf(a.base_ptr, -1),
            Err(StateError::InvalidFd)
        );
        tbl.attach_dmabuf(a.base_ptr, 7).unwrap();
        let info = tbl.get(a.base_ptr).unwrap();
        assert_eq!(info.dma_buf_fd, Some(7));
        assert_eq!(
            info.external_handle_type & VK_EXTERNAL_MEMORY_HANDLE_TYPE_DMA_BUF_BIT_EXT,
            VK_EXTERNAL_MEMORY_HANDLE_TYPE_DMA_BUF_BIT_EXT
        );

        assert!(tbl.free(a.base_ptr).is_ok());
        assert_eq!(tbl.resolve(a.base_ptr), Err(StateError::InvalidHandle));
        assert_eq!(tbl.free(a.base_ptr), Err(StateError::InvalidHandle));
        assert!(tbl.invariants_hold());
    }

    #[test]
    fn runtime_state_handles_and_events() {
        let mut rt = RuntimeState::new();
        rt.init(1);
        let ctx = rt.retain_primary_context(0).unwrap();
        assert_eq!(rt.retain_primary_context(0).unwrap(), ctx);
        rt.set_current_context(ctx).unwrap();
        let m = rt
            .load_module(".version 8.0".to_owned(), vec!["vec_add".to_owned()])
            .unwrap();
        let f = rt.get_function(m, "vec_add").unwrap();
        assert_eq!(rt.get_function(m, "vec_add").unwrap(), f);
        let e0 = rt.create_event(0).unwrap();
        let e1 = rt.create_event(0).unwrap();
        rt.record_event(e0, 1_000_000).unwrap();
        rt.record_event(e1, 3_500_000).unwrap();
        assert!((rt.event_elapsed_ms(e0, e1).unwrap() - 2.5).abs() < 1e-5);
        rt.unload_module(m).unwrap();
        assert!(!rt.functions.contains_key(&f));
        rt.release_primary_context(0).unwrap();
        assert!(rt.contexts.contains_key(&ctx));
        rt.release_primary_context(0).unwrap();
        assert!(rt.contexts.is_empty());
    }

    #[test]
    fn non_rebar_selects_device_local_staged_and_chunks_safely() {
        assert_eq!(
            select_memory_placement(false, 24 << 30, 256 << 20, 1 << 30),
            MemoryPlacement::DeviceLocalStaged
        );
        assert_eq!(
            select_memory_placement(true, 24 << 30, 24 << 30, 1 << 30),
            MemoryPlacement::DeviceLocalDirect
        );
        assert_eq!(
            select_memory_placement(false, 0, 16 << 30, 1 << 20),
            MemoryPlacement::HostVisibleCoherent
        );
        let plan = plan_staged_transfer(10_001, 4096, false, 24 << 30, 256 << 20).unwrap();
        assert_eq!(plan.placement, MemoryPlacement::DeviceLocalStaged);
        assert_eq!(plan.chunk_count, 3);
        assert_eq!(plan.staging_bytes, 4096);
        assert_eq!(
            plan_staged_transfer(0, 4096, false, 24 << 30, 256 << 20),
            Err(StateError::InvalidSize)
        );
        assert_eq!(
            plan_staged_transfer(4096, 0, false, 24 << 30, 256 << 20),
            Err(StateError::InvalidSize)
        );
        assert_eq!(
            plan_staged_transfer(1024, 4096, false, 512, 512),
            Err(StateError::OutOfMemory)
        );
    }
}

/// Physical Vulkan memory placement tier selected for a device allocation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MemoryPlacement {
    /// CPU-visible coherent memory (small buffers or UMA/host fallback).
    HostVisibleCoherent,
    /// Directly host-mappable `DEVICE_LOCAL | HOST_VISIBLE` (ReBAR enabled).
    DeviceLocalDirect,
    /// Pure `DEVICE_LOCAL` backed by bounded host-visible staging copies (non-ReBAR).
    DeviceLocalStaged,
}

/// Bounded chunk transfer plan for copying between host memory and `DEVICE_LOCAL`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StagedCopyPlan {
    /// Selected placement tier.
    pub placement: MemoryPlacement,
    /// Size of the reusable staging buffer in bytes.
    pub staging_bytes: u64,
    /// Number of sequential chunks required to cover `request_bytes`.
    pub chunk_count: u64,
}

/// Selects a memory placement tier honoring ReBAR availability and BAR capacity.
#[must_use]
pub const fn select_memory_placement(
    rebar_enabled: bool,
    device_local_bytes: u64,
    host_visible_bytes: u64,
    request_bytes: u64,
) -> MemoryPlacement {
    if device_local_bytes == 0 || request_bytes > device_local_bytes {
        MemoryPlacement::HostVisibleCoherent
    } else if rebar_enabled && request_bytes <= host_visible_bytes {
        MemoryPlacement::DeviceLocalDirect
    } else {
        MemoryPlacement::DeviceLocalStaged
    }
}

/// Plans an overflow-safe chunked staging transfer for non-ReBAR GPUs.
pub const fn plan_staged_transfer(
    request_bytes: u64,
    chunk_bytes: u64,
    rebar_enabled: bool,
    device_local_bytes: u64,
    host_visible_bytes: u64,
) -> Result<StagedCopyPlan, StateError> {
    if request_bytes == 0 || chunk_bytes == 0 {
        return Err(StateError::InvalidSize);
    }
    let placement = select_memory_placement(
        rebar_enabled,
        device_local_bytes,
        host_visible_bytes,
        request_bytes,
    );
    match placement {
        MemoryPlacement::HostVisibleCoherent => {
            if request_bytes > host_visible_bytes {
                return Err(StateError::OutOfMemory);
            }
            Ok(StagedCopyPlan {
                placement,
                staging_bytes: request_bytes,
                chunk_count: 1,
            })
        }
        MemoryPlacement::DeviceLocalDirect => Ok(StagedCopyPlan {
            placement,
            staging_bytes: request_bytes,
            chunk_count: 1,
        }),
        MemoryPlacement::DeviceLocalStaged => {
            let staging_bytes = if request_bytes < chunk_bytes {
                request_bytes
            } else {
                chunk_bytes
            };
            let chunk_count = request_bytes.div_ceil(staging_bytes);
            Ok(StagedCopyPlan {
                placement,
                staging_bytes,
                chunk_count,
            })
        }
    }
}
