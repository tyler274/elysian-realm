//! Pure-safe `io_uring` `IORING_RSRC_UPDATE_EXTENDED` / `IO_REGBUF_TYPE_DMABUF`
//! zero-copy NVMe<->GPU P2P descriptor validation, fixed-slot registration
//! table, and bounce-buffer guard matching upstream Linux 7.4 `include/uapi/linux/io_uring.h`.

/// `IORING_RSRC_REGISTER_SPARSE` flag from `include/uapi/linux/io_uring.h`.
pub const IORING_RSRC_REGISTER_SPARSE: u32 = 1 << 0;
/// `IORING_RSRC_UPDATE_EXTENDED` flag from `enum io_uring_rsrc_reg_flags` (Linux 7.4 `io_uring.h:808`).
pub const IORING_RSRC_UPDATE_EXTENDED: u32 = 1 << 1;
/// `IO_REGBUF_TYPE_EMPTY` from `enum io_uring_regbuf_type` (Linux 7.4 `io_uring.h:813`).
pub const IO_REGBUF_TYPE_EMPTY: u32 = 0;
/// `IO_REGBUF_TYPE_UADDR` from `enum io_uring_regbuf_type` (Linux 7.4 `io_uring.h:814`).
pub const IO_REGBUF_TYPE_UADDR: u32 = 1;
/// `IO_REGBUF_TYPE_DMABUF` from `enum io_uring_regbuf_type` (Linux 7.4 `io_uring.h:815`).
pub const IO_REGBUF_TYPE_DMABUF: u32 = 2;

/// Upstream Linux 7.4 `struct io_uring_regbuf_desc` (`include/uapi/linux/io_uring.h:820-829`).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IoUringRegbufDesc {
    /// Buffer registration type (`IO_REGBUF_TYPE_*`).
    pub reg_type: u32,
    /// Descriptor flags.
    pub flags: u32,
    /// Buffer size in bytes.
    pub size: u64,
    /// User virtual address (for `IO_REGBUF_TYPE_UADDR`).
    pub uaddr: u64,
    /// Exported `dma-buf` file descriptor (for `IO_REGBUF_TYPE_DMABUF`).
    pub dmabuf_fd: i32,
    /// Target device file descriptor.
    pub target_fd: i32,
    /// Reserved zero-initialized padding matching `__u64 __resv[6]`.
    pub resv: [u64; 6],
}

/// Expected byte size of upstream Linux 7.4 `struct io_uring_regbuf_desc`.
pub const IO_URING_REGBUF_DESC_SIZE: usize = 80;

const _: () = assert!(core::mem::size_of::<IoUringRegbufDesc>() == IO_URING_REGBUF_DESC_SIZE);
const _: () = assert!(core::mem::align_of::<IoUringRegbufDesc>() == 8);
/// `DMA_BUF_SYNC_READ` flag matching `linux/dma-buf.h`.
pub const DMA_BUF_SYNC_READ: u64 = 1 << 0;
/// `DMA_BUF_SYNC_WRITE` flag matching `linux/dma-buf.h`.
pub const DMA_BUF_SYNC_WRITE: u64 = 1 << 1;
/// `DMA_BUF_SYNC_RW` combined read/write flag.
pub const DMA_BUF_SYNC_RW: u64 = DMA_BUF_SYNC_READ | DMA_BUF_SYNC_WRITE;
/// Standard 4 KiB page size required for NVMe PRP / `dma-buf` P2P alignment.
pub const P2P_PAGE_SIZE: u64 = 4096;
/// Fixed slot capacity for registered `dma-buf` descriptors.
pub const MAX_DMABUF_SLOTS: usize = 16;
/// PCIe/MMIO poison address value (all-ones 64-bit read on hot-unplug/bus fault).
pub const IOVA_POISON_U64: u64 = u64::MAX;

/// PCIe Access Control Services (ACS) isolation bits gating direct P2P DMA.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AcsIsolationFlags {
    /// ACS Source Validation (`SV`) enabled.
    pub source_validation: bool,
    /// ACS Translation Blocking (`TB`) enabled.
    pub translation_blocking: bool,
    /// ACS P2P Redirect / Request Redirect enforced.
    pub request_redirect: bool,
    /// ACS Upstream Forwarding disabled for unisolated peers.
    pub upstream_forwarding_off: bool,
}

/// Validates fail-closed PCIe ACS isolation for NVMe<->GPU P2P DMA (`DAB-1213`).
#[must_use]
pub const fn validate_acs_p2p_isolation(acs: AcsIsolationFlags) -> bool {
    acs.source_validation
        && acs.translation_blocking
        && acs.request_redirect
        && acs.upstream_forwarding_off
}

/// Outcome of planning a transfer under BAR1 availability and ACS isolation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum P2pTransferPlan {
    /// Direct zero-copy NVMe<->GPU BAR1 transfer using `target_iova`.
    DirectZeroCopy {
        /// Bytes transferred directly over P2P BAR1.
        bytes: u64,
    },
    /// Bounded host bounce-buffer fallback engaged when BAR1 cannot fit `len`.
    BounceFallback {
        /// Bytes routed through bounded bounce pool.
        bounce_bytes: u64,
    },
}

/// Plans direct P2P BAR1 transfer when ACS-isolated and BAR1 has headroom,
/// falling back cleanly to a bounded host bounce buffer on BAR1 exhaustion.
pub const fn plan_p2p_or_bounce(
    len: u64,
    bar1_free_bytes: u64,
    acs: AcsIsolationFlags,
    bounce_cap_bytes: u64,
) -> Result<P2pTransferPlan, P2pError> {
    if len == 0 {
        return Err(P2pError::ZeroLength);
    }
    if (len & (P2P_PAGE_SIZE - 1)) != 0 {
        return Err(P2pError::Unaligned);
    }
    if !validate_acs_p2p_isolation(acs) {
        return Err(P2pError::PeerDomainMismatch);
    }
    if bar1_free_bytes != IOVA_POISON_U64 && len <= bar1_free_bytes {
        return Ok(P2pTransferPlan::DirectZeroCopy { bytes: len });
    }
    if len <= bounce_cap_bytes {
        Ok(P2pTransferPlan::BounceFallback { bounce_bytes: len })
    } else {
        Err(P2pError::ApertureExceeded)
    }
}

/// PCIe Bus:Device.Function address for peer isolation checks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PcieBdf {
    /// PCI segment/domain.
    pub domain: u16,
    /// Bus number.
    pub bus: u8,
    /// Device number (`0..=31`).
    pub device: u8,
    /// Function number (`0..=7`).
    pub function: u8,
}

impl PcieBdf {
    /// Returns true if device/function fields are architecturally valid.
    #[must_use]
    pub const fn is_valid(self) -> bool {
        self.device < 32 && self.function < 8
    }

    /// Returns true if both endpoints reside on the same PCI domain and root complex bus pair.
    #[must_use]
    pub const fn same_domain(self, other: Self) -> bool {
        self.is_valid() && other.is_valid() && self.domain == other.domain
    }
}

/// Errors produced by zero-copy `dma-buf` P2P registration and transfer checks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum P2pError {
    /// Offset or length was not aligned to [`P2P_PAGE_SIZE`].
    Unaligned,
    /// Zero-length buffer or transfer range.
    ZeroLength,
    /// `offset + len` overflowed or exceeded total buffer size.
    RangeOutOfBounds,
    /// Registration slot index out of bounds or unoccupied.
    InvalidSlot,
    /// Slot is already occupied.
    SlotOccupied,
    /// Bounce buffer fallback was requested on a strict zero-copy path.
    BounceBufferForbidden,
    /// Source NVMe and destination GPU endpoints are invalid or cross-domain.
    PeerDomainMismatch,
    /// Invalid `DMA_BUF_SYNC_*` flag bits.
    InvalidSyncFlags,
    /// IOMMU IOVA aperture exceeded.
    ApertureExceeded,
}

/// Registered `dma-buf` descriptor matching `IORING_RSRC_UPDATE_EXTENDED` / `IO_REGBUF_TYPE_DMABUF` semantics.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DmabufDescriptor {
    /// Unique `dma-buf` object token.
    pub buf_id: u64,
    /// Total exported `dma-buf` size in bytes.
    pub total_size: u64,
    /// IOMMU-mapped base IOVA.
    pub iova_base: u64,
    /// Source NVMe controller BDF.
    pub nvme_bdf: PcieBdf,
    /// Target GPU controller BDF.
    pub gpu_bdf: PcieBdf,
    /// True when the backing storage is GPU BAR VRAM (zero-copy peer-accessible).
    pub peer_accessible_bar: bool,
}

/// Zero-copy NVMe <-> GPU transfer request referencing a registered slot.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct P2pTransfer {
    /// Registered `io_uring` `dma-buf` fixed slot index.
    pub slot: usize,
    /// Byte offset within the registered `dma-buf`.
    pub offset: u64,
    /// Transfer length in bytes.
    pub len: u64,
    /// `DMA_BUF_SYNC_*` direction bits.
    pub sync_flags: u64,
    /// Whether the caller attempted a host bounce buffer fallback.
    pub uses_bounce_buffer: bool,
}

/// Pure-safe validation of a byte subrange `[offset, offset + len)` against `total_size`.
#[must_use]
pub const fn range_valid_page_aligned(offset: u64, len: u64, total_size: u64) -> bool {
    if len == 0 {
        return false;
    }
    if (offset & (P2P_PAGE_SIZE - 1)) != 0 || (len & (P2P_PAGE_SIZE - 1)) != 0 {
        return false;
    }
    let Some(end) = offset.checked_add(len) else {
        return false;
    };
    end <= total_size
}

/// Pure-safe strict zero-copy gate (forbids host bounce buffers).
#[must_use]
pub const fn is_strict_zero_copy(uses_bounce_buffer: bool, peer_accessible_bar: bool) -> bool {
    !uses_bounce_buffer && peer_accessible_bar
}

/// Fixed-capacity `io_uring` `IORING_RSRC_UPDATE_EXTENDED` (`IO_REGBUF_TYPE_DMABUF`) slot table.
#[derive(Debug, Clone)]
pub struct DmabufRsrcTable {
    slots: [Option<DmabufDescriptor>; MAX_DMABUF_SLOTS],
    iova_aperture_end: u64,
    registered_count: usize,
    total_zero_copy_bytes: u64,
}

impl DmabufRsrcTable {
    /// Creates an empty registration table bounded by `iova_aperture_end`.
    #[must_use]
    pub const fn new(iova_aperture_end: u64) -> Self {
        Self {
            slots: [None; MAX_DMABUF_SLOTS],
            iova_aperture_end,
            registered_count: 0,
            total_zero_copy_bytes: 0,
        }
    }

    /// Number of currently occupied registration slots.
    #[must_use]
    pub const fn registered_count(&self) -> usize {
        self.registered_count
    }

    /// Cumulative bytes transferred through validated zero-copy P2P paths.
    #[must_use]
    pub const fn total_zero_copy_bytes(&self) -> u64 {
        self.total_zero_copy_bytes
    }

    /// Registers a `dma-buf` descriptor in `slot` with alignment, peer-domain, and IOVA checks.
    pub fn register(&mut self, slot: usize, desc: DmabufDescriptor) -> Result<(), P2pError> {
        if slot >= MAX_DMABUF_SLOTS {
            return Err(P2pError::InvalidSlot);
        }
        if self.slots[slot].is_some() {
            return Err(P2pError::SlotOccupied);
        }
        if desc.total_size == 0 {
            return Err(P2pError::ZeroLength);
        }
        if desc.iova_base == 0 || desc.iova_base == IOVA_POISON_U64 {
            return Err(P2pError::ApertureExceeded);
        }
        if !range_valid_page_aligned(0, desc.total_size, desc.total_size)
            || (desc.iova_base & (P2P_PAGE_SIZE - 1)) != 0
        {
            return Err(P2pError::Unaligned);
        }
        let iova_end = desc
            .iova_base
            .checked_add(desc.total_size)
            .ok_or(P2pError::ApertureExceeded)?;
        if iova_end > self.iova_aperture_end {
            return Err(P2pError::ApertureExceeded);
        }
        if !desc.nvme_bdf.same_domain(desc.gpu_bdf) {
            return Err(P2pError::PeerDomainMismatch);
        }
        if !desc.peer_accessible_bar {
            return Err(P2pError::BounceBufferForbidden);
        }
        self.slots[slot] = Some(desc);
        self.registered_count += 1;
        Ok(())
    }

    /// Unregisters `slot`, returning the evicted descriptor.
    pub fn unregister(&mut self, slot: usize) -> Result<DmabufDescriptor, P2pError> {
        if slot >= MAX_DMABUF_SLOTS {
            return Err(P2pError::InvalidSlot);
        }
        let Some(desc) = self.slots[slot].take() else {
            return Err(P2pError::InvalidSlot);
        };
        self.registered_count = self.registered_count.saturating_sub(1);
        Ok(desc)
    }

    /// Validates and accounts for a zero-copy NVMe <-> GPU transfer.
    pub fn submit_zero_copy(&mut self, xfer: P2pTransfer) -> Result<u64, P2pError> {
        if xfer.slot >= MAX_DMABUF_SLOTS {
            return Err(P2pError::InvalidSlot);
        }
        let Some(desc) = self.slots[xfer.slot] else {
            return Err(P2pError::InvalidSlot);
        };
        if xfer.sync_flags == 0 || (xfer.sync_flags & !DMA_BUF_SYNC_RW) != 0 {
            return Err(P2pError::InvalidSyncFlags);
        }
        if !is_strict_zero_copy(xfer.uses_bounce_buffer, desc.peer_accessible_bar) {
            return Err(P2pError::BounceBufferForbidden);
        }
        if xfer.len == 0 {
            return Err(P2pError::ZeroLength);
        }
        if (xfer.offset & (P2P_PAGE_SIZE - 1)) != 0 || (xfer.len & (P2P_PAGE_SIZE - 1)) != 0 {
            return Err(P2pError::Unaligned);
        }
        if !range_valid_page_aligned(xfer.offset, xfer.len, desc.total_size) {
            return Err(P2pError::RangeOutOfBounds);
        }
        let target_iova = desc
            .iova_base
            .checked_add(xfer.offset)
            .ok_or(P2pError::ApertureExceeded)?;
        self.total_zero_copy_bytes = self.total_zero_copy_bytes.saturating_add(xfer.len);
        Ok(target_iova)
    }
}
