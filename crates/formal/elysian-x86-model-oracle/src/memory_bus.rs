//! Formal x86-64 memory-type / PAT / MMIO / PCIe BAR / DMA bus-transaction
//! state machine (`M50.3`, `DAB-3415`).

use crate::X86OracleError;

/// Standard 4 KiB x86-64 page size in bytes.
pub const PAGE_SIZE_4K: u64 = 4096;
/// Maximum 52-bit physical address value on x86-64 (`(1 << 52) - 1`).
pub const MAX_PHYS_ADDR: u64 = 0x000F_FFFF_FFFF_FFFF;
/// Maximum single DMA transfer length in bytes (16 MiB).
pub const MAX_DMA_LEN_BYTES: u64 = 16_777_216;

/// Architectural x86-64 memory-type encodings shared by `IA32_PAT` and MTRRs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum MemoryType {
    /// Uncacheable (`UC`, encoding 0).
    Uc = 0,
    /// Write-Combining (`WC`, encoding 1).
    Wc = 1,
    /// Write-Through (`WT`, encoding 4).
    Wt = 4,
    /// Write-Protected (`WP`, encoding 5).
    Wp = 5,
    /// Write-Back (`WB`, encoding 6).
    Wb = 6,
    /// Uncacheable-minus (`UC-`, encoding 7; PAT-only overrideable by MTRR).
    UcMinus = 7,
}

impl MemoryType {
    /// Decodes a raw 3-bit PAT/MTRR encoding byte.
    pub const fn from_raw(raw: u8) -> Result<Self, X86OracleError> {
        match raw {
            0 => Ok(Self::Uc),
            1 => Ok(Self::Wc),
            4 => Ok(Self::Wt),
            5 => Ok(Self::Wp),
            6 => Ok(Self::Wb),
            7 => Ok(Self::UcMinus),
            _ => Err(X86OracleError::ReservedPatEncoding),
        }
    }
}

/// Decoded 8-entry `IA32_PAT` MSR register.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PatMsr {
    entries: [MemoryType; 8],
}

impl PatMsr {
    /// Decodes a 64-bit `IA32_PAT` MSR value, rejecting reserved encodings.
    pub const fn decode(raw: u64) -> Result<Self, X86OracleError> {
        let mut entries = [MemoryType::Uc; 8];
        let mut i = 0usize;
        while i < 8 {
            let byte = ((raw >> (i * 8)) & 0xFF) as u8;
            match MemoryType::from_raw(byte) {
                Ok(mt) => entries[i] = mt,
                Err(e) => return Err(e),
            }
            i += 1;
        }
        Ok(Self { entries })
    }

    /// Computes the architectural PAT index `(PAT << 2) | (PCD << 1) | PWT`.
    #[must_use]
    pub const fn index(pwt: bool, pcd: bool, pat_bit: bool) -> usize {
        ((pat_bit as usize) << 2) | ((pcd as usize) << 1) | (pwt as usize)
    }

    /// Looks up the PAT memory type selected by `(pwt, pcd, pat_bit)`.
    #[must_use]
    pub const fn entry(&self, pwt: bool, pcd: bool, pat_bit: bool) -> MemoryType {
        self.entries[Self::index(pwt, pcd, pat_bit)]
    }
}

/// Resolves the effective x86-64 memory type from an MTRR range type and a PAT
/// entry type following SDM Vol. 3A / AMD APM Vol. 2 combination rules.
pub const fn effective_memory_type(
    mtrr: MemoryType,
    pat: MemoryType,
) -> Result<MemoryType, X86OracleError> {
    if matches!(mtrr, MemoryType::UcMinus) {
        return Err(X86OracleError::InvalidMemoryTypeCombo);
    }
    let resolved = match (mtrr, pat) {
        (MemoryType::Uc, _) => MemoryType::Uc,
        (_, MemoryType::Uc) => MemoryType::Uc,
        (MemoryType::Wc, MemoryType::Wc)
        | (MemoryType::Wc, MemoryType::UcMinus)
        | (MemoryType::Wc, MemoryType::Wb)
        | (MemoryType::Wc, MemoryType::Wt)
        | (MemoryType::Wc, MemoryType::Wp) => MemoryType::Wc,
        (_, MemoryType::Wc) => MemoryType::Wc,
        (MemoryType::Wt, MemoryType::Wt)
        | (MemoryType::Wt, MemoryType::Wb)
        | (MemoryType::Wb, MemoryType::Wt) => MemoryType::Wt,
        (MemoryType::Wp, MemoryType::Wp)
        | (MemoryType::Wp, MemoryType::Wb)
        | (MemoryType::Wb, MemoryType::Wp) => MemoryType::Wp,
        (MemoryType::Wt, MemoryType::Wp) | (MemoryType::Wp, MemoryType::Wt) => MemoryType::Uc,
        (MemoryType::Wb, MemoryType::Wb) => MemoryType::Wb,
        (MemoryType::Wb, MemoryType::UcMinus)
        | (MemoryType::Wt, MemoryType::UcMinus)
        | (MemoryType::Wp, MemoryType::UcMinus) => MemoryType::Uc,
        (MemoryType::UcMinus, _) => return Err(X86OracleError::InvalidMemoryTypeCombo),
    };
    Ok(resolved)
}

/// PCI vendor and device identifier.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PciDeviceId {
    /// 16-bit PCI vendor ID.
    pub vendor_id: u16,
    /// 16-bit PCI device ID.
    pub device_id: u16,
}

/// Unconditional `M28.6` PCI device denylist (host-critical NVMe controllers).
pub const DENYLISTED_PCI_DEVICES: &[PciDeviceId] = &[
    PciDeviceId {
        vendor_id: 0x144D,
        device_id: 0xA80A,
    },
    PciDeviceId {
        vendor_id: 0x144D,
        device_id: 0xA80C,
    },
];

/// Returns `true` if `dev` appears on the unconditional `M28.6` PCI denylist.
#[must_use]
pub const fn is_pci_denylisted(dev: PciDeviceId) -> bool {
    (dev.vendor_id == 0x144D && dev.device_id == 0xA80A)
        || (dev.vendor_id == 0x144D && dev.device_id == 0xA80C)
}

/// Decoded PCIe Base Address Register (BAR) descriptor.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PciBar {
    /// Owning PCI device identifier.
    pub device: PciDeviceId,
    /// Base physical address (must be naturally aligned to `size`).
    pub base: u64,
    /// Region size in bytes (must be a non-zero power of two, `>= PAGE_SIZE_4K` for MMIO).
    pub size: u64,
    /// True if 64-bit MMIO BAR.
    pub is_64bit: bool,
    /// True if prefetchable (allows `WC` in addition to `UC`).
    pub prefetchable: bool,
    /// True if memory-mapped I/O BAR (false for port I/O).
    pub is_mmio: bool,
}

/// Validates a PCIe BAR descriptor against the `M28.6` denylist, alignment,
/// power-of-two sizing, and 52-bit physical address bounds.
pub const fn validate_pci_bar(bar: PciBar) -> Result<(), X86OracleError> {
    if is_pci_denylisted(bar.device) {
        return Err(X86OracleError::DenylistedPciDevice);
    }
    if !bar.is_mmio {
        return Err(X86OracleError::InvalidBarOrMmio);
    }
    if bar.size < PAGE_SIZE_4K || !bar.size.is_power_of_two() {
        return Err(X86OracleError::InvalidBarOrMmio);
    }
    if !bar.base.is_multiple_of(bar.size) {
        return Err(X86OracleError::InvalidBarOrMmio);
    }
    if !bar.is_64bit && bar.base > 0xFFFF_FFFF {
        return Err(X86OracleError::InvalidBarOrMmio);
    }
    let Some(end_excl) = bar.base.checked_add(bar.size) else {
        return Err(X86OracleError::InvalidBarOrMmio);
    };
    if end_excl == 0 || (end_excl - 1) > MAX_PHYS_ADDR {
        return Err(X86OracleError::InvalidBarOrMmio);
    }
    Ok(())
}

/// Validated physical MMIO region and its effective memory type.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MmioRegion {
    /// Start physical address (4 KiB aligned).
    pub base: u64,
    /// Length in bytes (non-zero, multiple of 4 KiB).
    pub size: u64,
    /// Effective caching policy for accesses targeting this region.
    pub effective_type: MemoryType,
    /// True if the device region is prefetchable (e.g. VRAM aperture).
    pub prefetchable: bool,
}

/// Returns `true` if two non-empty physical regions do not overlap.
pub const fn regions_disjoint(a: MmioRegion, b: MmioRegion) -> Result<bool, X86OracleError> {
    if a.size == 0 || b.size == 0 {
        return Err(X86OracleError::InvalidBarOrMmio);
    }
    let Some(a_end) = a.base.checked_add(a.size) else {
        return Err(X86OracleError::InvalidBarOrMmio);
    };
    let Some(b_end) = b.base.checked_add(b.size) else {
        return Err(X86OracleError::InvalidBarOrMmio);
    };
    Ok(a_end <= b.base || b_end <= a.base)
}

/// Single MMIO read/write bus access descriptor.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MmioAccess {
    /// Target physical address.
    pub addr: u64,
    /// Access width in bytes (1, 2, 4, or 8).
    pub width: u8,
    /// True for a write transaction, false for a read.
    pub is_write: bool,
}

/// Validates an MMIO bus access against region bounds, width, natural alignment,
/// and memory-type safety (forbidding write-back/write-through/write-protect on MMIO).
pub const fn validate_mmio_access(
    region: MmioRegion,
    access: MmioAccess,
) -> Result<(), X86OracleError> {
    if region.size == 0 || !region.base.is_multiple_of(PAGE_SIZE_4K) {
        return Err(X86OracleError::InvalidBarOrMmio);
    }
    let Some(reg_end) = region.base.checked_add(region.size) else {
        return Err(X86OracleError::InvalidBarOrMmio);
    };
    if reg_end - 1 > MAX_PHYS_ADDR {
        return Err(X86OracleError::InvalidBarOrMmio);
    }
    match region.effective_type {
        MemoryType::Uc => {}
        MemoryType::Wc if region.prefetchable => {}
        _ => return Err(X86OracleError::InvalidMmioAccess),
    }
    let w = access.width as u64;
    if !(w == 1 || w == 2 || w == 4 || w == 8) {
        return Err(X86OracleError::InvalidMmioAccess);
    }
    if !access.addr.is_multiple_of(w) {
        return Err(X86OracleError::InvalidMmioAccess);
    }
    let Some(end) = access.addr.checked_add(w) else {
        return Err(X86OracleError::InvalidMmioAccess);
    };
    if access.addr < region.base || end > reg_end {
        return Err(X86OracleError::InvalidMmioAccess);
    }
    Ok(())
}

/// Direction of a DMA bus transaction.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DmaDirection {
    /// Host memory to PCI device.
    HostToDevice,
    /// PCI device to host memory.
    DeviceToHost,
    /// Bidirectional ring or command descriptor buffer.
    Bidirectional,
}

/// Lifecycle state of a DMA bus transaction.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DmaBusState {
    /// No active transfer.
    Idle,
    /// Buffer bounds, alignment, and device identity validated.
    Prepared,
    /// IOMMU domain translation authorized.
    Authorized,
    /// Transfer actively executing on the bus.
    InFlight,
    /// Transfer completed cleanly.
    Completed,
    /// Transfer aborted due to policy or IOMMU fault (absorbing per transaction).
    Faulted,
}

/// Model of a single PCIe DMA bus transaction guarded by IOMMU domain isolation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DmaTransaction {
    /// Current state in the transaction lifecycle.
    pub state: DmaBusState,
    /// Initiating PCI device identifier.
    pub device: PciDeviceId,
    /// IOMMU domain assigned to the initiating device (0 is invalid/unassigned).
    pub device_domain: u32,
    /// IOMMU domain owning the target buffer (0 is invalid/unassigned).
    pub buffer_domain: u32,
    /// Buffer start physical/IOVA address.
    pub buffer_addr: u64,
    /// Transfer length in bytes.
    pub len: u64,
    /// Transfer direction.
    pub direction: DmaDirection,
    /// True if targeting peer MMIO aperture rather than normal host RAM.
    pub targets_mmio: bool,
    /// Explicit opt-in allowing validated peer-to-peer MMIO DMA in the same domain.
    pub allow_p2p_mmio: bool,
}

impl DmaTransaction {
    /// Prepares an `Idle` transaction after checking denylist, alignment, and bounds.
    pub fn prepare(&mut self) -> Result<(), X86OracleError> {
        if self.state != DmaBusState::Idle {
            return Err(X86OracleError::InvalidDmaTransition);
        }
        if is_pci_denylisted(self.device) {
            self.state = DmaBusState::Faulted;
            return Err(X86OracleError::DenylistedPciDevice);
        }
        if self.len == 0 || self.len > MAX_DMA_LEN_BYTES {
            self.state = DmaBusState::Faulted;
            return Err(X86OracleError::InvalidDmaTransition);
        }
        if !self.buffer_addr.is_multiple_of(8) {
            self.state = DmaBusState::Faulted;
            return Err(X86OracleError::InvalidDmaTransition);
        }
        let Some(end) = self.buffer_addr.checked_add(self.len) else {
            self.state = DmaBusState::Faulted;
            return Err(X86OracleError::InvalidDmaTransition);
        };
        if end - 1 > MAX_PHYS_ADDR {
            self.state = DmaBusState::Faulted;
            return Err(X86OracleError::InvalidDmaTransition);
        }
        self.state = DmaBusState::Prepared;
        Ok(())
    }

    /// Authorizes a `Prepared` transaction against IOMMU domain isolation and P2P policy.
    pub fn authorize(&mut self) -> Result<(), X86OracleError> {
        if self.state != DmaBusState::Prepared {
            return Err(X86OracleError::InvalidDmaTransition);
        }
        if self.device_domain == 0 || self.device_domain != self.buffer_domain {
            self.state = DmaBusState::Faulted;
            return Err(X86OracleError::InvalidDmaTransition);
        }
        if self.targets_mmio && !self.allow_p2p_mmio {
            self.state = DmaBusState::Faulted;
            return Err(X86OracleError::InvalidDmaTransition);
        }
        self.state = DmaBusState::Authorized;
        Ok(())
    }

    /// Starts bus transfer for an `Authorized` transaction.
    pub fn start(&mut self) -> Result<(), X86OracleError> {
        if self.state != DmaBusState::Authorized {
            return Err(X86OracleError::InvalidDmaTransition);
        }
        self.state = DmaBusState::InFlight;
        Ok(())
    }

    /// Completes an `InFlight` transaction.
    pub fn complete(&mut self) -> Result<(), X86OracleError> {
        if self.state != DmaBusState::InFlight {
            return Err(X86OracleError::InvalidDmaTransition);
        }
        self.state = DmaBusState::Completed;
        Ok(())
    }

    /// Latches a permanent `Faulted` state unless already `Completed`.
    pub fn fault(&mut self) -> Result<(), X86OracleError> {
        if self.state == DmaBusState::Completed {
            return Err(X86OracleError::InvalidDmaTransition);
        }
        self.state = DmaBusState::Faulted;
        Ok(())
    }
}
