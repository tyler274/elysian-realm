//! UEFI 2.10+ `EFI_SYSTEM_TABLE` / `EFI_BOOT_SERVICES` lifecycle and
//! irreversible one-way `ExitBootServices` ownership transfer.

use crate::latch::AtomicUefiLatch;
use crate::memory::{EfiMemoryType, MemoryDescriptor, MemoryMap};

/// UEFI 2.10 specification revision (`2.10` encoded as `(2 << 16) | 100`).
pub const UEFI_2_10_REVISION: u32 = (2 << 16) | 100;

/// Lifecycle phase of UEFI Boot Services.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UefiPhase {
    /// Boot Services are active and own memory allocation.
    BootServices,
    /// `ExitBootServices` succeeded; firmware Boot Services are permanently torn down.
    Exited,
}

/// Errors produced by the formal UEFI 2.10+ machine model.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UefiError {
    /// Invalid parameter or misaligned address.
    InvalidParameter(&'static str),
    /// Capacity or free-page exhaustion.
    OutOfResources(&'static str),
    /// Requested descriptor or entry was not found.
    NotFound,
    /// Memory regions would overlap.
    MemoryOverlap,
    /// `map_key` counter exhausted.
    MapKeyOverflow,
    /// Boot Services already exited.
    BootServicesExited,
    /// Stale `map_key` passed to `ExitBootServices`.
    StaleMapKey,
    /// Unsupported UEFI revision or state transition.
    Unsupported(&'static str),
    /// Secure Boot verification denied image execution.
    SecurityViolation(&'static str),
    /// TPM2 PCR index or event-log bound exceeded.
    TpmError(&'static str),
    /// PE/COFF or UKI validation failed.
    InvalidImage(&'static str),
}

/// Minimal `EFI_SYSTEM_TABLE` header model.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SystemTableHeader {
    /// UEFI signature (`"IBI SYST"` = `0x5453_5953_2049_4249`).
    pub signature: u64,
    /// Specification revision (must be `>= UEFI_2_10_REVISION`).
    pub revision: u32,
    /// Non-zero header CRC32 indicator.
    pub crc32_valid: bool,
}

/// Canonical `EFI_SYSTEM_TABLE` signature (`"IBI SYST"`).
pub const EFI_SYSTEM_TABLE_SIGNATURE: u64 = 0x5453_5953_2049_4249;

impl SystemTableHeader {
    /// Constructs a valid UEFI 2.10+ system table header.
    #[must_use]
    pub const fn new_uefi_2_10() -> Self {
        Self {
            signature: EFI_SYSTEM_TABLE_SIGNATURE,
            revision: UEFI_2_10_REVISION,
            crc32_valid: true,
        }
    }

    /// Returns `true` if signature, revision, and CRC32 validity hold.
    #[must_use]
    pub const fn is_valid(self) -> bool {
        self.signature == EFI_SYSTEM_TABLE_SIGNATURE
            && self.revision >= UEFI_2_10_REVISION
            && self.crc32_valid
    }
}

/// Stateful UEFI Boot Services controller synchronized with [`AtomicUefiLatch`].
#[derive(Debug)]
pub struct UefiBootState {
    header: SystemTableHeader,
    phase: UefiPhase,
    memory_map: MemoryMap,
    latch: AtomicUefiLatch,
}

impl UefiBootState {
    /// Creates a new active UEFI 2.10+ Boot Services state.
    pub fn new(header: SystemTableHeader) -> Result<Self, UefiError> {
        if !header.is_valid() {
            return Err(UefiError::InvalidParameter(
                "invalid EFI_SYSTEM_TABLE header",
            ));
        }
        Ok(Self {
            header,
            phase: UefiPhase::BootServices,
            memory_map: MemoryMap::new(),
            latch: AtomicUefiLatch::new(1),
        })
    }

    /// Returns the system table header.
    #[must_use]
    pub const fn header(&self) -> SystemTableHeader {
        self.header
    }

    /// Returns the current lifecycle phase.
    #[must_use]
    pub const fn phase(&self) -> UefiPhase {
        self.phase
    }

    /// Returns a read-only view of the memory map (safe both before and after exit).
    #[must_use]
    pub const fn memory_map(&self) -> &MemoryMap {
        &self.memory_map
    }

    /// Returns the latch snapshot `(faulted, exited, map_key)`.
    #[must_use]
    pub fn latch_snapshot(&self) -> (bool, bool, u64) {
        self.latch.snapshot()
    }

    /// Inserts an initial firmware memory region while Boot Services are active.
    pub fn insert_region(&mut self, desc: MemoryDescriptor) -> Result<(), UefiError> {
        if self.phase != UefiPhase::BootServices {
            return Err(UefiError::BootServicesExited);
        }
        self.memory_map.insert_region(desc)?;
        let _ = self.latch.set_map_key(self.memory_map.map_key());
        Ok(())
    }

    /// Models `EFI_BOOT_SERVICES.AllocatePages`.
    pub fn allocate_pages(
        &mut self,
        pages: u64,
        alloc_type: EfiMemoryType,
    ) -> Result<u64, UefiError> {
        if self.phase != UefiPhase::BootServices {
            return Err(UefiError::BootServicesExited);
        }
        let addr = self.memory_map.allocate_pages(pages, alloc_type)?;
        let _ = self.latch.set_map_key(self.memory_map.map_key());
        Ok(addr)
    }

    /// Models `EFI_BOOT_SERVICES.FreePages`.
    pub fn free_pages(&mut self, phys_start: u64, pages: u64) -> Result<(), UefiError> {
        if self.phase != UefiPhase::BootServices {
            return Err(UefiError::BootServicesExited);
        }
        self.memory_map.free_pages(phys_start, pages)?;
        let _ = self.latch.set_map_key(self.memory_map.map_key());
        Ok(())
    }

    /// Models `EFI_BOOT_SERVICES.GetMemoryMap`, returning the current `map_key`.
    pub fn get_memory_map(&self) -> Result<u64, UefiError> {
        if self.phase != UefiPhase::BootServices {
            return Err(UefiError::BootServicesExited);
        }
        Ok(self.memory_map.map_key())
    }

    /// Models irreversible one-way `EFI_BOOT_SERVICES.ExitBootServices(map_key)`.
    pub fn exit_boot_services(&mut self, map_key: u64) -> Result<(), UefiError> {
        if self.phase == UefiPhase::Exited {
            return Err(UefiError::BootServicesExited);
        }
        if map_key != self.memory_map.map_key() {
            return Err(UefiError::StaleMapKey);
        }
        if !self.latch.try_exit(map_key) {
            return Err(UefiError::BootServicesExited);
        }
        self.phase = UefiPhase::Exited;
        Ok(())
    }
}
