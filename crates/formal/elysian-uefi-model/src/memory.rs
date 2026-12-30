//! UEFI 2.10+ page-aligned non-overlapping memory map with monotonic `map_key`.

use crate::boot::UefiError;

/// Standard UEFI page size (`4096` bytes).
pub const EFI_PAGE_SIZE: u64 = 4096;
/// Maximum tracked descriptors in the formal memory map (`CWE-400`).
pub const MAX_MEMORY_DESCRIPTORS: usize = 128;

/// Standard UEFI memory types (`EFI_MEMORY_TYPE`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u32)]
pub enum EfiMemoryType {
    /// Reserved / unusable firmware region.
    Reserved = 0,
    /// Bootloader executable image pages.
    LoaderCode = 1,
    /// Bootloader data pages.
    LoaderData = 2,
    /// Boot Services executable pages (reclaimable after `ExitBootServices`).
    BootServicesCode = 3,
    /// Boot Services data pages (reclaimable after `ExitBootServices`).
    BootServicesData = 4,
    /// Runtime Services executable pages (must remain mapped across handover).
    RuntimeServicesCode = 5,
    /// Runtime Services data pages (must remain mapped across handover).
    RuntimeServicesData = 6,
    /// Free conventional RAM.
    Conventional = 7,
    /// Defective memory region.
    Unusable = 8,
    /// ACPI reclaimable tables.
    AcpiReclaim = 9,
    /// ACPI NVS region.
    AcpiNvs = 10,
    /// Memory-mapped I/O.
    Mmio = 11,
    /// Memory-mapped I/O port space.
    MmioPortSpace = 12,
    /// Platform PAL code.
    PalCode = 13,
    /// Persistent memory (NVDIMM).
    Persistent = 14,
}

impl EfiMemoryType {
    /// Returns `true` if this memory type is reserved for Runtime Services or ACPI NVS/MMIO.
    #[must_use]
    pub const fn must_preserve_after_exit(self) -> bool {
        matches!(
            self,
            Self::Reserved
                | Self::RuntimeServicesCode
                | Self::RuntimeServicesData
                | Self::AcpiNvs
                | Self::Mmio
                | Self::MmioPortSpace
                | Self::PalCode
                | Self::Unusable
        )
    }
}

/// One page-aligned UEFI memory descriptor (`EFI_MEMORY_DESCRIPTOR`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MemoryDescriptor {
    /// Memory region classification.
    pub mem_type: EfiMemoryType,
    /// Page-aligned physical base address.
    pub phys_start: u64,
    /// Number of `4096`-byte pages (`> 0`).
    pub num_pages: u64,
    /// UEFI attribute bitmask (`UC`/`WB`/`XP`/`RO`/`RUNTIME`).
    pub attribute: u64,
}

impl MemoryDescriptor {
    /// Computes the exclusive physical end address (`phys_start + num_pages * 4096`).
    #[must_use]
    pub const fn phys_end(self) -> Option<u64> {
        match self.num_pages.checked_mul(EFI_PAGE_SIZE) {
            Some(bytes) => self.phys_start.checked_add(bytes),
            None => None,
        }
    }

    /// Returns `true` when base is page-aligned, page count is non-zero, and end does not overflow.
    #[must_use]
    pub const fn is_well_formed(self) -> bool {
        self.num_pages > 0
            && self.phys_start.is_multiple_of(EFI_PAGE_SIZE)
            && self.phys_end().is_some()
    }

    /// Returns `true` if `self` and `other` share at least one physical byte.
    #[must_use]
    pub const fn overlaps(self, other: Self) -> bool {
        let (Some(a_end), Some(b_end)) = (self.phys_end(), other.phys_end()) else {
            return true;
        };
        self.phys_start < b_end && other.phys_start < a_end
    }
}

/// Deterministic, non-overlapping UEFI memory map with strictly monotonic `map_key`.
#[derive(Clone, Debug, Default)]
pub struct MemoryMap {
    descriptors: Vec<MemoryDescriptor>,
    map_key: u64,
}

impl MemoryMap {
    /// Creates an empty memory map with initial `map_key = 1`.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            descriptors: Vec::new(),
            map_key: 1,
        }
    }

    /// Returns the current `map_key`.
    #[must_use]
    pub const fn map_key(&self) -> u64 {
        self.map_key
    }

    /// Returns all tracked descriptors.
    #[must_use]
    pub fn descriptors(&self) -> &[MemoryDescriptor] {
        &self.descriptors
    }

    fn bump_key(&mut self) -> Result<(), UefiError> {
        self.map_key = self
            .map_key
            .checked_add(1)
            .ok_or(UefiError::MapKeyOverflow)?;
        Ok(())
    }

    /// Inserts a descriptor, enforcing alignment, bounds, capacity, and non-overlap.
    pub fn insert_region(&mut self, desc: MemoryDescriptor) -> Result<(), UefiError> {
        if !desc.is_well_formed() {
            return Err(UefiError::InvalidParameter("malformed memory descriptor"));
        }
        if self.descriptors.len() >= MAX_MEMORY_DESCRIPTORS {
            return Err(UefiError::OutOfResources("memory map descriptor limit"));
        }
        if self.descriptors.iter().any(|d| d.overlaps(desc)) {
            return Err(UefiError::MemoryOverlap);
        }
        self.descriptors.push(desc);
        self.bump_key()?;
        Ok(())
    }

    /// Splits a `Conventional` region to allocate `pages` as `alloc_type`.
    pub fn allocate_pages(
        &mut self,
        pages: u64,
        alloc_type: EfiMemoryType,
    ) -> Result<u64, UefiError> {
        if pages == 0 {
            return Err(UefiError::InvalidParameter("zero pages requested"));
        }
        if alloc_type == EfiMemoryType::Conventional {
            return Err(UefiError::InvalidParameter(
                "cannot allocate Conventional type",
            ));
        }
        let Some(idx) = self
            .descriptors
            .iter()
            .position(|d| d.mem_type == EfiMemoryType::Conventional && d.num_pages >= pages)
        else {
            return Err(UefiError::OutOfResources("insufficient conventional pages"));
        };
        let region = self.descriptors[idx];
        let base = region.phys_start;
        let alloc_desc = MemoryDescriptor {
            mem_type: alloc_type,
            phys_start: base,
            num_pages: pages,
            attribute: region.attribute,
        };
        if region.num_pages == pages {
            self.descriptors[idx] = alloc_desc;
        } else {
            if self.descriptors.len() >= MAX_MEMORY_DESCRIPTORS {
                return Err(UefiError::OutOfResources("memory map descriptor limit"));
            }
            let rem_start = alloc_desc
                .phys_end()
                .ok_or(UefiError::InvalidParameter("allocation end overflow"))?;
            self.descriptors[idx] = alloc_desc;
            self.descriptors.push(MemoryDescriptor {
                mem_type: EfiMemoryType::Conventional,
                phys_start: rem_start,
                num_pages: region.num_pages - pages,
                attribute: region.attribute,
            });
        }
        self.bump_key()?;
        Ok(base)
    }

    /// Frees an exact previously allocated region back to `Conventional`.
    pub fn free_pages(&mut self, phys_start: u64, pages: u64) -> Result<(), UefiError> {
        if pages == 0 || !phys_start.is_multiple_of(EFI_PAGE_SIZE) {
            return Err(UefiError::InvalidParameter("invalid free_pages arguments"));
        }
        let Some(idx) = self.descriptors.iter().position(|d| {
            d.phys_start == phys_start
                && d.num_pages == pages
                && d.mem_type != EfiMemoryType::Conventional
                && !d.mem_type.must_preserve_after_exit()
        }) else {
            return Err(UefiError::NotFound);
        };
        self.descriptors[idx].mem_type = EfiMemoryType::Conventional;
        self.bump_key()?;
        Ok(())
    }

    /// Returns `true` if `[base, base + size)` overlaps any region that must survive handover.
    #[must_use]
    pub fn overlaps_preserved_region(&self, base: u64, size: u64) -> bool {
        if size == 0 {
            return false;
        }
        let Some(end) = base.checked_add(size) else {
            return true;
        };
        self.descriptors.iter().any(|d| {
            if !d.mem_type.must_preserve_after_exit() {
                return false;
            }
            let Some(d_end) = d.phys_end() else {
                return true;
            };
            base < d_end && d.phys_start < end
        })
    }

    /// Verifies that all descriptors are well-formed and pairwise non-overlapping.
    #[must_use]
    pub fn is_valid(&self) -> bool {
        for (i, a) in self.descriptors.iter().enumerate() {
            if !a.is_well_formed() {
                return false;
            }
            for b in &self.descriptors[i + 1..] {
                if a.overlaps(*b) {
                    return false;
                }
            }
        }
        true
    }
}
