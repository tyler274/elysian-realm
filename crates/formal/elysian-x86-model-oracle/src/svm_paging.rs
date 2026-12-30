//! AMD SVM VMCB / nested-paging (`NPT`) transition checks and CR3 paging-switch
//! invariants (`M50.3`, `DAB-3415`).

use crate::X86OracleError;
use crate::memory_bus::{MAX_PHYS_ADDR, PAGE_SIZE_4K};

/// `CR0.PE` (Protection Enable).
pub const CR0_PE: u64 = 0x0000_0001;
/// `CR0.WP` (Write Protect).
pub const CR0_WP: u64 = 0x0001_0000;
/// `CR0.NW` (Not Write-Through).
pub const CR0_NW: u64 = 0x2000_0000;
/// `CR0.CD` (Cache Disable).
pub const CR0_CD: u64 = 0x4000_0000;
/// `CR0.PG` (Paging).
pub const CR0_PG: u64 = 0x8000_0000;

/// `CR4.PAE` (Physical Address Extension).
pub const CR4_PAE: u64 = 0x0000_0020;
/// `CR4.LA57` (57-bit linear addresses).
pub const CR4_LA57: u64 = 0x0000_1000;
/// `CR4.PCIDE` (Process-Context Identifiers Enable).
pub const CR4_PCIDE: u64 = 0x0002_0000;

/// `IA32_EFER.LME` (Long Mode Enable).
pub const EFER_LME: u64 = 0x0000_0100;
/// `IA32_EFER.LMA` (Long Mode Active).
pub const EFER_LMA: u64 = 0x0000_0400;
/// `IA32_EFER.NXE` (No-Execute Enable).
pub const EFER_NXE: u64 = 0x0000_0800;
/// `IA32_EFER.SVME` (Secure Virtual Machine Enable).
pub const EFER_SVME: u64 = 0x0000_1000;

/// Mandatory `VMCB` intercept bit for `VMRUN` in `intercept_misc2` (APM Vol. 2 §15.5.1).
pub const VMCB_INTERCEPT_VMRUN: u64 = 0x0000_0001;
/// `VMCB` intercept bit for `SHUTDOWN` in `intercept_misc1`.
pub const VMCB_INTERCEPT_SHUTDOWN: u64 = 0x8000_0000;

/// Maximum modeled AMD SVM guest ASID (`1..=65535`; 0 is reserved for host).
pub const MAX_SVM_ASID: u32 = 65_535;
/// Maximum x86-64 PCID (`0..=4095`).
pub const MAX_PCID: u16 = 4095;

/// 2 MiB huge page size in bytes.
pub const PAGE_SIZE_2M: u64 = 2_097_152;
/// 1 GiB huge page size in bytes.
pub const PAGE_SIZE_1G: u64 = 1_073_741_824;

/// `#NPF` exit info bit 0: fault caused by page-present violation.
pub const NPF_INFO_PRESENT: u64 = 0x01;
/// `#NPF` exit info bit 1: fault caused by write access.
pub const NPF_INFO_WRITE: u64 = 0x02;
/// `#NPF` exit info bit 2: fault occurred in user mode.
pub const NPF_INFO_USER: u64 = 0x04;
/// `#NPF` exit info bit 3: fault caused by reserved bit set in NPT entry.
pub const NPF_INFO_RESERVED: u64 = 0x08;
/// `#NPF` exit info bit 4: fault caused by instruction fetch.
pub const NPF_INFO_EXECUTE: u64 = 0x10;

/// Subset of AMD SVM VMCB control and guest save-state fields checked on `VMRUN`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VmcbState {
    /// Guest Address Space Identifier (`1..=MAX_SVM_ASID`).
    pub asid: u32,
    /// Host/guest `EFER` snapshot (`SVME` must be set).
    pub efer: u64,
    /// Guest `CR0`.
    pub cr0: u64,
    /// Guest `CR4`.
    pub cr4: u64,
    /// Guest `CR3` (4 KiB aligned).
    pub cr3: u64,
    /// Nested paging root `nCR3` (4 KiB aligned and non-zero when `np_enable`).
    pub ncr3: u64,
    /// True if nested paging (`NP_ENABLE`) is active.
    pub np_enable: bool,
    /// `VMCB` misc intercept vector 1.
    pub intercept_misc1: u64,
    /// `VMCB` misc intercept vector 2 (`VMCB_INTERCEPT_VMRUN` must be set).
    pub intercept_misc2: u64,
    /// Guest instruction pointer (`RIP`).
    pub guest_rip: u64,
    /// Guest stack pointer (`RSP`).
    pub guest_rsp: u64,
}

/// Checks whether `va` is canonical for 48-bit (or 57-bit when `la57` is true) paging.
#[must_use]
pub const fn is_canonical_va(va: u64, la57: bool) -> bool {
    if la57 {
        let sign = (va >> 56) & 1;
        let upper = va >> 57;
        if sign == 0 { upper == 0 } else { upper == 0x7F }
    } else {
        let sign = (va >> 47) & 1;
        let upper = va >> 48;
        if sign == 0 {
            upper == 0
        } else {
            upper == 0xFFFF
        }
    }
}

/// Validates AMD SVM VMCB consistency invariants before `VMRUN`.
pub const fn validate_vmcb_entry(vmcb: &VmcbState) -> Result<(), X86OracleError> {
    if (vmcb.efer & EFER_SVME) == 0 {
        return Err(X86OracleError::InvalidVmcbState);
    }
    if (vmcb.intercept_misc2 & VMCB_INTERCEPT_VMRUN) == 0 {
        return Err(X86OracleError::InvalidVmcbState);
    }
    if vmcb.asid == 0 || vmcb.asid > MAX_SVM_ASID {
        return Err(X86OracleError::InvalidVmcbState);
    }
    // APM Vol. 2 §15.5.1 forbids CR0.CD == 0 with CR0.NW == 1.
    if (vmcb.cr0 & CR0_CD) == 0 && (vmcb.cr0 & CR0_NW) != 0 {
        return Err(X86OracleError::InvalidVmcbState);
    }
    let lme = (vmcb.efer & EFER_LME) != 0;
    let lma = (vmcb.efer & EFER_LMA) != 0;
    let pg = (vmcb.cr0 & CR0_PG) != 0;
    let pe = (vmcb.cr0 & CR0_PE) != 0;
    let pae = (vmcb.cr4 & CR4_PAE) != 0;
    if lme && pg && (!pe || !pae || !lma) {
        return Err(X86OracleError::InvalidVmcbState);
    }
    if !pg && lma {
        return Err(X86OracleError::InvalidVmcbState);
    }
    if !vmcb.cr3.is_multiple_of(PAGE_SIZE_4K) || vmcb.cr3 > MAX_PHYS_ADDR {
        return Err(X86OracleError::InvalidVmcbState);
    }
    if vmcb.np_enable
        && (vmcb.ncr3 == 0 || !vmcb.ncr3.is_multiple_of(PAGE_SIZE_4K) || vmcb.ncr3 > MAX_PHYS_ADDR)
    {
        return Err(X86OracleError::InvalidVmcbState);
    }
    let la57 = (vmcb.cr4 & CR4_LA57) != 0;
    if !is_canonical_va(vmcb.guest_rip, la57) || !is_canonical_va(vmcb.guest_rsp, la57) {
        return Err(X86OracleError::InvalidVmcbState);
    }
    Ok(())
}

/// Classification of an AMD SVM `#NPF` (nested page fault) VM-exit.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NptExitClass {
    /// Guest physical page is not present in the nested page tables.
    NotPresent,
    /// Write protection violation on a present NPT entry.
    WriteViolation,
    /// Execute violation on a present NPT entry.
    ExecuteViolation,
    /// User-mode permission violation on a present NPT entry.
    UserViolation,
}

/// Validates an NPT `#NPF` exit and re-entry VMCB state transition, failing
/// closed on reserved-bit faults, out-of-range GPAs, or invalid VMCB states.
pub const fn validate_npt_transition(
    current: &VmcbState,
    next: &VmcbState,
    fault_gpa: u64,
    fault_info: u64,
) -> Result<NptExitClass, X86OracleError> {
    if !current.np_enable || !next.np_enable {
        return Err(X86OracleError::InvalidNptTransition);
    }
    if validate_vmcb_entry(current).is_err() {
        return Err(X86OracleError::InvalidNptTransition);
    }
    if validate_vmcb_entry(next).is_err() {
        return Err(X86OracleError::InvalidNptTransition);
    }
    if fault_gpa > MAX_PHYS_ADDR {
        return Err(X86OracleError::InvalidNptTransition);
    }
    if (fault_info & NPF_INFO_RESERVED) != 0 {
        return Err(X86OracleError::InvalidNptTransition);
    }
    // Switching nCR3 across a nested transition without changing ASID risks stale TLB entries.
    if current.ncr3 != next.ncr3 && current.asid == next.asid {
        return Err(X86OracleError::InvalidNptTransition);
    }
    if (fault_info & NPF_INFO_PRESENT) == 0 {
        return Ok(NptExitClass::NotPresent);
    }
    if (fault_info & NPF_INFO_EXECUTE) != 0 {
        return Ok(NptExitClass::ExecuteViolation);
    }
    if (fault_info & NPF_INFO_WRITE) != 0 {
        return Ok(NptExitClass::WriteViolation);
    }
    if (fault_info & NPF_INFO_USER) != 0 {
        return Ok(NptExitClass::UserViolation);
    }
    Err(X86OracleError::InvalidNptTransition)
}

/// Supported x86-64 virtual-to-physical page sizes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PageSize {
    /// 4 KiB base page.
    Size4K,
    /// 2 MiB large page.
    Size2M,
    /// 1 GiB huge page.
    Size1G,
}

impl PageSize {
    /// Returns the page size in bytes.
    #[must_use]
    pub const fn bytes(self) -> u64 {
        match self {
            Self::Size4K => PAGE_SIZE_4K,
            Self::Size2M => PAGE_SIZE_2M,
            Self::Size1G => PAGE_SIZE_1G,
        }
    }
}

/// Descriptor for a single virtual-to-physical page mapping checked for W^X.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PageMapping {
    /// Virtual start address.
    pub va: u64,
    /// Physical start address.
    pub pa: u64,
    /// Page size.
    pub size: PageSize,
    /// True if 57-bit linear addressing is active.
    pub la57: bool,
    /// True if mapping permits writes.
    pub writable: bool,
    /// True if mapping permits instruction fetch.
    pub executable: bool,
}

/// Validates alignment, canonical VA, 52-bit PA bounds, and strict W^X on a mapping.
pub const fn validate_page_mapping(mapping: PageMapping) -> Result<(), X86OracleError> {
    let sz = mapping.size.bytes();
    if !mapping.va.is_multiple_of(sz) || !mapping.pa.is_multiple_of(sz) {
        return Err(X86OracleError::InvalidPageMapping);
    }
    if !is_canonical_va(mapping.va, mapping.la57) {
        return Err(X86OracleError::InvalidPageMapping);
    }
    let Some(va_end) = mapping.va.checked_add(sz) else {
        return Err(X86OracleError::InvalidPageMapping);
    };
    if !is_canonical_va(va_end - 1, mapping.la57) {
        return Err(X86OracleError::InvalidPageMapping);
    }
    let Some(pa_end) = mapping.pa.checked_add(sz) else {
        return Err(X86OracleError::InvalidPageMapping);
    };
    if pa_end - 1 > MAX_PHYS_ADDR {
        return Err(X86OracleError::InvalidPageMapping);
    }
    if mapping.writable && mapping.executable {
        return Err(X86OracleError::InvalidPageMapping);
    }
    Ok(())
}

/// Snapshot of a `CR3` paging-root switch.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Cr3Switch {
    /// Page-table root physical address (4 KiB aligned).
    pub cr3_pa: u64,
    /// Process-context identifier (`0..=MAX_PCID`).
    pub pcid: u16,
    /// True when `CR4.PCIDE` is enabled.
    pub pcide_enabled: bool,
    /// True when `CR4.LA57` is enabled.
    pub la57: bool,
    /// True when `IA32_EFER.NXE` is enabled (required for W^X enforcement).
    pub nxe_enabled: bool,
    /// True when bit 63 (`no-flush`) is set on the `CR3` write.
    pub no_flush: bool,
}

/// Validates a `CR3` switch between `prev` and `next` paging contexts.
pub const fn validate_cr3_switch(prev: &Cr3Switch, next: &Cr3Switch) -> Result<(), X86OracleError> {
    if !prev.cr3_pa.is_multiple_of(PAGE_SIZE_4K) || prev.cr3_pa > MAX_PHYS_ADDR {
        return Err(X86OracleError::InvalidCr3Switch);
    }
    if next.cr3_pa == 0 || !next.cr3_pa.is_multiple_of(PAGE_SIZE_4K) || next.cr3_pa > MAX_PHYS_ADDR
    {
        return Err(X86OracleError::InvalidCr3Switch);
    }
    if prev.pcid > MAX_PCID || next.pcid > MAX_PCID {
        return Err(X86OracleError::InvalidCr3Switch);
    }
    if !next.pcide_enabled && (next.pcid != 0 || next.no_flush) {
        return Err(X86OracleError::InvalidCr3Switch);
    }
    if prev.la57 != next.la57 {
        return Err(X86OracleError::InvalidCr3Switch);
    }
    if !next.nxe_enabled {
        return Err(X86OracleError::InvalidCr3Switch);
    }
    // Disallow changing page-table root while keeping the same PCID with no-flush set.
    if next.no_flush && prev.cr3_pa != next.cr3_pa && prev.pcid == next.pcid {
        return Err(X86OracleError::InvalidCr3Switch);
    }
    Ok(())
}
