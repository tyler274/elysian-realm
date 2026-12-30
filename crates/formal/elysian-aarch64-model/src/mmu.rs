//! ARMv8-A Stage-1 (`TTBR0_EL1`/`TTBR1_EL1`) and Stage-2 (`VTTBR_EL2`) MMU
//! translation contract validator for 4 KiB, 16 KiB, and 64 KiB granules.

use crate::error::ModelError;
use crate::exception::ExceptionLevel;

/// Minimum legal `T0SZ`/`T1SZ` value (48-bit VA).
pub const MIN_TSZ: u8 = 16;
/// Maximum legal `T0SZ`/`T1SZ` value (25-bit VA).
pub const MAX_TSZ: u8 = 39;
/// Minimum legal physical address width in bits.
pub const MIN_PA_BITS: u8 = 32;
/// Maximum legal physical address width in bits (FEAT_LPA).
pub const MAX_PA_BITS: u8 = 52;
/// Maximum 16-bit ASID value.
pub const MAX_ASID: u16 = u16::MAX;
/// Maximum 16-bit VMID value.
pub const MAX_VMID: u16 = u16::MAX;

/// Translation granule size supported by ARMv8-A VMSA.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Granule {
    /// 4 KiB pages (12-bit offset).
    G4K,
    /// 16 KiB pages (14-bit offset).
    G16K,
    /// 64 KiB pages (16-bit offset).
    G64K,
}

impl Granule {
    /// Returns the page shift in bits (`12`, `14`, or `16`).
    pub const fn page_shift(self) -> u32 {
        match self {
            Self::G4K => 12,
            Self::G16K => 14,
            Self::G64K => 16,
        }
    }

    /// Returns the page size in bytes (`4096`, `16384`, or `65536`).
    pub const fn page_size(self) -> u64 {
        1u64 << self.page_shift()
    }

    /// Returns the page offset mask (`page_size - 1`).
    pub const fn offset_mask(self) -> u64 {
        self.page_size() - 1
    }

    /// Returns `true` when `addr` is aligned to this granule boundary.
    pub const fn is_aligned(self, addr: u64) -> bool {
        (addr & self.offset_mask()) == 0
    }
}

/// Memory access type checked during page-table translation.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum MemAccess {
    /// Data read.
    Read,
    /// Data write.
    Write,
    /// Instruction fetch.
    Execute,
}

/// Active `TTBR` bank selected by the high bits of a virtual address.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum VaBank {
    /// Lower range translated via `TTBR0_EL1`.
    Ttbr0,
    /// Upper range translated via `TTBR1_EL1`.
    Ttbr1,
}

/// Combined Stage-1 and Stage-2 translation configuration registers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TranslationConfig {
    /// Active page granule.
    pub granule: Granule,
    /// `TCR_EL1.T0SZ` (`16..=39`).
    pub t0sz: u8,
    /// `TCR_EL1.T1SZ` (`16..=39`).
    pub t1sz: u8,
    /// Implemented physical address width (`32..=52`).
    pub pa_bits: u8,
    /// `SCTLR_EL1.WXN`: writable mappings are implicitly non-executable.
    pub wxn: bool,
    /// `SCTLR_EL1.PAN`: privileged access never to EL0 mappings.
    pub pan: bool,
    /// Current 16-bit ASID.
    pub asid: u16,
    /// Current 16-bit VMID.
    pub vmid: u16,
    /// `TTBR0_EL1` base physical address (granule aligned).
    pub ttbr0_el1: u64,
    /// `TTBR1_EL1` base physical address (granule aligned).
    pub ttbr1_el1: u64,
    /// `VTTBR_EL2` base physical address (granule aligned).
    pub vttbr_el2: u64,
}

impl TranslationConfig {
    /// Validates `TCR_EL1`, PA width, and aligned table base registers.
    pub const fn validate(&self) -> Result<(), ModelError> {
        if self.t0sz < MIN_TSZ || self.t0sz > MAX_TSZ {
            return Err(ModelError::InvalidConfig);
        }
        if self.t1sz < MIN_TSZ || self.t1sz > MAX_TSZ {
            return Err(ModelError::InvalidConfig);
        }
        if self.pa_bits < MIN_PA_BITS || self.pa_bits > MAX_PA_BITS {
            return Err(ModelError::InvalidConfig);
        }
        if !self.granule.is_aligned(self.ttbr0_el1)
            || !self.granule.is_aligned(self.ttbr1_el1)
            || !self.granule.is_aligned(self.vttbr_el2)
        {
            return Err(ModelError::UnalignedAddress);
        }
        if !fits_bits(self.ttbr0_el1, self.pa_bits)
            || !fits_bits(self.ttbr1_el1, self.pa_bits)
            || !fits_bits(self.vttbr_el2, self.pa_bits)
        {
            return Err(ModelError::TranslationFault);
        }
        Ok(())
    }

    /// Classifies `va` into `TTBR0_EL1`, `TTBR1_EL1`, or non-canonical fault.
    pub const fn select_va_bank(&self, va: u64) -> Result<VaBank, ModelError> {
        let lower_bits = 64u32 - (self.t0sz as u32);
        let upper_bits = 64u32 - (self.t1sz as u32);
        let lower_mask = (1u64 << lower_bits) - 1;
        let upper_mask = (1u64 << upper_bits) - 1;
        if (va & !lower_mask) == 0 {
            Ok(VaBank::Ttbr0)
        } else if (va | upper_mask) == u64::MAX {
            Ok(VaBank::Ttbr1)
        } else {
            Err(ModelError::TranslationFault)
        }
    }
}

/// Decoded Stage-1 page-table descriptor attributes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Stage1Pte {
    /// Descriptor valid bit (`bit[0]`).
    pub valid: bool,
    /// Access flag (`AF`).
    pub af: bool,
    /// Read/write permission (`AP[2] == 0`).
    pub writable: bool,
    /// Accessible from EL0 (`AP[1] == 1`).
    pub user: bool,
    /// Unprivileged Execute Never (`UXN`).
    pub uxn: bool,
    /// Privileged Execute Never (`PXN`).
    pub pxn: bool,
    /// `MAIR_ELx` attribute index (`0..=7`).
    pub attr_idx: u8,
    /// Output address (IPA in two-stage or PA in single-stage), granule aligned.
    pub output_addr: u64,
}

/// Decoded Stage-2 page-table descriptor attributes (`VTTBR_EL2`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Stage2Pte {
    /// Descriptor valid bit.
    pub valid: bool,
    /// Access flag (`AF`).
    pub af: bool,
    /// `S2AP[0]`: read permission.
    pub readable: bool,
    /// `S2AP[1]`: write permission.
    pub writable: bool,
    /// Stage-2 Execute Never (`XN`).
    pub xn: bool,
    /// Output physical address, granule aligned.
    pub pa_base: u64,
}

/// Returns `true` when `addr` fits within `bits` unsigned physical bits.
pub const fn fits_bits(addr: u64, bits: u8) -> bool {
    if bits >= 64 {
        return true;
    }
    (addr >> bits) == 0
}

/// Translates a virtual address through Stage-1, returning the mapped IPA/PA.
pub const fn translate_stage1(
    cfg: &TranslationConfig,
    va: u64,
    el: ExceptionLevel,
    access: MemAccess,
    pte: &Stage1Pte,
) -> Result<u64, ModelError> {
    if let Err(e) = cfg.validate() {
        return Err(e);
    }
    if let Err(e) = cfg.select_va_bank(va) {
        return Err(e);
    }
    if !pte.valid || !pte.af || pte.attr_idx > 7 {
        return Err(ModelError::TranslationFault);
    }
    if !cfg.granule.is_aligned(pte.output_addr) || !fits_bits(pte.output_addr, cfg.pa_bits) {
        return Err(ModelError::TranslationFault);
    }

    let is_el0 = matches!(el, ExceptionLevel::El0);
    if is_el0 && !pte.user {
        return Err(ModelError::AccessFault);
    }
    if !is_el0 && pte.user && cfg.pan && !matches!(access, MemAccess::Execute) {
        return Err(ModelError::AccessFault);
    }

    match access {
        MemAccess::Read => {}
        MemAccess::Write => {
            if !pte.writable {
                return Err(ModelError::AccessFault);
            }
        }
        MemAccess::Execute => {
            if cfg.wxn && pte.writable {
                return Err(ModelError::AccessFault);
            }
            if is_el0 && pte.uxn {
                return Err(ModelError::AccessFault);
            }
            if !is_el0 && pte.pxn {
                return Err(ModelError::AccessFault);
            }
        }
    }

    Ok(pte.output_addr | (va & cfg.granule.offset_mask()))
}

/// Translates an Intermediate Physical Address (IPA) through Stage-2 (`VTTBR_EL2`).
pub const fn translate_stage2(
    cfg: &TranslationConfig,
    ipa: u64,
    access: MemAccess,
    pte: &Stage2Pte,
) -> Result<u64, ModelError> {
    if let Err(e) = cfg.validate() {
        return Err(e);
    }
    if !fits_bits(ipa, cfg.pa_bits) {
        return Err(ModelError::TranslationFault);
    }
    if !pte.valid || !pte.af {
        return Err(ModelError::TranslationFault);
    }
    if !cfg.granule.is_aligned(pte.pa_base) || !fits_bits(pte.pa_base, cfg.pa_bits) {
        return Err(ModelError::TranslationFault);
    }

    match access {
        MemAccess::Read => {
            if !pte.readable {
                return Err(ModelError::AccessFault);
            }
        }
        MemAccess::Write => {
            if !pte.writable {
                return Err(ModelError::AccessFault);
            }
        }
        MemAccess::Execute => {
            if pte.xn {
                return Err(ModelError::AccessFault);
            }
        }
    }

    Ok(pte.pa_base | (ipa & cfg.granule.offset_mask()))
}

/// Performs combined Stage-1 then Stage-2 address translation (`VA -> IPA -> PA`).
pub const fn translate_two_stage(
    cfg: &TranslationConfig,
    va: u64,
    el: ExceptionLevel,
    access: MemAccess,
    s1: &Stage1Pte,
    s2: &Stage2Pte,
) -> Result<u64, ModelError> {
    let ipa = match translate_stage1(cfg, va, el, access, s1) {
        Ok(addr) => addr,
        Err(e) => return Err(e),
    };
    translate_stage2(cfg, ipa, access, s2)
}
