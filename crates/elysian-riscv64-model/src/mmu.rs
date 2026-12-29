//! RISC-V 64 `Sv39`/`Sv48`/`Sv57` paging, `satp` encoding, canonical virtual
//! address checks, superpage alignment, `U`/`SUM`/`MXR`/`A`/`D`, and `W^X`.

use crate::error::ModelError;
use crate::trap::PrivilegeMode;

/// Architectural 4 KiB base page size.
pub const PAGE_SIZE: u64 = 4096;
/// Maximum architectural ASID value (16-bit RV64 `satp.ASID`).
pub const MAX_ASID: u16 = u16::MAX;
/// Maximum physical page number bit width in RV64 PTEs (`bits 10..=53`).
pub const MAX_PPN_BITS: u32 = 44;
/// Maximum physical address width (`44 PPN bits + 12 offset bits`).
pub const MAX_PA_BITS: u32 = 56;

/// PTE valid bit (`bit 0`).
pub const PTE_V: u64 = 1 << 0;
/// PTE read permission (`bit 1`).
pub const PTE_R: u64 = 1 << 1;
/// PTE write permission (`bit 2`).
pub const PTE_W: u64 = 1 << 2;
/// PTE execute permission (`bit 3`).
pub const PTE_X: u64 = 1 << 3;
/// PTE user-mode accessible bit (`bit 4`).
pub const PTE_U: u64 = 1 << 4;
/// PTE global mapping bit (`bit 5`).
pub const PTE_G: u64 = 1 << 5;
/// PTE accessed bit (`bit 6`).
pub const PTE_A: u64 = 1 << 6;
/// PTE dirty bit (`bit 7`).
pub const PTE_D: u64 = 1 << 7;

/// Mask of the 44-bit PPN field in `satp` and `Sv*` PTEs.
const PPN_MASK: u64 = (1u64 << MAX_PPN_BITS) - 1;
/// Mask of reserved high bits (`bits 54..=63`) in baseline RV64 `Sv*` PTEs
/// (without `Svpbmt`/`Svnapot`).
const PTE_RESERVED_HIGH_MASK: u64 = 0xffc0_0000_0000_0000;

/// RV64 `satp.MODE` paging modes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum SatpMode {
    /// No translation or protection.
    Bare = 0,
    /// 39-bit virtual address space (3 levels).
    Sv39 = 8,
    /// 48-bit virtual address space (4 levels).
    Sv48 = 9,
    /// 57-bit virtual address space (5 levels).
    Sv57 = 10,
}

impl SatpMode {
    /// Decodes a 4-bit `satp.MODE` field.
    pub const fn from_bits(bits: u8) -> Result<Self, ModelError> {
        match bits {
            0 => Ok(Self::Bare),
            8 => Ok(Self::Sv39),
            9 => Ok(Self::Sv48),
            10 => Ok(Self::Sv57),
            _ => Err(ModelError::InvalidSatpMode),
        }
    }

    /// Returns the virtual address width in bits (`64` for `Bare`).
    pub const fn va_bits(self) -> u32 {
        match self {
            Self::Bare => 64,
            Self::Sv39 => 39,
            Self::Sv48 => 48,
            Self::Sv57 => 57,
        }
    }

    /// Returns the number of page-table levels (`0` for `Bare`).
    pub const fn levels(self) -> u8 {
        match self {
            Self::Bare => 0,
            Self::Sv39 => 3,
            Self::Sv48 => 4,
            Self::Sv57 => 5,
        }
    }
}

/// Decoded RV64 `satp` CSR.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Satp {
    /// Paging mode.
    pub mode: SatpMode,
    /// Address space identifier (`0..=65535`).
    pub asid: u16,
    /// Root page table physical page number (44 bits).
    pub root_ppn: u64,
}

impl Satp {
    /// Encodes `satp` into its 64-bit CSR representation.
    pub const fn encode(self) -> Result<u64, ModelError> {
        if (self.root_ppn & !PPN_MASK) != 0 {
            return Err(ModelError::InvalidSatpMode);
        }
        Ok(((self.mode as u64) << 60) | ((self.asid as u64) << 44) | self.root_ppn)
    }

    /// Decodes a 64-bit `satp` CSR value.
    pub const fn decode(raw: u64) -> Result<Self, ModelError> {
        let mode_bits = (raw >> 60) as u8;
        let mode = match SatpMode::from_bits(mode_bits) {
            Ok(m) => m,
            Err(e) => return Err(e),
        };
        let asid = ((raw >> 44) & 0xffff) as u16;
        let root_ppn = raw & PPN_MASK;
        Ok(Self {
            mode,
            asid,
            root_ppn,
        })
    }
}

/// Checks whether a virtual address is canonical for `mode`.
pub const fn is_canonical_va(mode: SatpMode, va: u64) -> bool {
    let bits = mode.va_bits();
    if bits == 64 {
        return true;
    }
    let shift = 64 - bits;
    let sign_extended = ((va as i64) << shift) >> shift;
    (sign_extended as u64) == va
}

/// Leaf page sizes supported across `Sv39`, `Sv48`, and `Sv57`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PageSize {
    /// 4 KiB base page (level 0).
    Size4K,
    /// 2 MiB megapage (level 1).
    Size2M,
    /// 1 GiB gigapage (level 2).
    Size1G,
    /// 512 GiB terapage (level 3, Sv48/Sv57).
    Size512G,
    /// 256 TiB petapage (level 4, Sv57).
    Size256T,
}

impl PageSize {
    /// Returns the page size in bytes.
    pub const fn bytes(self) -> u64 {
        match self {
            Self::Size4K => 1u64 << 12,
            Self::Size2M => 1u64 << 21,
            Self::Size1G => 1u64 << 30,
            Self::Size512G => 1u64 << 39,
            Self::Size256T => 1u64 << 48,
        }
    }

    /// Returns the number of low PPN bits that must be zero for alignment.
    pub const fn ppn_align_bits(self) -> u32 {
        match self {
            Self::Size4K => 0,
            Self::Size2M => 9,
            Self::Size1G => 18,
            Self::Size512G => 27,
            Self::Size256T => 36,
        }
    }

    /// Returns the page-table level index (`0..=4`) for this page size.
    pub const fn level(self) -> u8 {
        match self {
            Self::Size4K => 0,
            Self::Size2M => 1,
            Self::Size1G => 2,
            Self::Size512G => 3,
            Self::Size256T => 4,
        }
    }
}

/// Memory access kind for translation and PMP checks.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MemAccess {
    /// Data load.
    Read,
    /// Data store or atomic write.
    Write,
    /// Instruction fetch.
    Exec,
}

/// Active translation policy context (`satp`, privilege, `sstatus.SUM`/`MXR`, `W^X`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TranslationContext {
    /// Active paging mode.
    pub mode: SatpMode,
    /// Current privilege mode issuing the access.
    pub priv_mode: PrivilegeMode,
    /// `sstatus.SUM` (permit supervisor user-memory access).
    pub sum: bool,
    /// `sstatus.MXR` (make executable readable).
    pub mxr: bool,
    /// Kernel policy rejecting simultaneous `W` and `X` leaf mappings.
    pub wxn_policy: bool,
}

/// Raw RV64 `Sv39`/`Sv48`/`Sv57` page table entry wrapper.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SvPte {
    /// Raw 64-bit PTE value.
    pub raw: u64,
}

impl SvPte {
    /// Creates a PTE wrapper from a raw 64-bit value.
    pub const fn new(raw: u64) -> Self {
        Self { raw }
    }

    /// Returns the 44-bit physical page number.
    pub const fn ppn(self) -> u64 {
        (self.raw >> 10) & PPN_MASK
    }

    /// Returns `true` if `V` is set.
    pub const fn is_valid(self) -> bool {
        (self.raw & PTE_V) != 0
    }

    /// Returns `true` if any of `R`, `W`, `X` is set (leaf descriptor).
    pub const fn is_leaf(self) -> bool {
        (self.raw & (PTE_R | PTE_W | PTE_X)) != 0
    }

    /// Validates that the PTE is a well-formed leaf for `(mode, page_size)`.
    pub const fn validate_leaf(
        self,
        mode: SatpMode,
        page_size: PageSize,
        wxn_policy: bool,
    ) -> Result<(), ModelError> {
        if (self.raw & PTE_RESERVED_HIGH_MASK) != 0 {
            return Err(ModelError::InvalidPte);
        }
        if !self.is_valid() || !self.is_leaf() {
            return Err(ModelError::InvalidPte);
        }
        if page_size.level() >= mode.levels() {
            return Err(ModelError::InvalidPte);
        }
        let r = (self.raw & PTE_R) != 0;
        let w = (self.raw & PTE_W) != 0;
        let x = (self.raw & PTE_X) != 0;
        if w && !r {
            return Err(ModelError::InvalidPte);
        }
        if wxn_policy && w && x {
            return Err(ModelError::WwxViolation);
        }
        let align_bits = page_size.ppn_align_bits();
        if align_bits > 0 && (self.ppn() & ((1u64 << align_bits) - 1)) != 0 {
            return Err(ModelError::InvalidPte);
        }
        Ok(())
    }
}

/// Validates and translates a virtual address against a resolved leaf `SvPte`.
///
/// Enforces canonical VA, `Bare` pass-through, `W && !R`, `W^X`, superpage
/// alignment, `U`/`SUM`, `MXR`, `A`, and `D` (on write) rules.
pub const fn translate_sv_leaf(
    ctx: TranslationContext,
    va: u64,
    pte: SvPte,
    page_size: PageSize,
    access: MemAccess,
) -> Result<u64, ModelError> {
    if !is_canonical_va(ctx.mode, va) {
        return Err(ModelError::NonCanonicalVa);
    }
    if ctx.mode as u8 == SatpMode::Bare as u8 {
        if (va >> MAX_PA_BITS) != 0 {
            return Err(ModelError::NonCanonicalVa);
        }
        return Ok(va);
    }
    if let Err(e) = pte.validate_leaf(ctx.mode, page_size, ctx.wxn_policy) {
        return Err(e);
    }
    if (pte.raw & PTE_A) == 0 {
        return Err(ModelError::PermissionDenied);
    }
    if access as u8 == MemAccess::Write as u8 && (pte.raw & PTE_D) == 0 {
        return Err(ModelError::PermissionDenied);
    }
    let user_page = (pte.raw & PTE_U) != 0;
    match ctx.priv_mode {
        PrivilegeMode::User => {
            if !user_page {
                return Err(ModelError::PermissionDenied);
            }
        }
        PrivilegeMode::Supervisor => {
            if user_page && (access as u8 == MemAccess::Exec as u8 || !ctx.sum) {
                return Err(ModelError::PermissionDenied);
            }
        }
        PrivilegeMode::Machine => {}
    }
    let r = (pte.raw & PTE_R) != 0;
    let w = (pte.raw & PTE_W) != 0;
    let x = (pte.raw & PTE_X) != 0;
    let allowed = match access {
        MemAccess::Read => r || (ctx.mxr && x),
        MemAccess::Write => w,
        MemAccess::Exec => x,
    };
    if !allowed {
        return Err(ModelError::PermissionDenied);
    }
    let offset_mask = page_size.bytes() - 1;
    let pa_base = pte.ppn() << 12;
    let pa = pa_base | (va & offset_mask);
    if (pa >> MAX_PA_BITS) != 0 {
        return Err(ModelError::InvalidPte);
    }
    Ok(pa)
}
