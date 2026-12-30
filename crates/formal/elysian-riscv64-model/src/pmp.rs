//! RISC-V 64 Physical Memory Protection (PMP) model supporting `OFF`, `TOR`,
//! `NA4`, and `NAPOT` address-matching modes, lock bits, and M/S/U access checks.

use crate::error::ModelError;
use crate::mmu::MemAccess;
use crate::trap::PrivilegeMode;

/// Architectural maximum number of PMP entries (RV64 privileged spec).
pub const MAX_PMP_ENTRIES: usize = 64;
/// PMP configuration bit: read permission (`bit 0`).
pub const PMP_R: u8 = 1 << 0;
/// PMP configuration bit: write permission (`bit 1`).
pub const PMP_W: u8 = 1 << 1;
/// PMP configuration bit: execute permission (`bit 2`).
pub const PMP_X: u8 = 1 << 2;
/// PMP configuration bit: lock bit (`bit 7`).
pub const PMP_L: u8 = 1 << 7;
/// Mask for reserved `pmpcfg` bits (`bits 5..=6`).
const PMP_RESERVED_MASK: u8 = 0b0110_0000;
/// Shift for address-matching mode `A` field (`bits 3..=4`).
const PMP_MODE_SHIFT: u8 = 3;

/// PMP address-matching mode (`pmpXcfg.A`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum PmpAddrMode {
    /// Entry disabled.
    Off = 0,
    /// Top of range (`[prev_pmpaddr << 2, pmpaddr << 2)`).
    Tor = 1,
    /// Naturally aligned 4-byte region.
    Na4 = 2,
    /// Naturally aligned power-of-two region (`>= 8` bytes).
    Napot = 3,
}

impl PmpAddrMode {
    /// Decodes a 2-bit address-matching mode.
    pub const fn from_bits(bits: u8) -> Result<Self, ModelError> {
        match bits & 0b11 {
            0 => Ok(Self::Off),
            1 => Ok(Self::Tor),
            2 => Ok(Self::Na4),
            3 => Ok(Self::Napot),
            _ => Err(ModelError::InvalidPmpConfig),
        }
    }
}

/// Decoded 8-bit `pmpXcfg` byte.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PmpCfg {
    /// Read permission.
    pub r: bool,
    /// Write permission.
    pub w: bool,
    /// Execute permission.
    pub x: bool,
    /// Address matching mode.
    pub mode: PmpAddrMode,
    /// Lock bit (also enforces PMP checks in M-mode).
    pub locked: bool,
}

impl PmpCfg {
    /// Decodes a raw `pmpXcfg` byte, rejecting reserved bits and `W && !R`.
    pub const fn decode(raw: u8) -> Result<Self, ModelError> {
        if (raw & PMP_RESERVED_MASK) != 0 {
            return Err(ModelError::InvalidPmpConfig);
        }
        let r = (raw & PMP_R) != 0;
        let w = (raw & PMP_W) != 0;
        if w && !r {
            return Err(ModelError::InvalidPmpConfig);
        }
        let x = (raw & PMP_X) != 0;
        let mode = match PmpAddrMode::from_bits(raw >> PMP_MODE_SHIFT) {
            Ok(m) => m,
            Err(e) => return Err(e),
        };
        let locked = (raw & PMP_L) != 0;
        Ok(Self {
            r,
            w,
            x,
            mode,
            locked,
        })
    }

    /// Encodes this configuration back into a `pmpXcfg` byte.
    pub const fn encode(self) -> Result<u8, ModelError> {
        if self.w && !self.r {
            return Err(ModelError::InvalidPmpConfig);
        }
        let mut out = (self.mode as u8) << PMP_MODE_SHIFT;
        if self.r {
            out |= PMP_R;
        }
        if self.w {
            out |= PMP_W;
        }
        if self.x {
            out |= PMP_X;
        }
        if self.locked {
            out |= PMP_L;
        }
        Ok(out)
    }
}

/// Single PMP entry (`pmpXcfg` + `pmpaddrX`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PmpEntry {
    /// Decoded configuration byte.
    pub cfg: PmpCfg,
    /// Physical address word (`PA >> 2`, bits `0..54` used on RV64).
    pub pmpaddr: u64,
}

/// Half-open physical address range `[start, end_exclusive)` covered by a PMP entry.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PmpRange {
    /// Inclusive starting physical address.
    pub start: u64,
    /// Exclusive ending physical address (`None` represents `2^64`).
    pub end_exclusive: Option<u64>,
}

impl PmpRange {
    /// Returns `true` if the entire access `[pa, pa + size)` lies inside this range.
    pub const fn fully_contains(self, pa: u64, size: u64) -> bool {
        if size == 0 || pa < self.start {
            return false;
        }
        let Some(end) = pa.checked_add(size) else {
            return false;
        };
        match self.end_exclusive {
            Some(limit) => end <= limit,
            None => true,
        }
    }

    /// Returns `true` if `[pa, pa + size)` overlaps any byte of this range.
    pub const fn overlaps(self, pa: u64, size: u64) -> bool {
        if size == 0 {
            return false;
        }
        let Some(end) = pa.checked_add(size) else {
            return false;
        };
        let after_start = end > self.start;
        let before_limit = match self.end_exclusive {
            Some(limit) => pa < limit,
            None => true,
        };
        after_start && before_limit
    }
}

/// Decodes the physical address range for `entries[idx]`.
pub const fn pmp_entry_range(
    entries: &[PmpEntry],
    idx: usize,
) -> Result<Option<PmpRange>, ModelError> {
    if idx >= entries.len() || entries.len() > MAX_PMP_ENTRIES {
        return Err(ModelError::InvalidPmpConfig);
    }
    let entry = entries[idx];
    if entry.cfg.w && !entry.cfg.r {
        return Err(ModelError::InvalidPmpConfig);
    }
    match entry.cfg.mode {
        PmpAddrMode::Off => Ok(None),
        PmpAddrMode::Tor => {
            let low_word = if idx == 0 {
                0
            } else {
                entries[idx - 1].pmpaddr
            };
            if low_word >= entry.pmpaddr {
                return Ok(None);
            }
            Ok(Some(PmpRange {
                start: low_word.wrapping_shl(2),
                end_exclusive: Some(entry.pmpaddr.wrapping_shl(2)),
            }))
        }
        PmpAddrMode::Na4 => {
            let start = entry.pmpaddr.wrapping_shl(2);
            Ok(Some(PmpRange {
                start,
                end_exclusive: start.checked_add(4),
            }))
        }
        PmpAddrMode::Napot => {
            // Trailing ones in pmpaddr encode region size = 2^(trailing_ones + 3).
            let trailing_ones = (!entry.pmpaddr).trailing_zeros();
            if trailing_ones >= 61 {
                // Region covers the entire 64-bit physical address space.
                return Ok(Some(PmpRange {
                    start: 0,
                    end_exclusive: None,
                }));
            }
            let size = 1u64 << (trailing_ones + 3);
            let mask = !(size - 1);
            let start = entry.pmpaddr.wrapping_shl(2) & mask;
            Ok(Some(PmpRange {
                start,
                end_exclusive: start.checked_add(size),
            }))
        }
    }
}

/// Evaluates a physical memory access against ordered PMP entries.
///
/// Follows RV64 first-match semantics:
/// - Partial overlaps fail closed (`PmpDenied`).
/// - Unlocked matching entries allow M-mode unconditionally; locked entries
///   enforce `R`/`W`/`X` in M-mode as well.
/// - When no entry matches, M-mode is allowed and S/U-mode is denied.
pub fn check_pmp_access(
    entries: &[PmpEntry],
    pa: u64,
    size: u64,
    access: MemAccess,
    priv_mode: PrivilegeMode,
) -> Result<(), ModelError> {
    if entries.len() > MAX_PMP_ENTRIES || size == 0 || pa.checked_add(size).is_none() {
        return Err(ModelError::InvalidPmpConfig);
    }
    for idx in 0..entries.len() {
        let Some(range) = pmp_entry_range(entries, idx)? else {
            continue;
        };
        if !range.overlaps(pa, size) {
            continue;
        }
        if !range.fully_contains(pa, size) {
            return Err(ModelError::PmpDenied);
        }
        let cfg = entries[idx].cfg;
        if priv_mode == PrivilegeMode::Machine && !cfg.locked {
            return Ok(());
        }
        let allowed = match access {
            MemAccess::Read => cfg.r,
            MemAccess::Write => cfg.w,
            MemAccess::Exec => cfg.x,
        };
        return if allowed {
            Ok(())
        } else {
            Err(ModelError::PmpDenied)
        };
    }
    if priv_mode == PrivilegeMode::Machine {
        Ok(())
    } else {
        Err(ModelError::PmpDenied)
    }
}
