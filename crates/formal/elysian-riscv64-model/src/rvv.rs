//! RISC-V Vector Extension (RVV 1.0) `vtype`, `VLMAX`, `vsetvl`, `mstatus.VS`,
//! and vector context-switch validation model.

use crate::error::ModelError;

/// Minimum architectural vector register length (`VLEN`) in bits.
pub const RVV_MIN_VLEN_BITS: u32 = 128;
/// Maximum architectural vector register length (`VLEN`) in bits.
pub const RVV_MAX_VLEN_BITS: u32 = 65_536;
/// Number of vector registers (`v0..v31`).
pub const RVV_NUM_REGS: usize = 32;
/// Maximum standard element width (`ELEN`) in bits.
pub const RVV_MAX_ELEN_BITS: u32 = 64;
/// Maximum standard SEW encoding width in bits.
pub const RVV_MAX_SEW_BITS: u32 = 64;

/// `vtype.vill` illegal configuration bit (`XLEN - 1` on RV64).
const VTYPE_VILL_BIT: u64 = 1u64 << 63;
/// `vtype.vma` mask-agnostic bit (`bit 7`).
const VTYPE_VMA_BIT: u64 = 1u64 << 7;
/// `vtype.vta` tail-agnostic bit (`bit 6`).
const VTYPE_VTA_BIT: u64 = 1u64 << 6;

/// Selected element width (`vtype.vsew`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Sew {
    /// 8-bit elements.
    E8 = 0,
    /// 16-bit elements.
    E16 = 1,
    /// 32-bit elements.
    E32 = 2,
    /// 64-bit elements.
    E64 = 3,
}

impl Sew {
    /// Decodes a 3-bit `vsew` field (`0..=3`).
    pub const fn from_bits(bits: u8) -> Result<Self, ModelError> {
        match bits {
            0 => Ok(Self::E8),
            1 => Ok(Self::E16),
            2 => Ok(Self::E32),
            3 => Ok(Self::E64),
            _ => Err(ModelError::InvalidRvvConfig),
        }
    }

    /// Returns the element width in bits.
    pub const fn bits(self) -> u32 {
        match self {
            Self::E8 => 8,
            Self::E16 => 16,
            Self::E32 => 32,
            Self::E64 => 64,
        }
    }
}

/// Vector register group multiplier (`vtype.vlmul`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Lmul {
    /// `LMUL = 1` (`0b000`).
    M1 = 0,
    /// `LMUL = 2` (`0b001`).
    M2 = 1,
    /// `LMUL = 4` (`0b010`).
    M4 = 2,
    /// `LMUL = 8` (`0b011`).
    M8 = 3,
    /// `LMUL = 1/8` (`0b101`).
    Mf8 = 5,
    /// `LMUL = 1/4` (`0b110`).
    Mf4 = 6,
    /// `LMUL = 1/2` (`0b111`).
    Mf2 = 7,
}

impl Lmul {
    /// Decodes a 3-bit `vlmul` field (rejecting reserved `0b100`).
    pub const fn from_bits(bits: u8) -> Result<Self, ModelError> {
        match bits {
            0 => Ok(Self::M1),
            1 => Ok(Self::M2),
            2 => Ok(Self::M4),
            3 => Ok(Self::M8),
            5 => Ok(Self::Mf8),
            6 => Ok(Self::Mf4),
            7 => Ok(Self::Mf2),
            _ => Err(ModelError::InvalidRvvConfig),
        }
    }

    /// Returns `(numerator, denominator)` for this multiplier.
    pub const fn ratio(self) -> (u32, u32) {
        match self {
            Self::M1 => (1, 1),
            Self::M2 => (2, 1),
            Self::M4 => (4, 1),
            Self::M8 => (8, 1),
            Self::Mf8 => (1, 8),
            Self::Mf4 => (1, 4),
            Self::Mf2 => (1, 2),
        }
    }
}

/// Decoded RVV 1.0 `vtype` register.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Vtype {
    /// `true` if the configuration is illegal (`vtype.vill == 1`).
    pub vill: bool,
    /// Mask-agnostic policy (`vtype.vma`).
    pub vma: bool,
    /// Tail-agnostic policy (`vtype.vta`).
    pub vta: bool,
    /// Selected element width.
    pub sew: Sew,
    /// Vector register group multiplier.
    pub lmul: Lmul,
}

impl Vtype {
    /// Canonical illegal `vtype` (`vill = 1`, all other bits zero).
    pub const fn illegal() -> Self {
        Self {
            vill: true,
            vma: false,
            vta: false,
            sew: Sew::E8,
            lmul: Lmul::M1,
        }
    }
}

/// Hardware RVV 1.0 geometry (`VLEN`, `ELEN`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RvvConfig {
    /// Vector register length in bits (`128..=65536`, power of two).
    pub vlen_bits: u32,
    /// Maximum element width in bits (`32` or `64`, `<= vlen_bits`).
    pub elen_bits: u32,
}

/// Validates RVV 1.0 `VLEN` and `ELEN` parameters.
pub const fn validate_vlen_elen(vlen_bits: u32, elen_bits: u32) -> Result<RvvConfig, ModelError> {
    if vlen_bits < RVV_MIN_VLEN_BITS
        || vlen_bits > RVV_MAX_VLEN_BITS
        || !vlen_bits.is_power_of_two()
    {
        return Err(ModelError::InvalidRvvConfig);
    }
    if (elen_bits != 32 && elen_bits != RVV_MAX_ELEN_BITS) || elen_bits > vlen_bits {
        return Err(ModelError::InvalidRvvConfig);
    }
    Ok(RvvConfig {
        vlen_bits,
        elen_bits,
    })
}

/// Encodes a `Vtype` into its 64-bit RVV 1.0 CSR representation.
pub const fn encode_vtype(vt: Vtype) -> u64 {
    if vt.vill {
        return VTYPE_VILL_BIT;
    }
    let mut raw = ((vt.sew as u64) << 3) | (vt.lmul as u64);
    if vt.vta {
        raw |= VTYPE_VTA_BIT;
    }
    if vt.vma {
        raw |= VTYPE_VMA_BIT;
    }
    raw
}

/// Decodes a raw 64-bit `vtype` value (returning `vill = 1` on reserved bits).
pub const fn decode_vtype(raw: u64) -> Vtype {
    // Bits 8..=63 (other than vill) must be zero.
    if (raw & VTYPE_VILL_BIT) != 0 || (raw & !0xffu64) != 0 {
        return Vtype::illegal();
    }
    let Ok(sew) = Sew::from_bits(((raw >> 3) & 0b111) as u8) else {
        return Vtype::illegal();
    };
    let Ok(lmul) = Lmul::from_bits((raw & 0b111) as u8) else {
        return Vtype::illegal();
    };
    Vtype {
        vill: false,
        vma: (raw & VTYPE_VMA_BIT) != 0,
        vta: (raw & VTYPE_VTA_BIT) != 0,
        sew,
        lmul,
    }
}

/// Computes `VLMAX = (VLEN / SEW) * LMUL`, enforcing `SEW <= ELEN` and
/// `SEW / LMUL <= ELEN` (fractional `LMUL` minimum element count `>= 1`).
pub const fn compute_vlmax(cfg: RvvConfig, sew: Sew, lmul: Lmul) -> Result<u32, ModelError> {
    let sew_bits = sew.bits();
    if sew_bits > cfg.elen_bits {
        return Err(ModelError::InvalidRvvConfig);
    }
    let (num, den) = lmul.ratio();
    // RVV 1.0 requires SEW / LMUL <= ELEN, i.e., SEW * den <= ELEN * num.
    if (sew_bits as u64) * (den as u64) > (cfg.elen_bits as u64) * (num as u64) {
        return Err(ModelError::InvalidRvvConfig);
    }
    let scaled = ((cfg.vlen_bits as u64) * (num as u64)) / ((sew_bits as u64) * (den as u64));
    if scaled == 0 || scaled > (u32::MAX as u64) {
        return Err(ModelError::InvalidRvvConfig);
    }
    Ok(scaled as u32)
}

/// Evaluates `vsetvl rd, avl, vtype_raw` returning `(new_vl, new_vtype)`.
pub const fn vsetvl(cfg: RvvConfig, avl: u64, vtype_raw: u64) -> (u64, Vtype) {
    let vt = decode_vtype(vtype_raw);
    if vt.vill {
        return (0, Vtype::illegal());
    }
    let Ok(vlmax) = compute_vlmax(cfg, vt.sew, vt.lmul) else {
        return (0, Vtype::illegal());
    };
    let vl = if avl <= (vlmax as u64) {
        avl
    } else {
        vlmax as u64
    };
    (vl, vt)
}

/// `mstatus.VS` vector unit extension state (`bits 9..=10`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum VsState {
    /// Disabled; vector instructions raise illegal instruction.
    Off = 0,
    /// Enabled, initialized state.
    Initial = 1,
    /// Enabled, clean (matches saved copy).
    Clean = 2,
    /// Enabled, dirty (must save on context switch).
    Dirty = 3,
}

impl VsState {
    /// Returns `true` when vector state must be saved on context switch.
    pub const fn needs_save(self) -> bool {
        (self as u8) == (Self::Dirty as u8)
    }

    /// Returns `true` when vector state is enabled for execution.
    pub const fn is_enabled(self) -> bool {
        (self as u8) != (Self::Off as u8)
    }
}

/// Saved RVV 1.0 thread context metadata.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RvvContext {
    /// Active `mstatus.VS` state.
    pub vs: VsState,
    /// Saved `vtype` register.
    pub vtype: Vtype,
    /// Saved active vector length `vl`.
    pub vl: u64,
    /// Saved element start index `vstart`.
    pub vstart: u64,
    /// Saved fixed-point saturation flag (`0` or `1`).
    pub vxsat: u8,
    /// Saved fixed-point rounding mode (`0..=3`).
    pub vxrm: u8,
}

/// Validates an RVV 1.0 context snapshot prior to save or restore.
pub const fn validate_rvv_context_switch(
    cfg: RvvConfig,
    ctx: RvvContext,
) -> Result<(), ModelError> {
    if ctx.vxsat > 1 || ctx.vxrm > 3 {
        return Err(ModelError::InvalidRvvConfig);
    }
    if !ctx.vs.is_enabled() {
        if ctx.vl != 0 || ctx.vstart != 0 {
            return Err(ModelError::InvalidRvvConfig);
        }
        return Ok(());
    }
    if ctx.vtype.vill {
        if ctx.vl != 0 || ctx.vstart != 0 {
            return Err(ModelError::InvalidRvvConfig);
        }
        return Ok(());
    }
    let vlmax = match compute_vlmax(cfg, ctx.vtype.sew, ctx.vtype.lmul) {
        Ok(v) => v,
        Err(e) => return Err(e),
    };
    if ctx.vl > (vlmax as u64) {
        return Err(ModelError::InvalidRvvConfig);
    }
    if ctx.vl == 0 && ctx.vstart != 0 {
        return Err(ModelError::InvalidRvvConfig);
    }
    if ctx.vl > 0 && ctx.vstart >= ctx.vl {
        return Err(ModelError::InvalidRvvConfig);
    }
    Ok(())
}
