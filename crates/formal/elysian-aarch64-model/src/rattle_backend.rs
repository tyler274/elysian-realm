//! Clean-room A64 32-bit instruction encoder, subset validator, AAPCS64 ABI
//! contract, and NEON/SVE `asm fn` rules for Rattle MIR to A64
//! (`IsBuiltFromAArch64`).

use crate::error::ModelError;
use crate::security::LandingPad;

/// Maximum A64 instructions accepted by [`validate_rattle_module`].
pub const MAX_RATTLE_INSNS: usize = 65_536;
/// Required AAPCS64 stack pointer alignment in bytes.
pub const AAPCS64_SP_ALIGN: u64 = 16;
/// Minimum legal SVE vector length in bytes (128 bits).
pub const SVE_MIN_VL_BYTES: u16 = 16;
/// Maximum legal SVE vector length in bytes (2048 bits).
pub const SVE_MAX_VL_BYTES: u16 = 256;

/// Canonical fixed 32-bit A64 encodings used by the verified backend subset.
pub const INSN_NOP: u32 = 0xD503_201F;
/// `ERET` encoding.
pub const INSN_ERET: u32 = 0xD69F_03E0;
/// `ISB SY` encoding.
pub const INSN_ISB: u32 = 0xD503_3FDF;
/// `DMB ISH` encoding.
pub const INSN_DMB_ISH: u32 = 0xD503_3BBF;
/// `DSB ISH` encoding.
pub const INSN_DSB_ISH: u32 = 0xD503_3B9F;
/// `BTI c` (`HINT #34`) encoding.
pub const INSN_BTI_C: u32 = 0xD503_245F;
/// `BTI j` (`HINT #36`) encoding.
pub const INSN_BTI_J: u32 = 0xD503_249F;
/// `BTI jc` (`HINT #38`) encoding.
pub const INSN_BTI_JC: u32 = 0xD503_24DF;

/// Validated A64 general-purpose register index (`0..=31`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct A64Reg(u8);

impl A64Reg {
    /// Constructs a register handle from `idx` (`0..=31`).
    pub const fn new(idx: u8) -> Result<Self, ModelError> {
        if idx > 31 {
            return Err(ModelError::InvalidEncoding);
        }
        Ok(Self(idx))
    }

    /// Returns the raw 5-bit register number.
    pub const fn index(self) -> u8 {
        self.0
    }

    /// Returns `true` for AAPCS64 integer argument registers (`x0..=x7`).
    pub const fn is_arg(self) -> bool {
        self.0 <= 7
    }

    /// Returns `true` for AAPCS64 callee-saved registers (`x19..=x28`).
    pub const fn is_callee_saved(self) -> bool {
        self.0 >= 19 && self.0 <= 28
    }
}

/// Encodes `RET Xn`.
pub const fn encode_ret(rn: A64Reg) -> u32 {
    0xD65F_0000 | ((rn.index() as u32) << 5)
}

/// Encodes `SVC #imm16`.
pub const fn encode_svc(imm16: u16) -> u32 {
    0xD400_0001 | ((imm16 as u32) << 5)
}

/// Encodes `HVC #imm16`.
pub const fn encode_hvc(imm16: u16) -> u32 {
    0xD400_0002 | ((imm16 as u32) << 5)
}

/// Encodes `SMC #imm16`.
pub const fn encode_smc(imm16: u16) -> u32 {
    0xD400_0003 | ((imm16 as u32) << 5)
}

/// Encodes a `BTI` landing-pad hint instruction.
pub const fn encode_bti(pad: LandingPad) -> u32 {
    match pad {
        LandingPad::None => INSN_NOP,
        LandingPad::BtiC => INSN_BTI_C,
        LandingPad::BtiJ => INSN_BTI_J,
        LandingPad::BtiJc => INSN_BTI_JC,
    }
}

/// Encodes `ADD Xd, Xn, #imm12` (unshifted 64-bit immediate).
pub const fn encode_add_imm64(rd: A64Reg, rn: A64Reg, imm12: u16) -> Result<u32, ModelError> {
    if imm12 > 0x0FFF {
        return Err(ModelError::InvalidEncoding);
    }
    Ok(0x9100_0000 | ((imm12 as u32) << 10) | ((rn.index() as u32) << 5) | (rd.index() as u32))
}

/// Encodes `MOVZ Xd, #imm16, LSL #(hw * 16)`.
pub const fn encode_movz64(rd: A64Reg, imm16: u16, hw: u8) -> Result<u32, ModelError> {
    if hw > 3 {
        return Err(ModelError::InvalidEncoding);
    }
    Ok(0xD280_0000 | ((hw as u32) << 21) | ((imm16 as u32) << 5) | (rd.index() as u32))
}

/// Decoded instruction class recognized by the verified Rattle A64 subset.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum A64InsnClass {
    /// `NOP`.
    Nop,
    /// `BTI` landing pad.
    Bti,
    /// `RET`.
    Ret,
    /// `SVC`, `HVC`, or `SMC`.
    ExceptionGen,
    /// `ERET`.
    Eret,
    /// `ISB`, `DMB ISH`, or `DSB ISH`.
    Barrier,
    /// `ADD (immediate, 64-bit)`.
    AddImm64,
    /// `MOVZ (64-bit)`.
    Movz64,
}

/// Classifies a 32-bit A64 word in the verified subset.
pub const fn classify_a64_insn(word: u32) -> Result<A64InsnClass, ModelError> {
    if word == INSN_NOP {
        Ok(A64InsnClass::Nop)
    } else if word == INSN_BTI_C || word == INSN_BTI_J || word == INSN_BTI_JC {
        Ok(A64InsnClass::Bti)
    } else if word == INSN_ERET {
        Ok(A64InsnClass::Eret)
    } else if word == INSN_ISB || word == INSN_DMB_ISH || word == INSN_DSB_ISH {
        Ok(A64InsnClass::Barrier)
    } else if (word & 0xFFFF_FC1F) == 0xD65F_0000 {
        Ok(A64InsnClass::Ret)
    } else if (word & 0xFFE0_001F) == 0xD400_0001
        || (word & 0xFFE0_001F) == 0xD400_0002
        || (word & 0xFFE0_001F) == 0xD400_0003
    {
        Ok(A64InsnClass::ExceptionGen)
    } else if (word & 0xFFC0_0000) == 0x9100_0000 {
        Ok(A64InsnClass::AddImm64)
    } else if (word & 0xFF80_0000) == 0xD280_0000 {
        Ok(A64InsnClass::Movz64)
    } else {
        Err(ModelError::InvalidEncoding)
    }
}

/// NEON/SVE `asm fn` contract for the Rattle AArch64 backend (`IsBuiltFromAArch64`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SimdContract {
    /// Base integer-only AAPCS64 (no SIMD state).
    None,
    /// Fixed 128-bit NEON (`v0..=v31`, lower 64 bits of `v8..=v15` callee-saved).
    Neon128,
    /// Scalable Vector Extension with vector length in bytes (`16..=256`, step `16`).
    Sve {
        /// Active SVE vector length in bytes (`vl_bytes % 16 == 0`).
        vl_bytes: u16,
        /// Whether predicate register `p0..=p15` clobbers are declared.
        declares_predicates: bool,
    },
}

impl SimdContract {
    /// Validates the SIMD/SVE ABI contract and returns the predicate byte width for SVE.
    pub const fn validate(self) -> Result<u16, ModelError> {
        match self {
            Self::None => Ok(0),
            Self::Neon128 => Ok(0),
            Self::Sve {
                vl_bytes,
                declares_predicates,
            } => {
                if !declares_predicates {
                    return Err(ModelError::InvalidSimdContract);
                }
                if vl_bytes < SVE_MIN_VL_BYTES
                    || vl_bytes > SVE_MAX_VL_BYTES
                    || (vl_bytes % 16) != 0
                {
                    return Err(ModelError::InvalidSimdContract);
                }
                Ok(vl_bytes / 8)
            }
        }
    }
}

/// Validates a Rattle A64 module against length, SP alignment, SIMD contract,
/// and the verified instruction subset.
pub fn validate_rattle_module(
    words: &[u32],
    sp: u64,
    require_bti_entry: bool,
    simd: SimdContract,
) -> Result<(), ModelError> {
    if words.is_empty() || words.len() > MAX_RATTLE_INSNS {
        return Err(ModelError::InvalidEncoding);
    }
    if (sp & (AAPCS64_SP_ALIGN - 1)) != 0 {
        return Err(ModelError::UnalignedAddress);
    }
    simd.validate()?;
    if require_bti_entry && !matches!(classify_a64_insn(words[0])?, A64InsnClass::Bti) {
        return Err(ModelError::BtiFault);
    }
    for &word in words {
        classify_a64_insn(word)?;
    }
    Ok(())
}
