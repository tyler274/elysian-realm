//! ARMv8.3-PAC pointer authentication, ARMv8.5-BTI branch-target
//! identification, and ARMv8.5-MTE memory-tagging formal checks.
//!
//! Note: [`compute_model_pac_tag`] is a deterministic non-cryptographic mixing
//! function for formal model verification, not a QARMA cipher implementation.

use crate::error::ModelError;

/// Number of tag bits used by ARMv8.5-MTE allocation tags.
pub const MTE_TAG_BITS: u8 = 4;
/// Maximum legal MTE allocation tag (`0..=15`).
pub const MTE_MAX_TAG: u8 = 15;
/// ARMv8.5-MTE tag granule size in bytes.
pub const MTE_GRANULE_BYTES: usize = 16;

/// ARMv8.3-PAC key selector.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum PacKeyKind {
    /// Instruction key A (`APIAKey_EL1`).
    Ia,
    /// Instruction key B (`APIBKey_EL1`).
    Ib,
    /// Data key A (`APDAKey_EL1`).
    Da,
    /// Data key B (`APDBKey_EL1`).
    Db,
    /// Generic key (`APGAKey_EL1`).
    Ga,
}

/// Returns the upper PAC tag mask for a `va_bits`-wide virtual address (`32..=55`).
pub const fn pac_tag_mask(va_bits: u8) -> Result<u64, ModelError> {
    if va_bits < 32 || va_bits > 55 {
        return Err(ModelError::InvalidConfig);
    }
    // Leave top byte (bits 63:56) for TBI and bits (va_bits-1):0 for the VA.
    let low_mask = (1u64 << (va_bits as u32)) - 1;
    let tbi_mask = 0xFF00_0000_0000_0000u64;
    Ok(!(low_mask | tbi_mask))
}

/// Computes a deterministic non-cryptographic formal-model PAC tag.
///
/// Uses a two-round SplitMix64-style avalanche finalizer across the masked VA,
/// modifier, and key so single-bit flips diffuse cleanly into the PAC tag bits
/// (`55:va_bits`). This is strictly for formal machine-model verification and
/// is **not** a cryptographic QARMA-64/QARMA3 cipher; production hardware or
/// software PAC enforcement must use ARMv8.3 QARMA.
pub const fn compute_model_pac_tag(
    va: u64,
    va_bits: u8,
    modifier: u64,
    key: u64,
) -> Result<u64, ModelError> {
    let mask = match pac_tag_mask(va_bits) {
        Ok(m) => m,
        Err(e) => return Err(e),
    };
    let clean = va & ((1u64 << (va_bits as u32)) - 1);
    let mut z = clean
        .wrapping_add(key.rotate_left(13))
        .wrapping_add(0x9E37_79B9_7F4A_7C15);
    z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    z ^= modifier.rotate_right(17) ^ key.rotate_right(29);
    z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    let tag = z ^ (z >> 31);
    Ok(tag & mask)
}

/// Signs a canonical pointer by inserting the deterministic model PAC tag.
pub const fn sign_pointer(
    va: u64,
    va_bits: u8,
    modifier: u64,
    key: u64,
) -> Result<u64, ModelError> {
    let mask = match pac_tag_mask(va_bits) {
        Ok(m) => m,
        Err(e) => return Err(e),
    };
    let tag = match compute_model_pac_tag(va, va_bits, modifier, key) {
        Ok(t) => t,
        Err(e) => return Err(e),
    };
    Ok((va & !mask) | tag)
}

/// Authenticates a signed pointer, returning the untagged pointer or `PacAuthFault`.
pub const fn auth_pointer(
    signed: u64,
    va_bits: u8,
    modifier: u64,
    key: u64,
) -> Result<u64, ModelError> {
    let mask = match pac_tag_mask(va_bits) {
        Ok(m) => m,
        Err(e) => return Err(e),
    };
    let expected = match compute_model_pac_tag(signed, va_bits, modifier, key) {
        Ok(t) => t,
        Err(e) => return Err(e),
    };
    if (signed & mask) != expected {
        return Err(ModelError::PacAuthFault);
    }
    let sign_bit = 1u64 << ((va_bits - 1) as u32);
    let stripped = signed & !mask;
    if (stripped & sign_bit) != 0 {
        Ok(stripped | mask)
    } else {
        Ok(stripped)
    }
}

/// `PSTATE.BTYPE` values on indirect branch entry.
#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum BtypeState {
    /// No branch-target check pending (`00`).
    None = 0,
    /// Indirect branch accepting `BTI c` or `BTI jc` (`01`, `BR x16`/`x17`).
    Jc = 1,
    /// Indirect call (`BLR`, `10`), accepting `BTI c` or `BTI jc`.
    C = 2,
    /// Indirect jump (`BR`, `11`), accepting `BTI j` or `BTI jc`.
    J = 3,
}

/// Target instruction landing pad kind under ARMv8.5-BTI.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum LandingPad {
    /// Ordinary instruction (not a BTI landing pad).
    None,
    /// `BTI c` (valid for calls and `x16`/`x17` indirect branches).
    BtiC,
    /// `BTI j` (valid for indirect jumps).
    BtiJ,
    /// `BTI jc` (valid for both calls and jumps).
    BtiJc,
}

/// Verifies an indirect branch `btype` against the destination instruction `pad`.
pub const fn check_bti(btype: BtypeState, pad: LandingPad) -> Result<(), ModelError> {
    let ok = matches!(
        (btype, pad),
        (BtypeState::None, _)
            | (BtypeState::C, LandingPad::BtiC | LandingPad::BtiJc)
            | (BtypeState::J, LandingPad::BtiJ | LandingPad::BtiJc)
            | (
                BtypeState::Jc,
                LandingPad::BtiC | LandingPad::BtiJ | LandingPad::BtiJc
            )
    );
    if ok {
        Ok(())
    } else {
        Err(ModelError::BtiFault)
    }
}

/// Verifies an ARMv8.5-MTE 4-bit pointer tag against an allocation granule tag.
pub const fn check_mte_access(ptr_tag: u8, mem_tag: u8, tco: bool) -> Result<(), ModelError> {
    if ptr_tag > MTE_MAX_TAG || mem_tag > MTE_MAX_TAG {
        return Err(ModelError::InvalidConfig);
    }
    if tco || ptr_tag == mem_tag {
        Ok(())
    } else {
        Err(ModelError::MteTagFault)
    }
}
