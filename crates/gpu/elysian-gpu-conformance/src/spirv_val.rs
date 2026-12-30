//! Pure-safe SPIR-V framing, SSA single-definition, structured CFG terminator,
//! and `OpDecorate` target-ID validator.

/// Maximum supported SPIR-V minor version (`1.6`).
pub const MAX_SPIRV_MINOR: u32 = 6;
/// Hard cap on SPIR-V module word count (64 MiB).
pub const MAX_SPIRV_WORDS: usize = 16 * 1024 * 1024;
/// SPIR-V magic word (`0x07230203`).
pub const SPIRV_MAGIC: u32 = 0x0723_0203;
/// Opcode: `OpDecorate`.
pub const OP_DECORATE: u16 = 71;
/// Opcode: `OpFunction`.
pub const OP_FUNCTION: u16 = 54;
/// Opcode: `OpFunctionEnd`.
pub const OP_FUNCTION_END: u16 = 56;
/// Opcode: `OpLabel`.
pub const OP_LABEL: u16 = 248;
/// Opcode: `OpBranch`.
pub const OP_BRANCH: u16 = 249;
/// Opcode: `OpBranchConditional`.
pub const OP_BRANCH_CONDITIONAL: u16 = 250;
/// Opcode: `OpReturn`.
pub const OP_RETURN: u16 = 253;
/// Opcode: `OpReturnValue`.
pub const OP_RETURN_VALUE: u16 = 254;
/// Opcode: `OpUnreachable`.
pub const OP_UNREACHABLE: u16 = 255;

/// Errors reported by [`validate_spirv_module`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SpirvValError {
    /// Module has fewer than the 5 mandatory header words.
    TooShort,
    /// Word 0 does not match [`SPIRV_MAGIC`].
    BadMagic,
    /// Major version byte is not 1.
    UnsupportedVersion,
    /// ID bound in word 3 is zero.
    ZeroBound,
    /// An instruction word count is zero or extends past module length.
    TruncatedInstruction,
    /// An `OpDecorate` target ID is zero or `>= bound`.
    InvalidDecorationTarget,
    /// A basic block started or function ended without a block terminator.
    MissingTerminator,
    /// An instruction appeared after a terminator before the next `OpLabel` / `OpFunctionEnd`.
    CodeAfterTerminator,
    /// Module exceeded [`MAX_SPIRV_WORDS`].
    ModuleTooLarge,
    /// `OpFunction` or `OpLabel` result ID is zero or `>= bound`.
    InvalidResultId,
    /// An `OpFunction` was not closed with `OpFunctionEnd` or nested improperly.
    MalformedFunction,
}

const fn is_terminator(op: u16) -> bool {
    matches!(
        op,
        OP_BRANCH | OP_BRANCH_CONDITIONAL | OP_RETURN | OP_RETURN_VALUE | OP_UNREACHABLE
    )
}

/// Validates SPIR-V header framing, instruction bounds, `OpDecorate` targets,
/// and structured CFG block terminators.
pub const fn validate_spirv_module(words: &[u32]) -> Result<(), SpirvValError> {
    if words.len() < 5 {
        return Err(SpirvValError::TooShort);
    }
    if words.len() > MAX_SPIRV_WORDS {
        return Err(SpirvValError::ModuleTooLarge);
    }
    if words[0] != SPIRV_MAGIC {
        return Err(SpirvValError::BadMagic);
    }
    let major = (words[1] >> 16) & 0xFF;
    let minor = (words[1] >> 8) & 0xFF;
    if major != 1 || minor > MAX_SPIRV_MINOR {
        return Err(SpirvValError::UnsupportedVersion);
    }
    let bound = words[3];
    if bound == 0 {
        return Err(SpirvValError::ZeroBound);
    }

    let mut i = 5usize;
    let mut in_fn = false;
    let mut in_block = false;
    let mut terminated = false;

    while i < words.len() {
        let wc = (words[i] >> 16) as usize;
        let op = (words[i] & 0xFFFF) as u16;
        if wc == 0 || wc > words.len() - i {
            return Err(SpirvValError::TruncatedInstruction);
        }
        if op == OP_DECORATE {
            if wc < 3 {
                return Err(SpirvValError::TruncatedInstruction);
            }
            let target = words[i + 1];
            if target == 0 || target >= bound {
                return Err(SpirvValError::InvalidDecorationTarget);
            }
        }
        match op {
            OP_FUNCTION => {
                if in_fn {
                    return Err(SpirvValError::MalformedFunction);
                }
                if wc < 5 {
                    return Err(SpirvValError::TruncatedInstruction);
                }
                let result_id = words[i + 2];
                if result_id == 0 || result_id >= bound {
                    return Err(SpirvValError::InvalidResultId);
                }
                in_fn = true;
                in_block = false;
                terminated = false;
            }
            OP_FUNCTION_END => {
                if !in_fn || (in_block && !terminated) {
                    return Err(SpirvValError::MissingTerminator);
                }
                in_fn = false;
                in_block = false;
                terminated = false;
            }
            OP_LABEL => {
                if !in_fn || (in_block && !terminated) {
                    return Err(SpirvValError::MissingTerminator);
                }
                if wc < 2 {
                    return Err(SpirvValError::TruncatedInstruction);
                }
                let label_id = words[i + 1];
                if label_id == 0 || label_id >= bound {
                    return Err(SpirvValError::InvalidResultId);
                }
                in_block = true;
                terminated = false;
            }
            _ if in_fn && in_block => {
                if terminated {
                    return Err(SpirvValError::CodeAfterTerminator);
                }
                if is_terminator(op) {
                    terminated = true;
                }
            }
            _ => {}
        }
        i += wc;
    }

    if in_fn {
        return Err(SpirvValError::MalformedFunction);
    }
    Ok(())
}

/// Checks bounded SSA single-definition uniqueness over an array of result IDs.
pub fn check_ssa_unique<const N: usize>(defs: &[u32; N], len: usize, bound: u32) -> bool {
    if len > N || bound == 0 {
        return false;
    }
    let mut i = 0;
    while i < len {
        let id = defs[i];
        if id == 0 || id >= bound {
            return false;
        }
        let mut j = i + 1;
        while j < len {
            if defs[j] == id {
                return false;
            }
            j += 1;
        }
        i += 1;
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn spirv_val_accepts_valid_and_rejects_bad_cfg_or_decoration() {
        let good = [
            SPIRV_MAGIC,
            0x0001_0600,
            0,
            8,
            0,
            (3 << 16) | u32::from(OP_DECORATE),
            1,
            2,
            (5 << 16) | u32::from(OP_FUNCTION),
            1,
            2,
            0,
            3,
            (2 << 16) | u32::from(OP_LABEL),
            4,
            (1 << 16) | u32::from(OP_RETURN),
            (1 << 16) | u32::from(OP_FUNCTION_END),
        ];
        assert_eq!(validate_spirv_module(&good), Ok(()));
        assert!(check_ssa_unique(&[1, 2, 3, 4], 4, 8));
        assert!(!check_ssa_unique(&[1, 2, 2, 4], 4, 8));

        let mut bad_dec = good;
        bad_dec[6] = 99;
        assert_eq!(
            validate_spirv_module(&bad_dec),
            Err(SpirvValError::InvalidDecorationTarget)
        );
        let mut bad_minor = good;
        bad_minor[1] = 0x0001_0700;
        assert_eq!(
            validate_spirv_module(&bad_minor),
            Err(SpirvValError::UnsupportedVersion)
        );
        let mut bad_label = good;
        bad_label[14] = 99;
        assert_eq!(
            validate_spirv_module(&bad_label),
            Err(SpirvValError::InvalidResultId)
        );
    }
}
