//! Deterministic clean-room SASS IR to SPIR-V 1.5 word-stream lifter prototype.

use crate::sass::{SassInsn, SassOpcode, SmArch};

/// SPIR-V magic number.
pub const SPIRV_MAGIC: u32 = 0x0723_0203;

/// SPIR-V 1.5 version word (`1.5.0`).
pub const SPIRV_VERSION_1_5: u32 = 0x0001_0500;

/// Fixed word length of the SPIR-V module header.
pub const SPIRV_HEADER_WORDS: usize = 5;

/// Clean-room generator ID registered for Elysian SASS lifter prototype.
pub const ELYSIAN_SPIRV_GENERATOR_ID: u32 = 0x454c_5953;

/// SPIR-V opcode constants emitted by the prototype lifter.
const OP_CAPABILITY: u16 = 17;
const OP_MEMORY_MODEL: u16 = 14;
const OP_COPY_OBJECT: u16 = 83;
const OP_LOAD: u16 = 61;
const OP_STORE: u16 = 62;
const OP_IADD: u16 = 128;
const OP_FADD: u16 = 129;
const OP_FMUL: u16 = 133;
const OP_RETURN: u16 = 253;

/// Errors returned while lifting decoded SASS instructions to SPIR-V.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LiftError {
    /// Output SPIR-V word buffer is too small.
    BufferTooSmall,
    /// Instruction encountered an unsupported memory width or operand.
    UnsupportedOperand,
    /// Empty instruction slice cannot produce a valid lifted kernel body.
    EmptyStream,
}

#[inline]
fn encode_op(word_count: u16, opcode: u16) -> u32 {
    ((word_count as u32) << 16) | (opcode as u32)
}

#[inline]
fn push_word(out: &mut [u32], idx: &mut usize, word: u32) -> Result<(), LiftError> {
    if *idx >= out.len() {
        return Err(LiftError::BufferTooSmall);
    }
    out[*idx] = word;
    *idx += 1;
    Ok(())
}

/// Validates that `words` begins with a well-formed SPIR-V 1.5 header.
#[inline]
pub fn is_valid_spirv_header(words: &[u32]) -> bool {
    words.len() >= SPIRV_HEADER_WORDS
        && words[0] == SPIRV_MAGIC
        && words[1] == SPIRV_VERSION_1_5
        && words[3] >= 1
        && words[4] == 0
}

/// Deterministically lifts a slice of decoded [`SassInsn`] instructions into a
/// SPIR-V 1.5 word stream written into `out`, returning the word count written.
pub fn lift_sass_to_spirv(
    arch: SmArch,
    insns: &[SassInsn],
    out: &mut [u32],
) -> Result<usize, LiftError> {
    if insns.is_empty() {
        return Err(LiftError::EmptyStream);
    }
    if out.len() < SPIRV_HEADER_WORDS {
        return Err(LiftError::BufferTooSmall);
    }
    // Header placeholder; bound patched once IDs are allocated.
    let mut idx = SPIRV_HEADER_WORDS;
    let mut next_id = 1u32;

    // OpCapability Shader (1)
    push_word(out, &mut idx, encode_op(2, OP_CAPABILITY))?;
    push_word(out, &mut idx, 1)?;
    // OpMemoryModel Logical (0) GLSL450 (1)
    push_word(out, &mut idx, encode_op(3, OP_MEMORY_MODEL))?;
    push_word(out, &mut idx, 0)?;
    push_word(out, &mut idx, 1)?;

    // Encode target SM architecture in a deterministic ID reservation.
    let _arch_tag = arch as u32;
    let ty_word = next_id;
    next_id += 1;

    for insn in insns {
        match insn.op {
            SassOpcode::Mov { src, .. } => {
                let id = next_id;
                next_id += 1;
                push_word(out, &mut idx, encode_op(4, OP_COPY_OBJECT))?;
                push_word(out, &mut idx, ty_word)?;
                push_word(out, &mut idx, id)?;
                push_word(out, &mut idx, u32::from(src) + 1)?;
            }
            SassOpcode::IAdd3 {
                src0, src1, src2, ..
            } => {
                let tmp = next_id;
                next_id += 1;
                let dst = next_id;
                next_id += 1;
                push_word(out, &mut idx, encode_op(5, OP_IADD))?;
                push_word(out, &mut idx, ty_word)?;
                push_word(out, &mut idx, tmp)?;
                push_word(out, &mut idx, u32::from(src0) + 1)?;
                push_word(out, &mut idx, u32::from(src1) + 1)?;
                push_word(out, &mut idx, encode_op(5, OP_IADD))?;
                push_word(out, &mut idx, ty_word)?;
                push_word(out, &mut idx, dst)?;
                push_word(out, &mut idx, tmp)?;
                push_word(out, &mut idx, u32::from(src2) + 1)?;
            }
            SassOpcode::FFma {
                src0, src1, src2, ..
            } => {
                let prod = next_id;
                next_id += 1;
                let dst = next_id;
                next_id += 1;
                push_word(out, &mut idx, encode_op(5, OP_FMUL))?;
                push_word(out, &mut idx, ty_word)?;
                push_word(out, &mut idx, prod)?;
                push_word(out, &mut idx, u32::from(src0) + 1)?;
                push_word(out, &mut idx, u32::from(src1) + 1)?;
                push_word(out, &mut idx, encode_op(5, OP_FADD))?;
                push_word(out, &mut idx, ty_word)?;
                push_word(out, &mut idx, dst)?;
                push_word(out, &mut idx, prod)?;
                push_word(out, &mut idx, u32::from(src2) + 1)?;
            }
            SassOpcode::Ldg {
                addr, width_bytes, ..
            } => {
                if !matches!(width_bytes, 4 | 8 | 16) {
                    return Err(LiftError::UnsupportedOperand);
                }
                let id = next_id;
                next_id += 1;
                push_word(out, &mut idx, encode_op(4, OP_LOAD))?;
                push_word(out, &mut idx, ty_word)?;
                push_word(out, &mut idx, id)?;
                push_word(out, &mut idx, u32::from(addr) + 1)?;
            }
            SassOpcode::Stg {
                addr,
                src,
                width_bytes,
            } => {
                if !matches!(width_bytes, 4 | 8 | 16) {
                    return Err(LiftError::UnsupportedOperand);
                }
                push_word(out, &mut idx, encode_op(3, OP_STORE))?;
                push_word(out, &mut idx, u32::from(addr) + 1)?;
                push_word(out, &mut idx, u32::from(src) + 1)?;
            }
            SassOpcode::S2r { sr, .. } => {
                let id = next_id;
                next_id += 1;
                let sr_id = match sr {
                    crate::sass::SpecialReg::TidX => 0x21u32,
                    crate::sass::SpecialReg::TidY => 0x22u32,
                    crate::sass::SpecialReg::TidZ => 0x23u32,
                    crate::sass::SpecialReg::CtaIdX => 0x25u32,
                    crate::sass::SpecialReg::CtaIdY => 0x26u32,
                    crate::sass::SpecialReg::CtaIdZ => 0x27u32,
                    crate::sass::SpecialReg::NtIdX => 0x00u32,
                    crate::sass::SpecialReg::Unknown(v) => u32::from(v),
                };
                push_word(out, &mut idx, encode_op(4, OP_LOAD))?;
                push_word(out, &mut idx, ty_word)?;
                push_word(out, &mut idx, id)?;
                push_word(out, &mut idx, sr_id + 1)?;
            }
            SassOpcode::Exit => {
                push_word(out, &mut idx, encode_op(1, OP_RETURN))?;
            }
        }
    }

    out[0] = SPIRV_MAGIC;
    out[1] = SPIRV_VERSION_1_5;
    out[2] = ELYSIAN_SPIRV_GENERATOR_ID;
    out[3] = next_id;
    out[4] = 0;

    Ok(idx)
}
