//! Clean-room 128-bit SASS control-word and core opcode decoder covering
//! `sm_75` (Turing), `sm_80` (Ampere), `sm_89` (Ada RTX 4090), and `sm_90`
//! (Hopper).

/// Size of a single SASS instruction encoding on `sm_75+` in bytes.
pub const SASS_INSN_BYTES: usize = 16;

/// Opcode mask in the low 12 bits of the instruction word.
pub const SASS_OPCODE_MASK: u64 = 0x0fff;

/// Clean-room opcode values for core instruction lifting.
pub const OP_MOV: u16 = 0x0202;
/// Clean-room opcode encoding for `IADD3`.
pub const OP_IADD3: u16 = 0x0210;
/// Clean-room opcode encoding for `FFMA`.
pub const OP_FFMA: u16 = 0x0223;
/// Clean-room opcode encoding for `LDG`.
pub const OP_LDG: u16 = 0x0381;
/// Clean-room opcode encoding for `STG`.
pub const OP_STG: u16 = 0x0386;
/// Clean-room opcode encoding for `S2R`.
pub const OP_S2R: u16 = 0x0919;
/// Clean-room opcode encoding for `EXIT`.
pub const OP_EXIT: u16 = 0x094d;

/// Supported modern NVIDIA SM architectures (`128-bit` instruction words).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u16)]
pub enum SmArch {
    /// Turing (`sm_75`).
    Sm75 = 75,
    /// Ampere (`sm_80`).
    Sm80 = 80,
    /// Ada Lovelace (`sm_89`, RTX 4090).
    Sm89 = 89,
    /// Hopper (`sm_90`).
    Sm90 = 90,
}

impl SmArch {
    /// Maps an ELF numeric SM version to [`SmArch`].
    pub const fn from_sm(sm: u32) -> Option<Self> {
        match sm {
            75 => Some(Self::Sm75),
            80 => Some(Self::Sm80),
            89 => Some(Self::Sm89),
            90 => Some(Self::Sm90),
            _ => None,
        }
    }
}

/// Decoded SASS scheduling control metadata extracted from the upper 64 bits.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SassControlWord {
    /// Stall cycle count (`0..=15`).
    pub stall: u8,
    /// Yield hint flag (`true` yields warp slot).
    pub yield_flag: bool,
    /// Write scoreboard barrier index (`0..=7`).
    pub write_barrier: u8,
    /// Read scoreboard barrier index (`0..=7`).
    pub read_barrier: u8,
    /// Wait scoreboard barrier bitmask (`0..=63`).
    pub wait_barrier_mask: u8,
    /// Operand reuse bitmask (`0..=15`).
    pub reuse_mask: u8,
}

/// Decoded predicate guard on a SASS instruction.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SassPredicate {
    /// Predicate register index (`0..=7`, where `7` is unconditional `PT`).
    pub reg: u8,
    /// `true` if the predicate is negated (`!P0`).
    pub negated: bool,
}

/// Special register identifiers decoded from `S2R`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum SpecialReg {
    /// `SR_TID.X`.
    TidX = 0x21,
    /// `SR_TID.Y`.
    TidY = 0x22,
    /// `SR_TID.Z`.
    TidZ = 0x23,
    /// `SR_CTAID.X`.
    CtaIdX = 0x25,
    /// `SR_CTAID.Y`.
    CtaIdY = 0x26,
    /// `SR_CTAID.Z`.
    CtaIdZ = 0x27,
    /// `SR_NTID.X`.
    NtIdX = 0x00,
    /// Unrecognized special register ID.
    Unknown(u8),
}

impl SpecialReg {
    /// Decodes a raw 8-bit special register identifier.
    pub const fn from_raw(raw: u8) -> Self {
        match raw {
            0x21 => Self::TidX,
            0x22 => Self::TidY,
            0x23 => Self::TidZ,
            0x25 => Self::CtaIdX,
            0x26 => Self::CtaIdY,
            0x27 => Self::CtaIdZ,
            0x00 => Self::NtIdX,
            other => Self::Unknown(other),
        }
    }
}

/// Clean-room decoded SASS core instruction IR.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SassOpcode {
    /// `MOV dst, src`.
    Mov {
        /// Destination GPR index.
        dst: u8,
        /// Source GPR index.
        src: u8,
    },
    /// `IADD3 dst, src0, src1, src2`.
    IAdd3 {
        /// Destination GPR index.
        dst: u8,
        /// First source GPR index.
        src0: u8,
        /// Second source GPR index.
        src1: u8,
        /// Third source GPR index.
        src2: u8,
    },
    /// `FFMA dst, src0, src1, src2`.
    FFma {
        /// Destination GPR index.
        dst: u8,
        /// Multiplicand GPR index.
        src0: u8,
        /// Multiplier GPR index.
        src1: u8,
        /// Accumulator addend GPR index.
        src2: u8,
    },
    /// `LDG dst, [addr], width`.
    Ldg {
        /// Destination GPR index.
        dst: u8,
        /// Base address GPR index.
        addr: u8,
        /// Access width in bytes (`4`, `8`, or `16`).
        width_bytes: u8,
    },
    /// `STG [addr], src, width`.
    Stg {
        /// Base address GPR index.
        addr: u8,
        /// Source value GPR index.
        src: u8,
        /// Access width in bytes (`4`, `8`, or `16`).
        width_bytes: u8,
    },
    /// `S2R dst, sr`.
    S2r {
        /// Destination GPR index.
        dst: u8,
        /// Special register source.
        sr: SpecialReg,
    },
    /// `EXIT`.
    Exit,
}

/// Complete decoded 128-bit SASS instruction.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SassInsn {
    /// Target architecture used to decode the word.
    pub arch: SmArch,
    /// Scheduling control word extracted from `hi`.
    pub control: SassControlWord,
    /// Predicate guard extracted from `lo`.
    pub predicate: SassPredicate,
    /// Decoded core opcode and register operands.
    pub op: SassOpcode,
}

/// Fail-closed decoder error reporting unsupported opcodes explicitly.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SassError {
    /// Input slice is shorter than 16 bytes or not 16-byte aligned.
    InvalidLength,
    /// Opcode is outside the lifted prototype subset.
    UnsupportedSassOpcode {
        /// SM architecture being decoded.
        arch: SmArch,
        /// Raw 12-bit opcode value.
        opcode_raw: u16,
        /// Byte offset inside the `.text` section.
        offset: usize,
    },
}

/// Extracts scheduling control fields from the upper 64 bits of a SASS word.
#[inline]
pub const fn decode_control_word(hi: u64) -> SassControlWord {
    SassControlWord {
        stall: ((hi >> 41) & 0x0f) as u8,
        yield_flag: ((hi >> 45) & 0x01) != 0,
        write_barrier: ((hi >> 46) & 0x07) as u8,
        read_barrier: ((hi >> 49) & 0x07) as u8,
        wait_barrier_mask: ((hi >> 52) & 0x3f) as u8,
        reuse_mask: ((hi >> 58) & 0x0f) as u8,
    }
}

/// Encodes a clean-room 128-bit SASS instruction word (used in tests and round-trips).
#[inline]
pub const fn encode_sass_word(
    op: SassOpcode,
    predicate: SassPredicate,
    control: SassControlWord,
) -> (u64, u64) {
    let pred_bits = (((predicate.reg & 0x07) as u64) << 12) | ((predicate.negated as u64) << 15);
    let lo = match op {
        SassOpcode::Mov { dst, src } => {
            (OP_MOV as u64) | pred_bits | ((dst as u64) << 16) | ((src as u64) << 24)
        }
        SassOpcode::IAdd3 {
            dst,
            src0,
            src1,
            src2,
        } => {
            (OP_IADD3 as u64)
                | pred_bits
                | ((dst as u64) << 16)
                | ((src0 as u64) << 24)
                | ((src1 as u64) << 32)
                | ((src2 as u64) << 40)
        }
        SassOpcode::FFma {
            dst,
            src0,
            src1,
            src2,
        } => {
            (OP_FFMA as u64)
                | pred_bits
                | ((dst as u64) << 16)
                | ((src0 as u64) << 24)
                | ((src1 as u64) << 32)
                | ((src2 as u64) << 40)
        }
        SassOpcode::Ldg {
            dst,
            addr,
            width_bytes,
        } => {
            (OP_LDG as u64)
                | pred_bits
                | ((dst as u64) << 16)
                | ((addr as u64) << 24)
                | ((width_bytes as u64) << 32)
        }
        SassOpcode::Stg {
            addr,
            src,
            width_bytes,
        } => {
            (OP_STG as u64)
                | pred_bits
                | ((addr as u64) << 16)
                | ((src as u64) << 24)
                | ((width_bytes as u64) << 32)
        }
        SassOpcode::S2r { dst, sr } => {
            let sr_raw = match sr {
                SpecialReg::TidX => 0x21u8,
                SpecialReg::TidY => 0x22u8,
                SpecialReg::TidZ => 0x23u8,
                SpecialReg::CtaIdX => 0x25u8,
                SpecialReg::CtaIdY => 0x26u8,
                SpecialReg::CtaIdZ => 0x27u8,
                SpecialReg::NtIdX => 0x00u8,
                SpecialReg::Unknown(v) => v,
            };
            (OP_S2R as u64) | pred_bits | ((dst as u64) << 16) | ((sr_raw as u64) << 24)
        }
        SassOpcode::Exit => (OP_EXIT as u64) | pred_bits,
    };
    let hi = (((control.stall & 0x0f) as u64) << 41)
        | ((control.yield_flag as u64) << 45)
        | (((control.write_barrier & 0x07) as u64) << 46)
        | (((control.read_barrier & 0x07) as u64) << 49)
        | (((control.wait_barrier_mask & 0x3f) as u64) << 52)
        | (((control.reuse_mask & 0x0f) as u64) << 58);
    (lo, hi)
}

/// Decodes a single 128-bit little-endian SASS instruction word.
pub fn decode_sass_insn(arch: SmArch, bytes: &[u8], offset: usize) -> Result<SassInsn, SassError> {
    let end = offset
        .checked_add(SASS_INSN_BYTES)
        .ok_or(SassError::InvalidLength)?;
    let word = bytes.get(offset..end).ok_or(SassError::InvalidLength)?;
    let lo = u64::from_le_bytes([
        word[0], word[1], word[2], word[3], word[4], word[5], word[6], word[7],
    ]);
    let hi = u64::from_le_bytes([
        word[8], word[9], word[10], word[11], word[12], word[13], word[14], word[15],
    ]);
    let opcode_raw = (lo & SASS_OPCODE_MASK) as u16;
    let predicate = SassPredicate {
        reg: ((lo >> 12) & 0x07) as u8,
        negated: ((lo >> 15) & 0x01) != 0,
    };
    let r16 = ((lo >> 16) & 0xff) as u8;
    let r24 = ((lo >> 24) & 0xff) as u8;
    let r32 = ((lo >> 32) & 0xff) as u8;
    let r40 = ((lo >> 40) & 0xff) as u8;

    let op = match opcode_raw {
        OP_MOV => SassOpcode::Mov { dst: r16, src: r24 },
        OP_IADD3 => SassOpcode::IAdd3 {
            dst: r16,
            src0: r24,
            src1: r32,
            src2: r40,
        },
        OP_FFMA => SassOpcode::FFma {
            dst: r16,
            src0: r24,
            src1: r32,
            src2: r40,
        },
        OP_LDG => SassOpcode::Ldg {
            dst: r16,
            addr: r24,
            width_bytes: r32,
        },
        OP_STG => SassOpcode::Stg {
            addr: r16,
            src: r24,
            width_bytes: r32,
        },
        OP_S2R => SassOpcode::S2r {
            dst: r16,
            sr: SpecialReg::from_raw(r24),
        },
        OP_EXIT => SassOpcode::Exit,
        _ => {
            return Err(SassError::UnsupportedSassOpcode {
                arch,
                opcode_raw,
                offset,
            });
        }
    };

    Ok(SassInsn {
        arch,
        control: decode_control_word(hi),
        predicate,
        op,
    })
}

/// Decodes a 16-byte-aligned `.text` slice into `out`.
pub fn decode_sass_stream(
    arch: SmArch,
    text: &[u8],
    out: &mut [SassInsn],
) -> Result<usize, SassError> {
    if !text.len().is_multiple_of(SASS_INSN_BYTES) {
        return Err(SassError::InvalidLength);
    }
    let count = text.len() / SASS_INSN_BYTES;
    if count > out.len() {
        return Err(SassError::InvalidLength);
    }
    for (i, slot) in out.iter_mut().enumerate().take(count) {
        *slot = decode_sass_insn(arch, text, i * SASS_INSN_BYTES)?;
    }
    Ok(count)
}
