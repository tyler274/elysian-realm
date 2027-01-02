//! RV64 `M` (multiply/divide), `A` (atomic), `F` (single-precision FP), and
//! `D` (double-precision FP) architectural helpers (`DAB-3500`, M51).

use crate::error::ModelError;
use crate::isa::{RV64_NUM_GPRS, Rv64Reg};

/// RV64 `OP` major opcode (`M` extension uses `funct7 == 0x01`).
pub const OPCODE_OP: u32 = 0x33;
/// RV64 `OP-32` major opcode (`M` `*W` ops use `funct7 == 0x01`).
pub const OPCODE_OP_32: u32 = 0x3b;
/// RV64 `AMO` major opcode (`A` extension).
pub const OPCODE_AMO: u32 = 0x2f;
/// RV64 `OP-FP` major opcode (`F`/`D` extensions).
pub const OPCODE_OP_FP: u32 = 0x53;

/// `funct7` selector for the RV64 `M` extension.
pub const FUNCT7_MULDIV: u32 = 0x01;
/// Upper 32-bit NaN-boxing mask required for `F` values inside 64-bit `f` regs.
pub const NAN_BOX_F32_MASK: u64 = 0xffff_ffff_0000_0000;
/// Canonical quiet NaN bit pattern for IEEE-754 binary32 (`F`).
pub const CANONICAL_QNAN_F32: u32 = 0x7fc0_0000;
/// Canonical quiet NaN bit pattern for IEEE-754 binary64 (`D`).
pub const CANONICAL_QNAN_F64: u64 = 0x7ff8_0000_0000_0000;

/// Extension classification for RV64 `M`/`A`/`F`/`D` instructions.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MafdClass {
    /// RV64M integer multiply/divide/remainder.
    Rv64M,
    /// RV64A atomic memory operation (`LR`/`SC`/`AMO*`).
    Rv64A,
    /// RV64F single-precision floating-point (`fmt == 0`).
    Rv64F,
    /// RV64D double-precision floating-point (`fmt == 1`).
    Rv64D,
    /// Instruction outside `M`/`A`/`F`/`D`.
    Other,
}

/// Classifies a 32-bit instruction word across `M`, `A`, `F`, and `D`.
#[must_use]
pub const fn classify_mafd_insn(insn: u32) -> MafdClass {
    let opcode = insn & 0x7f;
    let funct7 = (insn >> 25) & 0x7f;
    let fmt = (insn >> 25) & 0x3;
    match opcode {
        OPCODE_OP | OPCODE_OP_32 if funct7 == FUNCT7_MULDIV => MafdClass::Rv64M,
        OPCODE_AMO => MafdClass::Rv64A,
        OPCODE_OP_FP if fmt == 0 => MafdClass::Rv64F,
        OPCODE_OP_FP if fmt == 1 => MafdClass::Rv64D,
        _ => MafdClass::Other,
    }
}

/// RV64M operation kind (`funct3` encoding).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MulDivOp {
    /// `MUL` (`funct3 = 0`).
    Mul,
    /// `MULH` (`funct3 = 1`).
    Mulh,
    /// `MULHSU` (`funct3 = 2`).
    Mulhsu,
    /// `MULHU` (`funct3 = 3`).
    Mulhu,
    /// `DIV` (`funct3 = 4`).
    Div,
    /// `DIVU` (`funct3 = 5`).
    Divu,
    /// `REM` (`funct3 = 6`).
    Rem,
    /// `REMU` (`funct3 = 7`).
    Remu,
}

/// Executes an RV64M operation with exact RISC-V division/overflow semantics.
#[must_use]
pub const fn exec_rv64m(op: MulDivOp, lhs: u64, rhs: u64) -> u64 {
    match op {
        MulDivOp::Mul => lhs.wrapping_mul(rhs),
        MulDivOp::Mulh => (((lhs as i64) as i128).wrapping_mul((rhs as i64) as i128) >> 64) as u64,
        MulDivOp::Mulhsu => {
            (((lhs as i64) as i128).wrapping_mul((rhs as u128) as i128) >> 64) as u64
        }
        MulDivOp::Mulhu => ((lhs as u128).wrapping_mul(rhs as u128) >> 64) as u64,
        MulDivOp::Div => {
            if rhs == 0 {
                u64::MAX
            } else if (lhs as i64) == i64::MIN && (rhs as i64) == -1 {
                i64::MIN as u64
            } else {
                ((lhs as i64) / (rhs as i64)) as u64
            }
        }
        MulDivOp::Divu => {
            if rhs == 0 {
                u64::MAX
            } else {
                lhs / rhs
            }
        }
        MulDivOp::Rem => {
            if rhs == 0 {
                lhs
            } else if (lhs as i64) == i64::MIN && (rhs as i64) == -1 {
                0
            } else {
                ((lhs as i64) % (rhs as i64)) as u64
            }
        }
        MulDivOp::Remu => {
            if rhs == 0 {
                lhs
            } else {
                lhs % rhs
            }
        }
    }
}

/// Encodes an RV64M R-type instruction (`mul`/`mulh*`/`div*`/`rem*`).
#[must_use]
pub const fn encode_rv64m(op: MulDivOp, rd: Rv64Reg, rs1: Rv64Reg, rs2: Rv64Reg) -> u32 {
    let funct3 = op as u32;
    (FUNCT7_MULDIV << 25)
        | ((rs2.index() as u32) << 20)
        | ((rs1.index() as u32) << 15)
        | (funct3 << 12)
        | ((rd.index() as u32) << 7)
        | OPCODE_OP
}

/// RV64M 32-bit word operation kind (`OP-32`, `funct7 == 0x01`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MulDivWOp {
    /// `MULW` (`funct3 = 0`).
    Mulw = 0,
    /// `DIVW` (`funct3 = 4`).
    Divw = 4,
    /// `DIVUW` (`funct3 = 5`).
    Divuw = 5,
    /// `REMW` (`funct3 = 6`).
    Remw = 6,
    /// `REMUW` (`funct3 = 7`).
    Remuw = 7,
}

/// Decoded RV64M instruction across both `OP` (64-bit) and `OP-32` (`*W`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DecodedRv64M {
    /// 64-bit `OP` multiply/divide/remainder instruction.
    Wide {
        /// Operation kind.
        op: MulDivOp,
        /// Destination register.
        rd: Rv64Reg,
        /// First source register.
        rs1: Rv64Reg,
        /// Second source register.
        rs2: Rv64Reg,
    },
    /// 32-bit `OP-32` sign-extending `*W` instruction.
    Word {
        /// Operation kind.
        op: MulDivWOp,
        /// Destination register.
        rd: Rv64Reg,
        /// First source register.
        rs1: Rv64Reg,
        /// Second source register.
        rs2: Rv64Reg,
    },
}

#[inline]
const fn sext32(v: u32) -> u64 {
    (v as i32) as i64 as u64
}

/// Executes an RV64M `*W` operation with exact RISC-V sign-extension and
/// divide-by-zero / signed-overflow semantics.
#[must_use]
pub const fn exec_rv64m_w(op: MulDivWOp, lhs: u64, rhs: u64) -> u64 {
    match op {
        MulDivWOp::Mulw => sext32((lhs as u32).wrapping_mul(rhs as u32)),
        MulDivWOp::Divw => {
            let a = lhs as i32;
            let b = rhs as i32;
            if b == 0 {
                u64::MAX
            } else if a == i32::MIN && b == -1 {
                sext32(i32::MIN as u32)
            } else {
                (a / b) as i64 as u64
            }
        }
        MulDivWOp::Divuw => {
            let a = lhs as u32;
            let b = rhs as u32;
            if b == 0 { u64::MAX } else { sext32(a / b) }
        }
        MulDivWOp::Remw => {
            let a = lhs as i32;
            let b = rhs as i32;
            if b == 0 {
                a as i64 as u64
            } else if a == i32::MIN && b == -1 {
                0
            } else {
                (a % b) as i64 as u64
            }
        }
        MulDivWOp::Remuw => {
            let a = lhs as u32;
            let b = rhs as u32;
            if b == 0 { sext32(a) } else { sext32(a % b) }
        }
    }
}

/// Encodes an RV64M `OP-32` (`*W`) instruction.
#[must_use]
pub const fn encode_rv64m_w(op: MulDivWOp, rd: Rv64Reg, rs1: Rv64Reg, rs2: Rv64Reg) -> u32 {
    let funct3 = op as u32;
    (FUNCT7_MULDIV << 25)
        | ((rs2.index() as u32) << 20)
        | ((rs1.index() as u32) << 15)
        | (funct3 << 12)
        | ((rd.index() as u32) << 7)
        | OPCODE_OP_32
}

/// Decodes a 32-bit RV64M instruction (`OP` or `OP-32` with `funct7 == 0x01`).
pub const fn decode_rv64m(insn: u32) -> Result<DecodedRv64M, ModelError> {
    let opcode = insn & 0x7f;
    let funct7 = (insn >> 25) & 0x7f;
    if funct7 != FUNCT7_MULDIV {
        return Err(ModelError::InvalidEncoding);
    }
    let funct3 = (insn >> 12) & 0x7;
    let rd = match Rv64Reg::new(((insn >> 7) & 0x1f) as u8) {
        Ok(r) => r,
        Err(err) => return Err(err),
    };
    let rs1 = match Rv64Reg::new(((insn >> 15) & 0x1f) as u8) {
        Ok(r) => r,
        Err(err) => return Err(err),
    };
    let rs2 = match Rv64Reg::new(((insn >> 20) & 0x1f) as u8) {
        Ok(r) => r,
        Err(err) => return Err(err),
    };
    match opcode {
        OPCODE_OP => {
            let op = match funct3 {
                0 => MulDivOp::Mul,
                1 => MulDivOp::Mulh,
                2 => MulDivOp::Mulhsu,
                3 => MulDivOp::Mulhu,
                4 => MulDivOp::Div,
                5 => MulDivOp::Divu,
                6 => MulDivOp::Rem,
                7 => MulDivOp::Remu,
                _ => return Err(ModelError::InvalidEncoding),
            };
            Ok(DecodedRv64M::Wide { op, rd, rs1, rs2 })
        }
        OPCODE_OP_32 => {
            let op = match funct3 {
                0 => MulDivWOp::Mulw,
                4 => MulDivWOp::Divw,
                5 => MulDivWOp::Divuw,
                6 => MulDivWOp::Remw,
                7 => MulDivWOp::Remuw,
                _ => return Err(ModelError::InvalidEncoding),
            };
            Ok(DecodedRv64M::Word { op, rd, rs1, rs2 })
        }
        _ => Err(ModelError::InvalidEncoding),
    }
}

/// RV64A operation kind (`funct5` field).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AmoOp {
    /// Load-reserved (`LR`).
    Lr,
    /// Store-conditional (`SC`).
    Sc,
    /// Atomic swap (`AMOSWAP`).
    Swap,
    /// Atomic add (`AMOADD`).
    Add,
    /// Atomic xor (`AMOXOR`).
    Xor,
    /// Atomic and (`AMOAND`).
    And,
    /// Atomic or (`AMOOR`).
    Or,
    /// Signed atomic minimum (`AMOMIN`).
    Min,
    /// Signed atomic maximum (`AMOMAX`).
    Max,
    /// Unsigned atomic minimum (`AMOMINU`).
    Minu,
    /// Unsigned atomic maximum (`AMOMAXU`).
    Maxu,
}

/// RV64A access width (`4` bytes for `.w`, `8` bytes for `.d`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AmoWidth {
    /// 32-bit atomic word (`.w`).
    Word = 4,
    /// 64-bit atomic doubleword (`.d`).
    Double = 8,
}

/// Validates natural alignment for an RV64A access address.
pub const fn validate_amo_align(addr: u64, width: AmoWidth) -> Result<(), ModelError> {
    let mask = (width as u64) - 1;
    if (addr & mask) != 0 {
        return Err(ModelError::InvalidAlignment);
    }
    Ok(())
}

/// Pure-safe `LR`/`SC` reservation tracker for a single hart.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ReservationSlot {
    active: Option<(u64, AmoWidth)>,
}

impl ReservationSlot {
    /// Creates an empty reservation slot.
    #[must_use]
    pub const fn new() -> Self {
        Self { active: None }
    }

    /// Registers a load-reserved `(addr, width)` pair after checking alignment.
    pub const fn load_reserve(&mut self, addr: u64, width: AmoWidth) -> Result<(), ModelError> {
        if let Err(err) = validate_amo_align(addr, width) {
            return Err(err);
        }
        self.active = Some((addr, width));
        Ok(())
    }

    /// Attempts a store-conditional, returning `0` on success or `1` on failure.
    /// Always clears the reservation per the RISC-V `A` specification.
    pub const fn store_conditional(
        &mut self,
        addr: u64,
        width: AmoWidth,
    ) -> Result<u64, ModelError> {
        if let Err(err) = validate_amo_align(addr, width) {
            return Err(err);
        }
        let ok = match self.active {
            Some((r_addr, r_width)) => r_addr == addr && (r_width as u8) == (width as u8),
            None => false,
        };
        self.active = None;
        Ok(if ok { 0 } else { 1 })
    }

    /// Clears any active reservation (e.g. trap, context switch, or snoop).
    pub const fn invalidate(&mut self) {
        self.active = None;
    }
}

/// Executes a read-modify-write RV64A `AMO*` operation (returns new memory value).
#[must_use]
pub const fn exec_amo_rmw(op: AmoOp, old: u64, src: u64) -> u64 {
    match op {
        AmoOp::Lr => old,
        AmoOp::Sc | AmoOp::Swap => src,
        AmoOp::Add => old.wrapping_add(src),
        AmoOp::Xor => old ^ src,
        AmoOp::And => old & src,
        AmoOp::Or => old | src,
        AmoOp::Min => {
            if (old as i64) < (src as i64) {
                old
            } else {
                src
            }
        }
        AmoOp::Max => {
            if (old as i64) > (src as i64) {
                old
            } else {
                src
            }
        }
        AmoOp::Minu => {
            if old < src {
                old
            } else {
                src
            }
        }
        AmoOp::Maxu => {
            if old > src {
                old
            } else {
                src
            }
        }
    }
}

/// Executes a 32-bit RV64A `AMO*.W` operation.
///
/// Returns `(new_memory_word, sign_extended_old_rd_value)` matching the
/// RISC-V `A` specification.
#[must_use]
pub const fn exec_amo_rmw_w(op: AmoOp, old: u32, src: u32) -> (u32, u64) {
    let new_word = match op {
        AmoOp::Lr => old,
        AmoOp::Sc | AmoOp::Swap => src,
        AmoOp::Add => old.wrapping_add(src),
        AmoOp::Xor => old ^ src,
        AmoOp::And => old & src,
        AmoOp::Or => old | src,
        AmoOp::Min => {
            if (old as i32) < (src as i32) {
                old
            } else {
                src
            }
        }
        AmoOp::Max => {
            if (old as i32) > (src as i32) {
                old
            } else {
                src
            }
        }
        AmoOp::Minu => {
            if old < src {
                old
            } else {
                src
            }
        }
        AmoOp::Maxu => {
            if old > src {
                old
            } else {
                src
            }
        }
    };
    (new_word, sext32(old))
}

/// Decoded RV64A atomic instruction (`LR`/`SC`/`AMO*`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DecodedRv64A {
    /// Atomic operation kind.
    pub op: AmoOp,
    /// Access width (`.w` or `.d`).
    pub width: AmoWidth,
    /// Acquire ordering bit (`aq`, bit 26).
    pub aq: bool,
    /// Release ordering bit (`rl`, bit 25).
    pub rl: bool,
    /// Destination register.
    pub rd: Rv64Reg,
    /// Base address source register.
    pub rs1: Rv64Reg,
    /// Source operand register (must be `x0` for `LR`).
    pub rs2: Rv64Reg,
}

const fn amo_funct5(op: AmoOp) -> u32 {
    match op {
        AmoOp::Add => 0x00,
        AmoOp::Swap => 0x01,
        AmoOp::Lr => 0x02,
        AmoOp::Sc => 0x03,
        AmoOp::Xor => 0x04,
        AmoOp::Or => 0x08,
        AmoOp::And => 0x0c,
        AmoOp::Min => 0x10,
        AmoOp::Max => 0x14,
        AmoOp::Minu => 0x18,
        AmoOp::Maxu => 0x1c,
    }
}

/// Encodes an RV64A instruction, rejecting `LR` with a non-zero `rs2`.
pub const fn encode_rv64a(decoded: DecodedRv64A) -> Result<u32, ModelError> {
    if matches!(decoded.op, AmoOp::Lr) && decoded.rs2.index() != 0 {
        return Err(ModelError::InvalidEncoding);
    }
    let funct3 = match decoded.width {
        AmoWidth::Word => 2u32,
        AmoWidth::Double => 3u32,
    };
    let aq = if decoded.aq { 1u32 } else { 0u32 };
    let rl = if decoded.rl { 1u32 } else { 0u32 };
    Ok((amo_funct5(decoded.op) << 27)
        | (aq << 26)
        | (rl << 25)
        | ((decoded.rs2.index() as u32) << 20)
        | ((decoded.rs1.index() as u32) << 15)
        | (funct3 << 12)
        | ((decoded.rd.index() as u32) << 7)
        | OPCODE_AMO)
}

/// Decodes a 32-bit RV64A atomic instruction (`OPCODE_AMO`).
pub const fn decode_rv64a(insn: u32) -> Result<DecodedRv64A, ModelError> {
    if (insn & 0x7f) != OPCODE_AMO {
        return Err(ModelError::InvalidEncoding);
    }
    let width = match (insn >> 12) & 0x7 {
        2 => AmoWidth::Word,
        3 => AmoWidth::Double,
        _ => return Err(ModelError::InvalidEncoding),
    };
    let op = match (insn >> 27) & 0x1f {
        0x00 => AmoOp::Add,
        0x01 => AmoOp::Swap,
        0x02 => AmoOp::Lr,
        0x03 => AmoOp::Sc,
        0x04 => AmoOp::Xor,
        0x08 => AmoOp::Or,
        0x0c => AmoOp::And,
        0x10 => AmoOp::Min,
        0x14 => AmoOp::Max,
        0x18 => AmoOp::Minu,
        0x1c => AmoOp::Maxu,
        _ => return Err(ModelError::InvalidEncoding),
    };
    let aq = ((insn >> 26) & 1) != 0;
    let rl = ((insn >> 25) & 1) != 0;
    let rd = match Rv64Reg::new(((insn >> 7) & 0x1f) as u8) {
        Ok(r) => r,
        Err(err) => return Err(err),
    };
    let rs1 = match Rv64Reg::new(((insn >> 15) & 0x1f) as u8) {
        Ok(r) => r,
        Err(err) => return Err(err),
    };
    let rs2 = match Rv64Reg::new(((insn >> 20) & 0x1f) as u8) {
        Ok(r) => r,
        Err(err) => return Err(err),
    };
    if matches!(op, AmoOp::Lr) && rs2.index() != 0 {
        return Err(ModelError::InvalidEncoding);
    }
    Ok(DecodedRv64A {
        op,
        width,
        aq,
        rl,
        rd,
        rs1,
        rs2,
    })
}

/// Returns `true` if `bits` encodes any IEEE-754 binary32 NaN (`sNaN` or `qNaN`).
#[must_use]
pub const fn is_nan_f32(bits: u32) -> bool {
    ((bits >> 23) & 0xff) == 0xff && (bits & 0x7f_ffff) != 0
}

/// Returns `true` if `bits` encodes any IEEE-754 binary64 NaN (`sNaN` or `qNaN`).
#[must_use]
pub const fn is_nan_f64(bits: u64) -> bool {
    ((bits >> 52) & 0x7ff) == 0x7ff && (bits & 0x000f_ffff_ffff_ffff) != 0
}

/// Canonicalizes any IEEE-754 binary32 NaN to [`CANONICAL_QNAN_F32`].
#[must_use]
pub const fn canonicalize_f32(bits: u32) -> u32 {
    if is_nan_f32(bits) {
        CANONICAL_QNAN_F32
    } else {
        bits
    }
}

/// Canonicalizes any IEEE-754 binary64 NaN to [`CANONICAL_QNAN_F64`].
#[must_use]
pub const fn canonicalize_f64(bits: u64) -> u64 {
    if is_nan_f64(bits) {
        CANONICAL_QNAN_F64
    } else {
        bits
    }
}

/// NaN-boxes a 32-bit `F` value into a 64-bit `f` register.
#[must_use]
pub const fn box_f32(bits: u32) -> u64 {
    NAN_BOX_F32_MASK | (bits as u64)
}

/// Unboxes a 32-bit `F` value, returning canonical quiet NaN if improperly boxed.
#[must_use]
pub const fn unbox_f32(raw: u64) -> u32 {
    if (raw & NAN_BOX_F32_MASK) == NAN_BOX_F32_MASK {
        raw as u32
    } else {
        CANONICAL_QNAN_F32
    }
}

/// Validates a 3-bit RISC-V `frm` rounding mode (`0..=4` or `7`; `5`/`6` reserved).
pub const fn validate_frm(frm: u8) -> Result<(), ModelError> {
    match frm {
        0..=4 | 7 => Ok(()),
        _ => Err(ModelError::InvalidEncoding),
    }
}

/// Computes the 10-bit RISC-V `FCLASS.S` mask for an IEEE-754 binary32 value.
#[must_use]
pub const fn fclass_s(bits: u32) -> u16 {
    let sign = (bits >> 31) != 0;
    let exp = (bits >> 23) & 0xff;
    let frac = bits & 0x7f_ffff;
    if exp == 0xff {
        if frac == 0 {
            if sign { 1 << 0 } else { 1 << 7 }
        } else if (frac & 0x40_0000) == 0 {
            1 << 8
        } else {
            1 << 9
        }
    } else if exp == 0 {
        if frac == 0 {
            if sign { 1 << 3 } else { 1 << 4 }
        } else if sign {
            1 << 2
        } else {
            1 << 5
        }
    } else if sign {
        1 << 1
    } else {
        1 << 6
    }
}

/// Computes the 10-bit RISC-V `FCLASS.D` mask for an IEEE-754 binary64 value.
#[must_use]
pub const fn fclass_d(bits: u64) -> u16 {
    let sign = (bits >> 63) != 0;
    let exp = (bits >> 52) & 0x7ff;
    let frac = bits & 0x000f_ffff_ffff_ffff;
    if exp == 0x7ff {
        if frac == 0 {
            if sign { 1 << 0 } else { 1 << 7 }
        } else if (frac & 0x0008_0000_0000_0000) == 0 {
            1 << 8
        } else {
            1 << 9
        }
    } else if exp == 0 {
        if frac == 0 {
            if sign { 1 << 3 } else { 1 << 4 }
        } else if sign {
            1 << 2
        } else {
            1 << 5
        }
    } else if sign {
        1 << 1
    } else {
        1 << 6
    }
}

/// Architectural floating-point register file and `fcsr` for RV64 `F`/`D`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FpuState {
    regs: [u64; RV64_NUM_GPRS],
    fcsr: u32,
}

impl Default for FpuState {
    fn default() -> Self {
        Self::new()
    }
}

impl FpuState {
    /// Creates a zeroed FP register file and `fcsr`.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            regs: [0u64; RV64_NUM_GPRS],
            fcsr: 0,
        }
    }

    /// Reads a NaN-unboxed single-precision (`F`) register.
    #[must_use]
    pub const fn read_f32(&self, reg: Rv64Reg) -> u32 {
        unbox_f32(self.regs[reg.index() as usize])
    }

    /// Writes a NaN-boxed single-precision (`F`) register.
    pub const fn write_f32(&mut self, reg: Rv64Reg, bits: u32) {
        self.regs[reg.index() as usize] = box_f32(bits);
    }

    /// Reads a double-precision (`D`) register.
    #[must_use]
    pub const fn read_f64(&self, reg: Rv64Reg) -> u64 {
        self.regs[reg.index() as usize]
    }

    /// Writes a double-precision (`D`) register.
    pub const fn write_f64(&mut self, reg: Rv64Reg, bits: u64) {
        self.regs[reg.index() as usize] = bits;
    }

    /// Returns the raw `fcsr` value.
    #[must_use]
    pub const fn fcsr(&self) -> u32 {
        self.fcsr
    }

    /// Sets the 3-bit rounding mode (`frm`) after validating against reserved encodings.
    pub const fn set_frm(&mut self, frm: u8) -> Result<(), ModelError> {
        if let Err(err) = validate_frm(frm) {
            return Err(err);
        }
        self.fcsr = (self.fcsr & !0xe0) | ((frm as u32) << 5);
        Ok(())
    }

    /// Returns the active 3-bit rounding mode (`frm`, bits `5..=7`).
    #[must_use]
    pub const fn frm(&self) -> u8 {
        ((self.fcsr >> 5) & 0x7) as u8
    }

    /// Returns the sticky exception flags (`fflags`, bits `0..=4`).
    #[must_use]
    pub const fn fflags(&self) -> u8 {
        (self.fcsr & 0x1f) as u8
    }

    /// Accumulates sticky exception flags (`fflags`, bits `0..=4`).
    pub const fn or_fflags(&mut self, flags: u8) {
        self.fcsr |= (flags as u32) & 0x1f;
    }

    /// Clears the sticky exception flags (`fflags`), preserving `frm`.
    pub const fn clear_fflags(&mut self) {
        self.fcsr &= !0x1f;
    }

    /// Resets `fcsr` (`frm` and `fflags`) to zero.
    pub const fn reset_fcsr(&mut self) {
        self.fcsr = 0;
    }
}
