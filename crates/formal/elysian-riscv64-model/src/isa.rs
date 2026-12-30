//! Executable RV64GC subset, 32-bit instruction encoders/classifiers,
//! architectural register state (`x0` hardwired to `0`), and bounded stepping.

use crate::error::ModelError;
use crate::trap::PrivilegeMode;

/// Number of RV64 general-purpose integer registers (`x0..x31`).
pub const RV64_NUM_GPRS: usize = 32;
/// Instruction alignment when the `C` (compressed) extension is enabled.
pub const INSN_ALIGN_C: u64 = 2;
/// Instruction alignment for standard 32-bit instructions without `C`.
pub const INSN_ALIGN_STD: u64 = 4;
/// LP64D ABI stack pointer alignment in bytes.
pub const SP_ALIGN_LP64: u64 = 16;
/// Maximum step count accepted by [`run_steps`] in a single invocation.
pub const MAX_EXEC_STEPS: usize = 65_536;

/// Canonical `addi x0, x0, 0` (`NOP`).
pub const INSN_NOP: u32 = 0x0000_0013;
/// Canonical `ecall`.
pub const INSN_ECALL: u32 = 0x0000_0073;
/// Canonical `ebreak`.
pub const INSN_EBREAK: u32 = 0x0010_0073;
/// Canonical `sret`.
pub const INSN_SRET: u32 = 0x1020_0073;
/// Canonical `mret`.
pub const INSN_MRET: u32 = 0x3020_0073;
/// Canonical `wfi`.
pub const INSN_WFI: u32 = 0x1050_0073;
/// Canonical `sfence.vma x0, x0`.
pub const INSN_SFENCE_VMA: u32 = 0x1200_0073;
/// Canonical `fence rw, rw`.
pub const INSN_FENCE_RW_RW: u32 = 0x0330_000f;

/// RV64 general-purpose register identifier (`x0..x31`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Rv64Reg(u8);

impl Rv64Reg {
    /// Creates a register identifier if `idx < 32`.
    pub const fn new(idx: u8) -> Result<Self, ModelError> {
        if (idx as usize) >= RV64_NUM_GPRS {
            return Err(ModelError::InvalidEncoding);
        }
        Ok(Self(idx))
    }

    /// Returns the raw register index (`0..32`).
    pub const fn index(self) -> u8 {
        self.0
    }
}

/// High-level RV64GC instruction classification.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Rv64InsnClass {
    /// Integer arithmetic/immediate ALU operation.
    Alu,
    /// Control-flow transfer (`JAL`, `JALR`, `BRANCH`).
    Branch,
    /// Memory ordering barrier (`FENCE`, `SFENCE.VMA`).
    Barrier,
    /// Environment call (`ECALL`).
    Ecall,
    /// Breakpoint (`EBREAK`).
    Ebreak,
    /// Privileged return (`SRET`, `MRET`).
    PrivReturn,
    /// Wait for interrupt (`WFI`).
    WaitForInterrupt,
    /// Unknown or unsupported encoding.
    Unknown,
}

/// Classifies a 32-bit RV64 instruction word.
pub const fn classify_rv64_insn(insn: u32) -> Rv64InsnClass {
    match insn {
        INSN_ECALL => return Rv64InsnClass::Ecall,
        INSN_EBREAK => return Rv64InsnClass::Ebreak,
        INSN_SRET | INSN_MRET => return Rv64InsnClass::PrivReturn,
        INSN_WFI => return Rv64InsnClass::WaitForInterrupt,
        INSN_SFENCE_VMA => return Rv64InsnClass::Barrier,
        _ => {}
    }
    let opcode = insn & 0x7f;
    match opcode {
        0x0f => Rv64InsnClass::Barrier,
        0x13 | 0x1b | 0x17 | 0x33 | 0x37 | 0x3b => Rv64InsnClass::Alu,
        0x63 | 0x67 | 0x6f => Rv64InsnClass::Branch,
        _ => Rv64InsnClass::Unknown,
    }
}

/// Encodes `addi rd, rs1, imm12`.
pub const fn encode_addi(rd: Rv64Reg, rs1: Rv64Reg, imm12: i16) -> Result<u32, ModelError> {
    if imm12 < -2048 || imm12 > 2047 {
        return Err(ModelError::InvalidEncoding);
    }
    let imm = ((imm12 as u32) & 0xfff) << 20;
    Ok(imm | ((rs1.0 as u32) << 15) | ((rd.0 as u32) << 7) | 0x13)
}

/// Encodes `lui rd, imm20`.
pub const fn encode_lui(rd: Rv64Reg, imm20: u32) -> Result<u32, ModelError> {
    if imm20 >= (1u32 << 20) {
        return Err(ModelError::InvalidEncoding);
    }
    Ok((imm20 << 12) | ((rd.0 as u32) << 7) | 0x37)
}

/// Encodes `add rd, rs1, rs2`.
pub const fn encode_add(rd: Rv64Reg, rs1: Rv64Reg, rs2: Rv64Reg) -> u32 {
    ((rs2.0 as u32) << 20) | ((rs1.0 as u32) << 15) | ((rd.0 as u32) << 7) | 0x33
}

/// Encodes `sub rd, rs1, rs2`.
pub const fn encode_sub(rd: Rv64Reg, rs1: Rv64Reg, rs2: Rv64Reg) -> u32 {
    (0x20u32 << 25) | ((rs2.0 as u32) << 20) | ((rs1.0 as u32) << 15) | ((rd.0 as u32) << 7) | 0x33
}

/// Validates LP64D stack pointer alignment (`16`-byte aligned).
pub const fn validate_sp_align(sp: u64) -> Result<(), ModelError> {
    if (sp & (SP_ALIGN_LP64 - 1)) != 0 {
        return Err(ModelError::InvalidAlignment);
    }
    Ok(())
}

/// Decoded instruction node for the executable RV64 model.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DecodedInsn {
    /// `addi rd, rs1, imm12`.
    Addi {
        /// Destination register.
        rd: Rv64Reg,
        /// Source register 1.
        rs1: Rv64Reg,
        /// Signed 12-bit immediate.
        imm: i16,
    },
    /// `add rd, rs1, rs2`.
    Add {
        /// Destination register.
        rd: Rv64Reg,
        /// Source register 1.
        rs1: Rv64Reg,
        /// Source register 2.
        rs2: Rv64Reg,
    },
    /// `sub rd, rs1, rs2`.
    Sub {
        /// Destination register.
        rd: Rv64Reg,
        /// Source register 1.
        rs1: Rv64Reg,
        /// Source register 2.
        rs2: Rv64Reg,
    },
    /// `lui rd, imm20` (places sign-extended `imm20 << 12` into `rd`).
    Lui {
        /// Destination register.
        rd: Rv64Reg,
        /// Unsigned 20-bit upper immediate.
        imm20: u32,
    },
    /// `auipc rd, imm20` (`rd = pc + sext(imm20 << 12)`).
    Auipc {
        /// Destination register.
        rd: Rv64Reg,
        /// Unsigned 20-bit upper immediate.
        imm20: u32,
    },
    /// `jal rd, offset`.
    Jal {
        /// Link register.
        rd: Rv64Reg,
        /// Signed byte offset from current `pc`.
        offset: i64,
    },
    /// `beq rs1, rs2, offset`.
    Beq {
        /// Source register 1.
        rs1: Rv64Reg,
        /// Source register 2.
        rs2: Rv64Reg,
        /// Signed byte offset from current `pc`.
        offset: i64,
    },
    /// `bne rs1, rs2, offset`.
    Bne {
        /// Source register 1.
        rs1: Rv64Reg,
        /// Source register 2.
        rs2: Rv64Reg,
        /// Signed byte offset from current `pc`.
        offset: i64,
    },
    /// `fence` ordering barrier.
    Fence,
    /// `sfence.vma` (requires S-mode or M-mode).
    SfenceVma,
    /// `ecall` trap trigger.
    Ecall,
}

/// Outcome of executing a single RV64 model instruction.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StepOutcome {
    /// Normal retirement; `pc` advanced to the next instruction.
    Continue,
    /// Memory ordering barrier retired.
    Fence,
    /// TLB shootdown / synchronization retired.
    SfenceVma,
    /// Environment call raised from the listed privilege mode.
    Ecall(PrivilegeMode),
}

/// Architectural integer state for the executable RV64GC model.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Rv64State {
    regs: [u64; RV64_NUM_GPRS],
    /// Program counter (must stay 2-byte aligned).
    pub pc: u64,
    /// Active privilege mode.
    pub priv_mode: PrivilegeMode,
}

impl Rv64State {
    /// Initializes a clean architectural state at `pc` in `priv_mode`.
    pub const fn new(pc: u64, priv_mode: PrivilegeMode) -> Result<Self, ModelError> {
        if (pc & (INSN_ALIGN_C - 1)) != 0 {
            return Err(ModelError::InvalidAlignment);
        }
        Ok(Self {
            regs: [0u64; RV64_NUM_GPRS],
            pc,
            priv_mode,
        })
    }

    /// Reads register `reg` (`x0` always yields `0`).
    pub const fn read_reg(&self, reg: Rv64Reg) -> u64 {
        if reg.0 == 0 {
            0
        } else {
            self.regs[reg.0 as usize]
        }
    }

    /// Writes register `reg` (writes to `x0` are silently discarded).
    pub const fn write_reg(&mut self, reg: Rv64Reg, val: u64) {
        if reg.0 != 0 {
            self.regs[reg.0 as usize] = val;
        }
    }
}

/// Executes a single decoded RV64 instruction against `state`.
pub const fn step_rv64(
    state: &mut Rv64State,
    insn: DecodedInsn,
) -> Result<StepOutcome, ModelError> {
    if (state.pc & (INSN_ALIGN_C - 1)) != 0 {
        return Err(ModelError::InvalidAlignment);
    }
    match insn {
        DecodedInsn::Addi { rd, rs1, imm } => {
            if imm < -2048 || imm > 2047 {
                return Err(ModelError::InvalidEncoding);
            }
            let val = state.read_reg(rs1).wrapping_add(imm as i64 as u64);
            state.write_reg(rd, val);
            state.pc = state.pc.wrapping_add(4);
            Ok(StepOutcome::Continue)
        }
        DecodedInsn::Add { rd, rs1, rs2 } => {
            let val = state.read_reg(rs1).wrapping_add(state.read_reg(rs2));
            state.write_reg(rd, val);
            state.pc = state.pc.wrapping_add(4);
            Ok(StepOutcome::Continue)
        }
        DecodedInsn::Sub { rd, rs1, rs2 } => {
            let val = state.read_reg(rs1).wrapping_sub(state.read_reg(rs2));
            state.write_reg(rd, val);
            state.pc = state.pc.wrapping_add(4);
            Ok(StepOutcome::Continue)
        }
        DecodedInsn::Lui { rd, imm20 } => {
            if imm20 >= (1u32 << 20) {
                return Err(ModelError::InvalidEncoding);
            }
            let val = ((imm20 << 12) as i32) as i64 as u64;
            state.write_reg(rd, val);
            state.pc = state.pc.wrapping_add(4);
            Ok(StepOutcome::Continue)
        }
        DecodedInsn::Auipc { rd, imm20 } => {
            if imm20 >= (1u32 << 20) {
                return Err(ModelError::InvalidEncoding);
            }
            let off = ((imm20 << 12) as i32) as i64 as u64;
            state.write_reg(rd, state.pc.wrapping_add(off));
            state.pc = state.pc.wrapping_add(4);
            Ok(StepOutcome::Continue)
        }
        DecodedInsn::Jal { rd, offset } => {
            let next_pc = state.pc.wrapping_add(offset as u64);
            if (next_pc & (INSN_ALIGN_C - 1)) != 0 {
                return Err(ModelError::InvalidAlignment);
            }
            state.write_reg(rd, state.pc.wrapping_add(4));
            state.pc = next_pc;
            Ok(StepOutcome::Continue)
        }
        DecodedInsn::Beq { rs1, rs2, offset } => {
            let next_pc = if state.read_reg(rs1) == state.read_reg(rs2) {
                state.pc.wrapping_add(offset as u64)
            } else {
                state.pc.wrapping_add(4)
            };
            if (next_pc & (INSN_ALIGN_C - 1)) != 0 {
                return Err(ModelError::InvalidAlignment);
            }
            state.pc = next_pc;
            Ok(StepOutcome::Continue)
        }
        DecodedInsn::Bne { rs1, rs2, offset } => {
            let next_pc = if state.read_reg(rs1) != state.read_reg(rs2) {
                state.pc.wrapping_add(offset as u64)
            } else {
                state.pc.wrapping_add(4)
            };
            if (next_pc & (INSN_ALIGN_C - 1)) != 0 {
                return Err(ModelError::InvalidAlignment);
            }
            state.pc = next_pc;
            Ok(StepOutcome::Continue)
        }
        DecodedInsn::Fence => {
            state.pc = state.pc.wrapping_add(4);
            Ok(StepOutcome::Fence)
        }
        DecodedInsn::SfenceVma => {
            if (state.priv_mode as u8) < (PrivilegeMode::Supervisor as u8) {
                return Err(ModelError::InvalidPrivilege);
            }
            state.pc = state.pc.wrapping_add(4);
            Ok(StepOutcome::SfenceVma)
        }
        DecodedInsn::Ecall => Ok(StepOutcome::Ecall(state.priv_mode)),
    }
}

/// Runs a bounded sequence of decoded RV64 instructions, stopping on `Ecall`.
pub fn run_steps(state: &mut Rv64State, program: &[DecodedInsn]) -> Result<usize, ModelError> {
    if program.len() > MAX_EXEC_STEPS {
        return Err(ModelError::InvalidEncoding);
    }
    let mut executed = 0usize;
    for &insn in program {
        let outcome = step_rv64(state, insn)?;
        executed += 1;
        if matches!(outcome, StepOutcome::Ecall(_)) {
            break;
        }
    }
    Ok(executed)
}
