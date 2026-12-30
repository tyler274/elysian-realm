//! Clean-room `#![no_std]` + `alloc` SASS intermediate representation for
//! SM75, SM80, SM89, and SM90 (`DAB-1604`).
//!
//! Contains strictly structural IR types and bounds validators. Zero NVIDIA
//! decrypted opcode tables or proprietary vendor blobs are included.

#![no_std]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

extern crate alloc;

/// Maximum valid general-purpose register index (`R0..=R255`; `255` is `RZ`).
pub const MAX_GPR_INDEX: u8 = 255;
/// Maximum valid uniform general-purpose register index (`UR0..=UR63`; `63` is `URZ`).
pub const MAX_UGPR_INDEX: u8 = 63;
/// Maximum valid predicate register index (`P0..=P7`; `7` is `PT`).
pub const MAX_PRED_INDEX: u8 = 7;
/// Maximum valid uniform predicate register index (`UP0..=UP7`; `7` is `UPT`).
pub const MAX_UPRED_INDEX: u8 = 7;
/// Maximum scheduling stall count (`0..=15`).
pub const MAX_STALL_CYCLES: u8 = 15;
/// Maximum scoreboard barrier index (`0..=5`; `7` denotes no barrier).
pub const NO_BARRIER: u8 = 7;
/// Maximum wait-barrier bitmask width (6 bits: `0x3f`).
pub const MAX_WAIT_MASK: u8 = 0x3f;
/// Maximum operand reuse bitmask width (4 bits: `0x0f`).
pub const MAX_REUSE_MASK: u8 = 0x0f;

/// Supported clean-room shader SM architecture targets.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum SassArch {
    /// Turing (`sm_75`).
    Sm75,
    /// Ampere (`sm_80`).
    Sm80,
    /// Ada Lovelace (`sm_89`).
    Sm89,
    /// Hopper (`sm_90`).
    Sm90,
}

impl SassArch {
    /// Returns the numeric compute-capability architecture tag (`75`, `80`, `89`, `90`).
    #[must_use]
    pub const fn sm_number(self) -> u16 {
        match self {
            Self::Sm75 => 75,
            Self::Sm80 => 80,
            Self::Sm89 => 89,
            Self::Sm90 => 90,
        }
    }

    /// Parses a numeric SM tag (`75`, `80`, `89`, `90`), failing closed otherwise.
    #[must_use]
    pub const fn from_sm_number(sm: u16) -> Option<Self> {
        match sm {
            75 => Some(Self::Sm75),
            80 => Some(Self::Sm80),
            89 => Some(Self::Sm89),
            90 => Some(Self::Sm90),
            _ => None,
        }
    }
}

/// Special system registers (`SR*`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum SpecialReg {
    /// `SR_TID.X` (thread index X).
    TidX,
    /// `SR_TID.Y` (thread index Y).
    TidY,
    /// `SR_TID.Z` (thread index Z).
    TidZ,
    /// `SR_CTAID.X` (block index X).
    CtaIdX,
    /// `SR_CTAID.Y` (block index Y).
    CtaIdY,
    /// `SR_CTAID.Z` (block index Z).
    CtaIdZ,
    /// `SR_NTID.X` (block dimension X).
    NtidX,
    /// `SR_NTID.Y` (block dimension Y).
    NtidY,
    /// `SR_NTID.Z` (block dimension Z).
    NtidZ,
    /// `SR_LANEID` (lane index inside warp).
    LaneId,
    /// `SR_CLOCK_LO` (low 32 bits of shader clock).
    ClockLo,
}

impl SpecialReg {
    /// Decodes a clean-room special-register tag (`0..=10`).
    #[must_use]
    pub const fn from_tag(tag: u8) -> Option<Self> {
        match tag {
            0 => Some(Self::TidX),
            1 => Some(Self::TidY),
            2 => Some(Self::TidZ),
            3 => Some(Self::CtaIdX),
            4 => Some(Self::CtaIdY),
            5 => Some(Self::CtaIdZ),
            6 => Some(Self::NtidX),
            7 => Some(Self::NtidY),
            8 => Some(Self::NtidZ),
            9 => Some(Self::LaneId),
            10 => Some(Self::ClockLo),
            _ => None,
        }
    }
}

/// Predicate guard attached to an instruction (`@P*` or `@!P*`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct PredGuard {
    /// Predicate register index (`0..=7`; `7` is `PT`).
    pub index: u8,
    /// Whether the guard is negated (`@!P*`).
    pub negated: bool,
    /// Whether this guard references a uniform predicate (`UP*`).
    pub uniform: bool,
}

impl PredGuard {
    /// Unconditional always-true predicate guard (`@PT`).
    pub const ALWAYS: Self = Self {
        index: MAX_PRED_INDEX,
        negated: false,
        uniform: false,
    };

    /// Returns `true` iff the predicate register index is within `0..=7`.
    #[must_use]
    pub const fn is_valid(self) -> bool {
        self.index <= MAX_PRED_INDEX
    }
}

/// Typed operand in a decoded SASS instruction.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum SassOperand {
    /// General-purpose register `R0..=R255` (`255` denotes `RZ`).
    Gpr(u8),
    /// Uniform general-purpose register `UR0..=UR63` (`63` denotes `URZ`).
    Ugpr(u8),
    /// Predicate register `P0..=P7` (`7` denotes `PT`).
    Pred(u8),
    /// Uniform predicate register `UP0..=UP7` (`7` denotes `UPT`).
    Upred(u8),
    /// Special system register `SR*`.
    Special(SpecialReg),
    /// Signed 24-bit or 32-bit immediate value.
    Imm32(i32),
    /// Relative branch/address offset in bytes.
    RelOffset(i32),
}

impl SassOperand {
    /// Returns `true` iff any register index embedded in this operand is valid.
    #[must_use]
    pub const fn is_valid(self) -> bool {
        match self {
            Self::Gpr(_) | Self::Special(_) | Self::Imm32(_) | Self::RelOffset(_) => true,
            Self::Ugpr(idx) => idx <= MAX_UGPR_INDEX,
            Self::Pred(idx) => idx <= MAX_PRED_INDEX,
            Self::Upred(idx) => idx <= MAX_UPRED_INDEX,
        }
    }
}

/// High-level opcode category.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum SassOpcodeClass {
    /// Integer or floating-point ALU instruction.
    Alu,
    /// Fused multiply-add (`FFMA`, `HFMA2`).
    Fma,
    /// Integer comparison / bit-logic (`ISETP`, `LOP3`, `IABS`).
    Int,
    /// Memory load/store (`LDG`, `STG`, `LDS`, `STS`, `ATOM`).
    Memory,
    /// Warp/CTA synchronization (`SHFL`, `VOTE`, `BAR`).
    Sync,
    /// Control flow (`BRA`, `BSSY`, `BSYNC`, `EXIT`).
    Control,
    /// Tensor/cooperative-matrix multiply-accumulate (`WMMA`).
    Tensor,
}

/// Clean-room structural SASS opcode enum.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum SassOpcode {
    /// 3-input integer add (`IADD3`).
    Iadd3,
    /// Integer multiply-add (`IMAD`).
    Imad,
    /// 3-input integer logic (`LOP3`).
    Lop3,
    /// Integer set-predicate (`ISETP`).
    Isetp,
    /// Integer absolute value (`IABS`).
    Iabs,
    /// Funnel shift (`SHF`).
    Shf,
    /// Register move (`MOV`).
    Mov,
    /// Conditional select (`SEL`).
    Sel,
    /// FP32 add (`FADD`).
    Fadd,
    /// FP32 multiply (`FMUL`).
    Fmul,
    /// FP32 fused multiply-add (`FFMA`).
    Ffma,
    /// FP16x2 fused multiply-add (`HFMA2`).
    Hfma2,
    /// Global memory load (`LDG`).
    Ldg,
    /// Global memory store (`STG`).
    Stg,
    /// Shared memory load (`LDS`).
    Lds,
    /// Shared memory store (`STS`).
    Sts,
    /// Global/shared atomic (`ATOM`).
    Atom,
    /// Warp shuffle (`SHFL`).
    Shfl,
    /// Warp vote/ballot (`VOTE`).
    Vote,
    /// Workgroup barrier (`BAR`).
    Bar,
    /// Branch (`BRA`).
    Bra,
    /// Barrier set sync (`BSSY`).
    Bssy,
    /// Barrier sync reconverge (`BSYNC`).
    Bsync,
    /// Thread exit (`EXIT`).
    Exit,
    /// Matrix multiply-accumulate (`WMMA`).
    Wmma,
}

impl SassOpcode {
    /// Returns the opcode's structural class.
    #[must_use]
    pub const fn class(self) -> SassOpcodeClass {
        match self {
            Self::Iadd3
            | Self::Imad
            | Self::Shf
            | Self::Mov
            | Self::Sel
            | Self::Fadd
            | Self::Fmul => SassOpcodeClass::Alu,
            Self::Ffma | Self::Hfma2 => SassOpcodeClass::Fma,
            Self::Isetp | Self::Lop3 | Self::Iabs => SassOpcodeClass::Int,
            Self::Ldg | Self::Stg | Self::Lds | Self::Sts | Self::Atom => SassOpcodeClass::Memory,
            Self::Shfl | Self::Vote | Self::Bar => SassOpcodeClass::Sync,
            Self::Bra | Self::Bssy | Self::Bsync | Self::Exit => SassOpcodeClass::Control,
            Self::Wmma => SassOpcodeClass::Tensor,
        }
    }

    /// Returns the canonical uppercase mnemonic.
    #[must_use]
    pub const fn mnemonic(self) -> &'static str {
        match self {
            Self::Iadd3 => "IADD3",
            Self::Imad => "IMAD",
            Self::Lop3 => "LOP3",
            Self::Isetp => "ISETP",
            Self::Iabs => "IABS",
            Self::Shf => "SHF",
            Self::Mov => "MOV",
            Self::Sel => "SEL",
            Self::Fadd => "FADD",
            Self::Fmul => "FMUL",
            Self::Ffma => "FFMA",
            Self::Hfma2 => "HFMA2",
            Self::Ldg => "LDG",
            Self::Stg => "STG",
            Self::Lds => "LDS",
            Self::Sts => "STS",
            Self::Atom => "ATOM",
            Self::Shfl => "SHFL",
            Self::Vote => "VOTE",
            Self::Bar => "BAR",
            Self::Bra => "BRA",
            Self::Bssy => "BSSY",
            Self::Bsync => "BSYNC",
            Self::Exit => "EXIT",
            Self::Wmma => "WMMA",
        }
    }
}

/// Decoded scheduling control-word fields attached to each 128-bit instruction.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct ControlWord {
    /// Stall cycle count (`0..=15`).
    pub stall: u8,
    /// Yield hint flag (`0` or `1`).
    pub yield_hint: bool,
    /// Scoreboard write barrier index (`0..=5`, or `7` for none).
    pub write_barrier: u8,
    /// Scoreboard read barrier index (`0..=5`, or `7` for none).
    pub read_barrier: u8,
    /// 6-bit dependency wait mask (`0..=0x3f`).
    pub wait_mask: u8,
    /// 4-bit register reuse mask (`0..=0x0f`).
    pub reuse_mask: u8,
}

impl Default for ControlWord {
    fn default() -> Self {
        Self {
            stall: 1,
            yield_hint: false,
            write_barrier: NO_BARRIER,
            read_barrier: NO_BARRIER,
            wait_mask: 0,
            reuse_mask: 0,
        }
    }
}

impl ControlWord {
    /// Extracts scheduling metadata from the upper 23 bits of a 128-bit container's
    /// control lane:
    /// - bits `[0..4)`: stall (`0..=15`)
    /// - bit `[4]`: yield hint
    /// - bits `[5..8)`: write barrier (`0..=5` or `7`)
    /// - bits `[8..11)`: read barrier (`0..=5` or `7`)
    /// - bits `[11..17)`: wait mask (`0..=0x3f`)
    /// - bits `[17..21)`: reuse mask (`0..=0x0f`)
    #[must_use]
    pub const fn from_raw(raw: u32) -> Option<Self> {
        let stall = (raw & 0x0f) as u8;
        let yield_hint = ((raw >> 4) & 1) != 0;
        let write_barrier = ((raw >> 5) & 0x07) as u8;
        let read_barrier = ((raw >> 8) & 0x07) as u8;
        let wait_mask = ((raw >> 11) & 0x3f) as u8;
        let reuse_mask = ((raw >> 17) & 0x0f) as u8;
        if write_barrier == 6 || read_barrier == 6 {
            return None;
        }
        Some(Self {
            stall,
            yield_hint,
            write_barrier,
            read_barrier,
            wait_mask,
            reuse_mask,
        })
    }

    /// Packs this control word into its raw 21-bit container representation.
    #[must_use]
    pub const fn to_raw(self) -> u32 {
        (self.stall as u32 & 0x0f)
            | ((self.yield_hint as u32) << 4)
            | ((self.write_barrier as u32 & 0x07) << 5)
            | ((self.read_barrier as u32 & 0x07) << 8)
            | ((self.wait_mask as u32 & 0x3f) << 11)
            | ((self.reuse_mask as u32 & 0x0f) << 17)
    }

    /// Returns `true` iff every control-word field is within valid hardware range.
    #[must_use]
    pub const fn is_valid(self) -> bool {
        self.stall <= MAX_STALL_CYCLES
            && (self.write_barrier <= 5 || self.write_barrier == NO_BARRIER)
            && (self.read_barrier <= 5 || self.read_barrier == NO_BARRIER)
            && self.wait_mask <= MAX_WAIT_MASK
            && self.reuse_mask <= MAX_REUSE_MASK
    }
}

/// Complete decoded 128-bit SASS instruction container.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SassInstruction {
    /// Target architecture that produced this instruction.
    pub arch: SassArch,
    /// Predicate execution guard (`@P*` / `@!P*` / `@PT`).
    pub guard: PredGuard,
    /// Decoded structural opcode.
    pub opcode: SassOpcode,
    /// Optional destination operand.
    pub dst: Option<SassOperand>,
    /// Source operands (`src0`, `src1`, `src2`).
    pub src: [Option<SassOperand>; 3],
    /// Scheduling control-word metadata.
    pub ctrl: ControlWord,
}

impl SassInstruction {
    /// Validates register indices, predicate guard, and control word bounds.
    #[must_use]
    pub const fn is_valid(&self) -> bool {
        if !self.guard.is_valid() || !self.ctrl.is_valid() {
            return false;
        }
        if let Some(d) = self.dst
            && !d.is_valid()
        {
            return false;
        }
        let mut i = 0usize;
        while i < 3 {
            if let Some(s) = self.src[i]
                && !s.is_valid()
            {
                return false;
            }
            i += 1;
        }
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn control_word_roundtrip_and_barrier_validation() {
        let ctrl = ControlWord {
            stall: 5,
            yield_hint: true,
            write_barrier: 2,
            read_barrier: NO_BARRIER,
            wait_mask: 0x15,
            reuse_mask: 0x0a,
        };
        assert!(ctrl.is_valid());
        let raw = ctrl.to_raw();
        assert_eq!(ControlWord::from_raw(raw), Some(ctrl));

        // Reserved barrier index 6 must fail closed.
        let bad = (6u32 << 5) | 1;
        assert_eq!(ControlWord::from_raw(bad), None);
    }

    #[test]
    fn arch_and_operand_validation() {
        for sm in [75u16, 80, 89, 90] {
            let arch = SassArch::from_sm_number(sm).expect("supported sm");
            assert_eq!(arch.sm_number(), sm);
        }
        assert_eq!(SassArch::from_sm_number(70), None);
        assert!(SassOperand::Gpr(255).is_valid());
        assert!(SassOperand::Ugpr(63).is_valid());
        assert!(!SassOperand::Ugpr(64).is_valid());
        assert!(!SassOperand::Pred(8).is_valid());
        assert!(!SassOperand::Upred(9).is_valid());
    }
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    #[kani::proof]
    fn kani_control_word_roundtrip_and_validity() {
        let raw: u32 = kani::any();
        if let Some(ctrl) = ControlWord::from_raw(raw) {
            assert!(ctrl.is_valid());
            assert_eq!(ctrl.to_raw(), raw & 0x001f_ffff);
        }
    }
}
