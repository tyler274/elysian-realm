//! Clean-room `#![no_std]` + `alloc` SM75/SM80/SM89/SM90 128-bit SASS
//! container decoder (`DAB-1604`).
//!
//! Uses a clean-room synthetic 128-bit structural container format to verify
//! register, predicate, control-word, opcode-class, and fail-closed decoding
//! semantics with **strictly zero** NVIDIA decrypted opcode tables or
//! proprietary vendor blobs.

#![no_std]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

extern crate alloc;

use alloc::vec::Vec;
#[cfg(not(all(test, loom)))]
use core::sync::atomic::{AtomicU8, Ordering};
#[cfg(all(test, loom))]
use loom::sync::atomic::{AtomicU8, Ordering};

use elysian_sass_ir::{
    ControlWord, MAX_PRED_INDEX, MAX_UGPR_INDEX, PredGuard, SassArch, SassInstruction, SassOpcode,
    SassOperand, SpecialReg,
};

/// Fixed byte width of one SM75/SM80/SM89/SM90 SASS instruction container.
pub const SASS_INST_BYTES: usize = 16;

/// Maximum instructions decoded from a single stream (bounds memory growth).
pub const MAX_DECODE_INSTS: usize = 65_536;

/// Clean-room synthetic opcode tag namespace (zero proprietary vendor encodings).
pub const OPCODE_TAG_IADD3: u16 = 0x0010;
/// Synthetic tag for `IMAD`.
pub const OPCODE_TAG_IMAD: u16 = 0x0011;
/// Synthetic tag for `LOP3`.
pub const OPCODE_TAG_LOP3: u16 = 0x0012;
/// Synthetic tag for `ISETP`.
pub const OPCODE_TAG_ISETP: u16 = 0x0013;
/// Synthetic tag for `IABS`.
pub const OPCODE_TAG_IABS: u16 = 0x0014;
/// Synthetic tag for `SHF`.
pub const OPCODE_TAG_SHF: u16 = 0x0015;
/// Synthetic tag for `MOV`.
pub const OPCODE_TAG_MOV: u16 = 0x0016;
/// Synthetic tag for `SEL`.
pub const OPCODE_TAG_SEL: u16 = 0x0017;
/// Synthetic tag for `FADD`.
pub const OPCODE_TAG_FADD: u16 = 0x0020;
/// Synthetic tag for `FMUL`.
pub const OPCODE_TAG_FMUL: u16 = 0x0021;
/// Synthetic tag for `FFMA`.
pub const OPCODE_TAG_FFMA: u16 = 0x0022;
/// Synthetic tag for `HFMA2`.
pub const OPCODE_TAG_HFMA2: u16 = 0x0023;
/// Synthetic tag for `LDG`.
pub const OPCODE_TAG_LDG: u16 = 0x0030;
/// Synthetic tag for `STG`.
pub const OPCODE_TAG_STG: u16 = 0x0031;
/// Synthetic tag for `LDS`.
pub const OPCODE_TAG_LDS: u16 = 0x0032;
/// Synthetic tag for `STS`.
pub const OPCODE_TAG_STS: u16 = 0x0033;
/// Synthetic tag for `ATOM`.
pub const OPCODE_TAG_ATOM: u16 = 0x0034;
/// Synthetic tag for `SHFL`.
pub const OPCODE_TAG_SHFL: u16 = 0x0040;
/// Synthetic tag for `VOTE`.
pub const OPCODE_TAG_VOTE: u16 = 0x0041;
/// Synthetic tag for `BAR`.
pub const OPCODE_TAG_BAR: u16 = 0x0042;
/// Synthetic tag for `BRA`.
pub const OPCODE_TAG_BRA: u16 = 0x0050;
/// Synthetic tag for `BSSY`.
pub const OPCODE_TAG_BSSY: u16 = 0x0051;
/// Synthetic tag for `BSYNC`.
pub const OPCODE_TAG_BSYNC: u16 = 0x0052;
/// Synthetic tag for `EXIT`.
pub const OPCODE_TAG_EXIT: u16 = 0x0053;
/// Synthetic tag for `WMMA` (SM80+ / tensor-capable targets).
pub const OPCODE_TAG_WMMA: u16 = 0x0060;

/// Fail-closed error returned by the 128-bit SASS container decoder.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SassDecodeError {
    /// Byte stream is shorter than [`SASS_INST_BYTES`].
    TruncatedStream,
    /// Byte stream length is not a multiple of [`SASS_INST_BYTES`].
    MisalignedStream,
    /// Instruction stream exceeds [`MAX_DECODE_INSTS`].
    InstructionLimitExceeded,
    /// Encountered an unknown or unsupported opcode tag for `arch`.
    UnsupportedOpcode {
        /// Target architecture being decoded.
        arch: SassArch,
        /// Unrecognized 12-bit opcode tag.
        opcode_tag: u16,
    },
    /// Embedded operand or predicate register index is out of range.
    InvalidRegisterIndex,
    /// Scheduling control word contained a reserved barrier encoding.
    InvalidControlWord,
    /// Embedded special register tag is unrecognized.
    InvalidSpecialReg,
}

/// Decodes a clean-room synthetic opcode tag for the given architecture.
///
/// Fails closed with [`SassDecodeError::UnsupportedOpcode`] for unknown tags
/// or architecture-gated opcodes (e.g. `WMMA` is enabled on SM80/SM89/SM90).
pub const fn decode_opcode_tag(arch: SassArch, tag: u16) -> Result<SassOpcode, SassDecodeError> {
    let op = match tag {
        OPCODE_TAG_IADD3 => SassOpcode::Iadd3,
        OPCODE_TAG_IMAD => SassOpcode::Imad,
        OPCODE_TAG_LOP3 => SassOpcode::Lop3,
        OPCODE_TAG_ISETP => SassOpcode::Isetp,
        OPCODE_TAG_IABS => SassOpcode::Iabs,
        OPCODE_TAG_SHF => SassOpcode::Shf,
        OPCODE_TAG_MOV => SassOpcode::Mov,
        OPCODE_TAG_SEL => SassOpcode::Sel,
        OPCODE_TAG_FADD => SassOpcode::Fadd,
        OPCODE_TAG_FMUL => SassOpcode::Fmul,
        OPCODE_TAG_FFMA => SassOpcode::Ffma,
        OPCODE_TAG_HFMA2 => SassOpcode::Hfma2,
        OPCODE_TAG_LDG => SassOpcode::Ldg,
        OPCODE_TAG_STG => SassOpcode::Stg,
        OPCODE_TAG_LDS => SassOpcode::Lds,
        OPCODE_TAG_STS => SassOpcode::Sts,
        OPCODE_TAG_ATOM => SassOpcode::Atom,
        OPCODE_TAG_SHFL => SassOpcode::Shfl,
        OPCODE_TAG_VOTE => SassOpcode::Vote,
        OPCODE_TAG_BAR => SassOpcode::Bar,
        OPCODE_TAG_BRA => SassOpcode::Bra,
        OPCODE_TAG_BSSY => SassOpcode::Bssy,
        OPCODE_TAG_BSYNC => SassOpcode::Bsync,
        OPCODE_TAG_EXIT => SassOpcode::Exit,
        OPCODE_TAG_WMMA => {
            if matches!(arch, SassArch::Sm80 | SassArch::Sm89 | SassArch::Sm90) {
                SassOpcode::Wmma
            } else {
                return Err(SassDecodeError::UnsupportedOpcode {
                    arch,
                    opcode_tag: tag,
                });
            }
        }
        _ => {
            return Err(SassDecodeError::UnsupportedOpcode {
                arch,
                opcode_tag: tag,
            });
        }
    };
    Ok(op)
}

/// Encodes one clean-room synthetic opcode tag for testing and roundtrips.
#[must_use]
pub const fn encode_opcode_tag(opcode: SassOpcode) -> u16 {
    match opcode {
        SassOpcode::Iadd3 => OPCODE_TAG_IADD3,
        SassOpcode::Imad => OPCODE_TAG_IMAD,
        SassOpcode::Lop3 => OPCODE_TAG_LOP3,
        SassOpcode::Isetp => OPCODE_TAG_ISETP,
        SassOpcode::Iabs => OPCODE_TAG_IABS,
        SassOpcode::Shf => OPCODE_TAG_SHF,
        SassOpcode::Mov => OPCODE_TAG_MOV,
        SassOpcode::Sel => OPCODE_TAG_SEL,
        SassOpcode::Fadd => OPCODE_TAG_FADD,
        SassOpcode::Fmul => OPCODE_TAG_FMUL,
        SassOpcode::Ffma => OPCODE_TAG_FFMA,
        SassOpcode::Hfma2 => OPCODE_TAG_HFMA2,
        SassOpcode::Ldg => OPCODE_TAG_LDG,
        SassOpcode::Stg => OPCODE_TAG_STG,
        SassOpcode::Lds => OPCODE_TAG_LDS,
        SassOpcode::Sts => OPCODE_TAG_STS,
        SassOpcode::Atom => OPCODE_TAG_ATOM,
        SassOpcode::Shfl => OPCODE_TAG_SHFL,
        SassOpcode::Vote => OPCODE_TAG_VOTE,
        SassOpcode::Bar => OPCODE_TAG_BAR,
        SassOpcode::Bra => OPCODE_TAG_BRA,
        SassOpcode::Bssy => OPCODE_TAG_BSSY,
        SassOpcode::Bsync => OPCODE_TAG_BSYNC,
        SassOpcode::Exit => OPCODE_TAG_EXIT,
        SassOpcode::Wmma => OPCODE_TAG_WMMA,
    }
}

/// Clean-room 128-bit instruction container layout:
/// - `lo[0..12)`: 12-bit opcode tag
/// - `lo[12..15)`: guard predicate index (`0..=7`)
/// - `lo[15]`: guard negated bit
/// - `lo[16]`: guard uniform predicate bit (`UP*`)
/// - `lo[17..20)`: dst operand kind (`0`=None, `1`=Gpr, `2`=Ugpr, `3`=Pred, `4`=Upred)
/// - `lo[20..28)`: dst register index
/// - `lo[28..36)`: src0 kind (low 4 bits) / src1 kind (high 4 bits)
/// - `lo[36..44)`: src0 value (`u8`)
/// - `lo[44..52)`: src1 value (`u8`)
/// - `lo[52..56)`: src2 kind (`0`=None, `1`=Gpr, `2`=Ugpr, `3`=Pred, `4`=Upred, `5`=Special)
/// - `lo[56..64)`: src2 value (`u8`)
/// - `hi[0..21)`: packed [`ControlWord`]
/// - `hi[32..64)`: signed 32-bit immediate / relative offset payload
#[must_use]
pub const fn encode_container(inst: &SassInstruction) -> [u8; SASS_INST_BYTES] {
    let op_tag = encode_opcode_tag(inst.opcode) as u64;
    let guard_bits = ((inst.guard.index as u64 & 0x07) << 12)
        | ((inst.guard.negated as u64) << 15)
        | ((inst.guard.uniform as u64) << 16);
    let (dst_kind, dst_val) = encode_operand_slot(inst.dst);
    let (s0_kind, s0_val) = encode_operand_slot(inst.src[0]);
    let (s1_kind, s1_val) = encode_operand_slot(inst.src[1]);
    let (s2_kind, s2_val) = encode_operand_slot(inst.src[2]);

    let lo = op_tag
        | guard_bits
        | ((dst_kind as u64 & 0x07) << 17)
        | ((dst_val as u64) << 20)
        | ((s0_kind as u64 & 0x0f) << 28)
        | ((s1_kind as u64 & 0x0f) << 32)
        | ((s0_val as u64) << 36)
        | ((s1_val as u64) << 44)
        | ((s2_kind as u64 & 0x0f) << 52)
        | ((s2_val as u64) << 56);

    let imm32 = match inst.src[2] {
        Some(SassOperand::Imm32(v)) | Some(SassOperand::RelOffset(v)) => v as u32,
        _ => match inst.src[1] {
            Some(SassOperand::Imm32(v)) | Some(SassOperand::RelOffset(v)) => v as u32,
            _ => 0,
        },
    };
    let hi = (inst.ctrl.to_raw() as u64) | ((imm32 as u64) << 32);

    let lo_b = lo.to_le_bytes();
    let hi_b = hi.to_le_bytes();
    [
        lo_b[0], lo_b[1], lo_b[2], lo_b[3], lo_b[4], lo_b[5], lo_b[6], lo_b[7], hi_b[0], hi_b[1],
        hi_b[2], hi_b[3], hi_b[4], hi_b[5], hi_b[6], hi_b[7],
    ]
}

const fn encode_operand_slot(op: Option<SassOperand>) -> (u8, u8) {
    match op {
        None => (0, 0),
        Some(SassOperand::Gpr(r)) => (1, r),
        Some(SassOperand::Ugpr(u)) => (2, u),
        Some(SassOperand::Pred(p)) => (3, p),
        Some(SassOperand::Upred(up)) => (4, up),
        Some(SassOperand::Special(sr)) => (5, sr as u8),
        Some(SassOperand::Imm32(_)) => (6, 0),
        Some(SassOperand::RelOffset(_)) => (7, 0),
    }
}

const fn decode_operand_slot(
    kind: u8,
    val: u8,
    imm32: i32,
) -> Result<Option<SassOperand>, SassDecodeError> {
    match kind {
        0 => Ok(None),
        1 => Ok(Some(SassOperand::Gpr(val))),
        2 => {
            if val > MAX_UGPR_INDEX {
                Err(SassDecodeError::InvalidRegisterIndex)
            } else {
                Ok(Some(SassOperand::Ugpr(val)))
            }
        }
        3 => {
            if val > MAX_PRED_INDEX {
                Err(SassDecodeError::InvalidRegisterIndex)
            } else {
                Ok(Some(SassOperand::Pred(val)))
            }
        }
        4 => {
            if val > MAX_PRED_INDEX {
                Err(SassDecodeError::InvalidRegisterIndex)
            } else {
                Ok(Some(SassOperand::Upred(val)))
            }
        }
        5 => match SpecialReg::from_tag(val) {
            Some(sr) => Ok(Some(SassOperand::Special(sr))),
            None => Err(SassDecodeError::InvalidSpecialReg),
        },
        6 => Ok(Some(SassOperand::Imm32(imm32))),
        7 => Ok(Some(SassOperand::RelOffset(imm32))),
        _ => Err(SassDecodeError::InvalidRegisterIndex),
    }
}

/// Decodes one 128-bit (16-byte) SASS instruction container for `arch`.
pub const fn decode_inst_128(
    arch: SassArch,
    bytes: &[u8; SASS_INST_BYTES],
) -> Result<SassInstruction, SassDecodeError> {
    let lo = u64::from_le_bytes([
        bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
    ]);
    let hi = u64::from_le_bytes([
        bytes[8], bytes[9], bytes[10], bytes[11], bytes[12], bytes[13], bytes[14], bytes[15],
    ]);

    let op_tag = (lo & 0x0fff) as u16;
    let opcode = match decode_opcode_tag(arch, op_tag) {
        Ok(o) => o,
        Err(e) => return Err(e),
    };

    let guard = PredGuard {
        index: ((lo >> 12) & 0x07) as u8,
        negated: ((lo >> 15) & 1) != 0,
        uniform: ((lo >> 16) & 1) != 0,
    };
    let ctrl = match ControlWord::from_raw((hi & 0x001f_ffff) as u32) {
        Some(c) => c,
        None => return Err(SassDecodeError::InvalidControlWord),
    };
    let imm32 = (hi >> 32) as u32 as i32;

    let dst = match decode_operand_slot(((lo >> 17) & 0x07) as u8, ((lo >> 20) & 0xff) as u8, imm32)
    {
        Ok(v) => v,
        Err(e) => return Err(e),
    };
    let src0 =
        match decode_operand_slot(((lo >> 28) & 0x0f) as u8, ((lo >> 36) & 0xff) as u8, imm32) {
            Ok(v) => v,
            Err(e) => return Err(e),
        };
    let src1 =
        match decode_operand_slot(((lo >> 32) & 0x0f) as u8, ((lo >> 44) & 0xff) as u8, imm32) {
            Ok(v) => v,
            Err(e) => return Err(e),
        };
    let src2 =
        match decode_operand_slot(((lo >> 52) & 0x0f) as u8, ((lo >> 56) & 0xff) as u8, imm32) {
            Ok(v) => v,
            Err(e) => return Err(e),
        };

    Ok(SassInstruction {
        arch,
        guard,
        opcode,
        dst,
        src: [src0, src1, src2],
        ctrl,
    })
}

/// Decodes a byte slice containing zero or more 128-bit instruction containers.
///
/// Fails closed on misaligned streams, streams exceeding [`MAX_DECODE_INSTS`],
/// unknown opcodes, invalid registers, or reserved control-word barriers.
pub fn decode_stream(
    arch: SassArch,
    bytes: &[u8],
) -> Result<Vec<SassInstruction>, SassDecodeError> {
    if bytes.is_empty() {
        return Ok(Vec::new());
    }
    if bytes.len() < SASS_INST_BYTES {
        return Err(SassDecodeError::TruncatedStream);
    }
    if !bytes.len().is_multiple_of(SASS_INST_BYTES) {
        return Err(SassDecodeError::MisalignedStream);
    }
    let count = bytes.len() / SASS_INST_BYTES;
    if count > MAX_DECODE_INSTS {
        return Err(SassDecodeError::InstructionLimitExceeded);
    }
    let mut out = Vec::with_capacity(count);
    for chunk in bytes.as_chunks::<SASS_INST_BYTES>().0 {
        out.push(decode_inst_128(arch, chunk)?);
    }
    Ok(out)
}

/// Monotonic atomic decode session latch (Idle -> Decoding -> Verified | Failed).
pub struct AtomicDecodeLatch {
    state: AtomicU8,
}

/// Decode lifecycle state values.
pub const LATCH_IDLE: u8 = 0;
/// Active decode in progress.
pub const LATCH_DECODING: u8 = 1;
/// Decode succeeded (terminal).
pub const LATCH_VERIFIED: u8 = 2;
/// Decode failed closed (absorbing terminal).
pub const LATCH_FAILED: u8 = 3;

impl Default for AtomicDecodeLatch {
    fn default() -> Self {
        Self::new()
    }
}

impl AtomicDecodeLatch {
    /// Creates a new latch in [`LATCH_IDLE`].
    #[cfg(not(all(test, loom)))]
    #[must_use]
    pub const fn new() -> Self {
        Self {
            state: AtomicU8::new(LATCH_IDLE),
        }
    }

    /// Creates a new latch in [`LATCH_IDLE`] under `cfg(all(test, loom))`.
    #[cfg(all(test, loom))]
    #[must_use]
    pub fn new() -> Self {
        Self {
            state: AtomicU8::new(LATCH_IDLE),
        }
    }

    /// Reads the current latch state with acquire ordering.
    #[must_use]
    pub fn state(&self) -> u8 {
        self.state.load(Ordering::Acquire)
    }

    /// Attempts `Idle -> Decoding`.
    #[must_use]
    pub fn begin(&self) -> bool {
        self.state
            .compare_exchange(
                LATCH_IDLE,
                LATCH_DECODING,
                Ordering::AcqRel,
                Ordering::Acquire,
            )
            .is_ok()
    }

    /// Marks the decode session `Verified` iff currently `Decoding`.
    #[must_use]
    pub fn finish_ok(&self) -> bool {
        self.state
            .compare_exchange(
                LATCH_DECODING,
                LATCH_VERIFIED,
                Ordering::AcqRel,
                Ordering::Acquire,
            )
            .is_ok()
    }

    /// Marks the decode session `Failed` (absorbing from `Idle` or `Decoding`).
    pub fn fail(&self) -> bool {
        loop {
            let cur = self.state.load(Ordering::Acquire);
            if cur == LATCH_FAILED || cur == LATCH_VERIFIED {
                return false;
            }
            if self
                .state
                .compare_exchange(cur, LATCH_FAILED, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
            {
                return true;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use elysian_sass_ir::NO_BARRIER;

    #[test]
    fn roundtrips_sm75_sm80_sm89_sm90_instructions() {
        let ctrl = ControlWord {
            stall: 3,
            yield_hint: false,
            write_barrier: 1,
            read_barrier: NO_BARRIER,
            wait_mask: 0x05,
            reuse_mask: 0x03,
        };
        let insts = [
            SassInstruction {
                arch: SassArch::Sm89,
                guard: PredGuard {
                    index: 0,
                    negated: false,
                    uniform: false,
                },
                opcode: SassOpcode::Ffma,
                dst: Some(SassOperand::Gpr(4)),
                src: [
                    Some(SassOperand::Gpr(1)),
                    Some(SassOperand::Gpr(2)),
                    Some(SassOperand::Gpr(3)),
                ],
                ctrl,
            },
            SassInstruction {
                arch: SassArch::Sm89,
                guard: PredGuard::ALWAYS,
                opcode: SassOpcode::Mov,
                dst: Some(SassOperand::Gpr(0)),
                src: [Some(SassOperand::Special(SpecialReg::TidX)), None, None],
                ctrl: ControlWord::default(),
            },
            SassInstruction {
                arch: SassArch::Sm89,
                guard: PredGuard::ALWAYS,
                opcode: SassOpcode::Wmma,
                dst: Some(SassOperand::Gpr(8)),
                src: [
                    Some(SassOperand::Gpr(12)),
                    Some(SassOperand::Gpr(16)),
                    Some(SassOperand::Gpr(20)),
                ],
                ctrl: ControlWord::default(),
            },
            SassInstruction {
                arch: SassArch::Sm89,
                guard: PredGuard::ALWAYS,
                opcode: SassOpcode::Exit,
                dst: None,
                src: [None, None, None],
                ctrl: ControlWord::default(),
            },
        ];

        let mut bytes = Vec::new();
        for inst in &insts {
            bytes.extend_from_slice(&encode_container(inst));
        }
        let decoded = decode_stream(SassArch::Sm89, &bytes).expect("decode sm89");
        assert_eq!(decoded.as_slice(), &insts);

        // WMMA must fail closed on SM75.
        assert_eq!(
            decode_opcode_tag(SassArch::Sm75, OPCODE_TAG_WMMA),
            Err(SassDecodeError::UnsupportedOpcode {
                arch: SassArch::Sm75,
                opcode_tag: OPCODE_TAG_WMMA,
            })
        );
        // Unknown opcode tag fails closed on every arch.
        assert_eq!(
            decode_opcode_tag(SassArch::Sm90, 0x0fff),
            Err(SassDecodeError::UnsupportedOpcode {
                arch: SassArch::Sm90,
                opcode_tag: 0x0fff,
            })
        );
    }

    #[test]
    fn rejects_truncated_misaligned_and_reserved_barrier() {
        assert_eq!(
            decode_stream(SassArch::Sm80, &[0u8; 8]),
            Err(SassDecodeError::TruncatedStream)
        );
        assert_eq!(
            decode_stream(SassArch::Sm80, &[0u8; 20]),
            Err(SassDecodeError::MisalignedStream)
        );
        let mut raw = [0u8; SASS_INST_BYTES];
        raw[0..2].copy_from_slice(&OPCODE_TAG_MOV.to_le_bytes());
        // Reserved write barrier 6 -> InvalidControlWord.
        let bad_hi = 6u64 << 5;
        raw[8..16].copy_from_slice(&bad_hi.to_le_bytes());
        assert_eq!(
            decode_inst_128(SassArch::Sm80, &raw),
            Err(SassDecodeError::InvalidControlWord)
        );
    }

    #[cfg(not(all(test, loom)))]
    #[test]
    fn latch_transitions_are_monotonic() {
        let latch = AtomicDecodeLatch::new();
        assert_eq!(latch.state(), LATCH_IDLE);
        assert!(latch.begin());
        assert!(!latch.begin());
        assert!(latch.finish_ok());
        assert!(!latch.fail());
        assert_eq!(latch.state(), LATCH_VERIFIED);
    }
}

#[cfg(all(test, loom))]
mod loom_tests {
    use super::*;
    use loom::sync::Arc;
    use loom::thread;

    #[test]
    fn loom_atomic_decode_latch_exclusive_finish_or_fail() {
        loom::model(|| {
            let latch = Arc::new(AtomicDecodeLatch::new());
            assert!(latch.begin());
            let l1 = Arc::clone(&latch);
            let l2 = Arc::clone(&latch);
            let t1 = thread::spawn(move || l1.finish_ok());
            let t2 = thread::spawn(move || l2.fail());
            let ok = t1.join().expect("t1");
            let failed = t2.join().expect("t2");
            assert_ne!(ok, failed);
            let st = latch.state();
            assert!(st == LATCH_VERIFIED || st == LATCH_FAILED);
        });
    }
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    #[kani::proof]
    fn kani_decode_inst_128_never_panics_and_output_valid() {
        let bytes: [u8; SASS_INST_BYTES] = kani::any();
        let arch_sel: u8 = kani::any();
        let arch = match arch_sel & 3 {
            0 => SassArch::Sm75,
            1 => SassArch::Sm80,
            2 => SassArch::Sm89,
            _ => SassArch::Sm90,
        };
        if let Ok(inst) = decode_inst_128(arch, &bytes) {
            assert!(inst.is_valid());
            assert_eq!(inst.arch.sm_number(), arch.sm_number());
        }
    }

    #[kani::proof]
    fn kani_unknown_opcode_tag_fails_closed() {
        let tag: u16 = kani::any();
        if let Ok(op) = decode_opcode_tag(SassArch::Sm75, tag) {
            assert!(!matches!(op, SassOpcode::Wmma));
            assert_eq!(encode_opcode_tag(op), tag);
        }
    }
}
