//! Automated differential instruction-trace verifier comparing structured
//! black-box execution traces against the clean-room formal ISA model
//! `elysian-riscv64-model` (`DAB-3465`, Milestone `M56.2`).
//!
//! All parsing and verification routines are pure, bounded, `no_std`-compatible,
//! panic-free on untrusted input, and free of `unsafe` code.

use elysian_riscv64_model::{
    DecodedInsn, PrivilegeMode, Rv64InsnClass, Rv64Reg, Rv64State, SP_ALIGN_LP64, StepOutcome,
    classify_rv64_insn, step_rv64, validate_sp_align,
};

use crate::error::OracleError;
use crate::preset::{SimpipePreset, WorkloadArch};

/// Supported differential trace JSON schema version.
pub const TRACE_SCHEMA_VERSION: u32 = 1;
/// Maximum number of trace steps accepted in a single [`TraceRecord`].
pub const MAX_TRACE_STEPS: usize = 64;
/// Maximum accepted byte length of a trace JSON payload (32 KiB).
pub const MAX_TRACE_JSON_BYTES: usize = 32_768;
/// Initial 64-bit FNV-1a offset basis used for deterministic trace digests.
pub const TRACE_FNV1A_OFFSET: u64 = 0xcbf2_9ce4_8422_2325;
/// 64-bit FNV-1a prime multiplier used for deterministic trace digests.
pub const TRACE_FNV1A_PRIME: u64 = 0x0000_0100_0000_01b3;

/// Instruction kind recorded in a differential execution trace step.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TraceInsnKind {
    /// `addi rd, rs1, imm12`.
    Addi,
    /// `add rd, rs1, rs2`.
    Add,
    /// `sub rd, rs1, rs2`.
    Sub,
    /// `lui rd, imm20`.
    Lui,
    /// `auipc rd, imm20`.
    Auipc,
    /// `jal rd, offset`.
    Jal,
    /// `beq rs1, rs2, offset`.
    Beq,
    /// `bne rs1, rs2, offset`.
    Bne,
    /// `fence` ordering barrier.
    Fence,
    /// `sfence.vma` TLB synchronization barrier.
    SfenceVma,
    /// `ecall` trap trigger.
    Ecall,
}

impl TraceInsnKind {
    /// Parses a canonical lowercase mnemonic, failing closed on unknown values.
    pub fn parse(raw: &str) -> Result<Self, OracleError> {
        match raw {
            "addi" => Ok(Self::Addi),
            "add" => Ok(Self::Add),
            "sub" => Ok(Self::Sub),
            "lui" => Ok(Self::Lui),
            "auipc" => Ok(Self::Auipc),
            "jal" => Ok(Self::Jal),
            "beq" => Ok(Self::Beq),
            "bne" => Ok(Self::Bne),
            "fence" => Ok(Self::Fence),
            "sfence.vma" => Ok(Self::SfenceVma),
            "ecall" => Ok(Self::Ecall),
            _ => Err(OracleError::InvalidMetricValue),
        }
    }

    /// Returns the canonical lowercase mnemonic string.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Addi => "addi",
            Self::Add => "add",
            Self::Sub => "sub",
            Self::Lui => "lui",
            Self::Auipc => "auipc",
            Self::Jal => "jal",
            Self::Beq => "beq",
            Self::Bne => "bne",
            Self::Fence => "fence",
            Self::SfenceVma => "sfence.vma",
            Self::Ecall => "ecall",
        }
    }

    /// Returns the expected [`Rv64InsnClass`] for this instruction kind.
    pub const fn expected_class(self) -> Rv64InsnClass {
        match self {
            Self::Addi | Self::Add | Self::Sub | Self::Lui | Self::Auipc => Rv64InsnClass::Alu,
            Self::Jal | Self::Beq | Self::Bne => Rv64InsnClass::Branch,
            Self::Fence | Self::SfenceVma => Rv64InsnClass::Barrier,
            Self::Ecall => Rv64InsnClass::Ecall,
        }
    }

    /// Returns `true` when this instruction writes its destination register `rd`.
    pub const fn writes_rd(self) -> bool {
        matches!(
            self,
            Self::Addi | Self::Add | Self::Sub | Self::Lui | Self::Auipc | Self::Jal
        )
    }

    /// Converts trace fields into a validated [`DecodedInsn`] for `elysian-riscv64-model`.
    pub const fn to_decoded(
        self,
        rd: u8,
        rs1: u8,
        rs2: u8,
        imm: i64,
    ) -> Result<DecodedInsn, OracleError> {
        let Ok(rd_reg) = Rv64Reg::new(rd) else {
            return Err(OracleError::InvalidMetricValue);
        };
        let Ok(rs1_reg) = Rv64Reg::new(rs1) else {
            return Err(OracleError::InvalidMetricValue);
        };
        let Ok(rs2_reg) = Rv64Reg::new(rs2) else {
            return Err(OracleError::InvalidMetricValue);
        };
        match self {
            Self::Addi => {
                if imm < -2048 || imm > 2047 {
                    return Err(OracleError::InvalidMetricValue);
                }
                Ok(DecodedInsn::Addi {
                    rd: rd_reg,
                    rs1: rs1_reg,
                    imm: imm as i16,
                })
            }
            Self::Add => Ok(DecodedInsn::Add {
                rd: rd_reg,
                rs1: rs1_reg,
                rs2: rs2_reg,
            }),
            Self::Sub => Ok(DecodedInsn::Sub {
                rd: rd_reg,
                rs1: rs1_reg,
                rs2: rs2_reg,
            }),
            Self::Lui => {
                if imm < 0 || imm >= (1i64 << 20) {
                    return Err(OracleError::InvalidMetricValue);
                }
                Ok(DecodedInsn::Lui {
                    rd: rd_reg,
                    imm20: imm as u32,
                })
            }
            Self::Auipc => {
                if imm < 0 || imm >= (1i64 << 20) {
                    return Err(OracleError::InvalidMetricValue);
                }
                Ok(DecodedInsn::Auipc {
                    rd: rd_reg,
                    imm20: imm as u32,
                })
            }
            Self::Jal => Ok(DecodedInsn::Jal {
                rd: rd_reg,
                offset: imm,
            }),
            Self::Beq => Ok(DecodedInsn::Beq {
                rs1: rs1_reg,
                rs2: rs2_reg,
                offset: imm,
            }),
            Self::Bne => Ok(DecodedInsn::Bne {
                rs1: rs1_reg,
                rs2: rs2_reg,
                offset: imm,
            }),
            Self::Fence => Ok(DecodedInsn::Fence),
            Self::SfenceVma => Ok(DecodedInsn::SfenceVma),
            Self::Ecall => Ok(DecodedInsn::Ecall),
        }
    }
}

/// Single observed execution step emitted by a black-box trace run.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TraceStep {
    /// Zero-based sequential step index (`0, 1, 2, ...`).
    pub seq: u64,
    /// Pre-step program counter.
    pub pc: u64,
    /// Raw 32-bit instruction encoding (`0` omits encoding-class cross-check).
    pub insn_word: u32,
    /// Decoded mnemonic kind.
    pub kind: TraceInsnKind,
    /// Destination register index (`0..32`).
    pub rd: u8,
    /// Source register 1 index (`0..32`).
    pub rs1: u8,
    /// Source register 2 index (`0..32`).
    pub rs2: u8,
    /// Signed immediate or branch offset operand.
    pub imm: i64,
    /// Observed post-step program counter.
    pub next_pc: u64,
    /// Observed post-step value in `rd` (ignored for non-register-writing ops).
    pub rd_value: u64,
    /// Observed stack pointer at step retirement (must be 16-byte aligned).
    pub sp: u64,
    /// Whether the step raised an `ecall` trap.
    pub ecall_raised: bool,
}

/// Bounded collection of sequential [`TraceStep`] entries for one oracle run.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TraceRecord {
    /// Trace JSON schema version (must equal [`TRACE_SCHEMA_VERSION`]).
    pub schema_version: u32,
    /// Abstract preset label associated with the run.
    pub preset: SimpipePreset,
    /// Workload architecture associated with the run.
    pub arch: WorkloadArch,
    /// Fixed buffer of trace steps; only `0..len` are valid.
    pub steps: [Option<TraceStep>; MAX_TRACE_STEPS],
    /// Number of valid steps stored in `steps`.
    pub len: usize,
}

/// Classification of the first divergence observed during differential verification.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TraceMismatch {
    /// All steps matched the formal ISA model.
    None,
    /// Trace contained zero steps.
    EmptyTrace,
    /// Step `seq` did not match its expected monotonic zero-based index.
    NonMonotonicSeq,
    /// Stack pointer violated LP64D 16-byte alignment.
    UnalignedSp,
    /// Observed pre-step `pc` diverged from the formal model `pc`.
    PcMismatch,
    /// Raw 32-bit `insn_word` classification disagreed with `kind`.
    InsnClassMismatch,
    /// Step operands or execution failed model decoding/stepping.
    InvalidEncoding,
    /// Observed `ecall_raised` flag disagreed with the model step outcome.
    OutcomeMismatch,
    /// Observed post-step `next_pc` diverged from the model `pc`.
    NextPcMismatch,
    /// Observed post-step `rd_value` diverged from the model register file.
    RdValueMismatch,
    /// Workload architecture is not supported by the RV64 trace verifier.
    UnsupportedArch,
}

/// Structured outcome produced by [`verify_rv64_trace`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TraceDiffReport {
    /// `true` iff every step matched the formal model with zero divergence.
    pub passed: bool,
    /// Number of steps validated before completion or first mismatch.
    pub steps_checked: usize,
    /// Zero-based index of the first diverging step, if any.
    pub first_mismatch_step: Option<usize>,
    /// Reason for the first divergence (`TraceMismatch::None` when passing).
    pub mismatch: TraceMismatch,
    /// Expected `pc` at completion or at the mismatch site.
    pub expected_pc: u64,
    /// Observed `pc` at completion or at the mismatch site.
    pub observed_pc: u64,
    /// Expected `rd` register value at completion or at the mismatch site.
    pub expected_rd_value: u64,
    /// Observed `rd` register value at completion or at the mismatch site.
    pub observed_rd_value: u64,
    /// Deterministic 64-bit FNV-1a digest of the verified architectural state.
    pub digest_fnv1a64: u64,
}

/// Returns `true` iff `seq == expected_seq` and `sp` is 16-byte aligned.
pub const fn trace_step_header_valid(seq: u64, expected_seq: u64, sp: u64) -> bool {
    seq == expected_seq && (sp & (SP_ALIGN_LP64 - 1)) == 0
}

/// Updates a running 64-bit FNV-1a hash with the little-endian bytes of `value`.
pub const fn fnv1a_update_u64(mut hash: u64, value: u64) -> u64 {
    let bytes = value.to_le_bytes();
    let mut i = 0usize;
    while i < 8 {
        hash ^= bytes[i] as u64;
        hash = hash.wrapping_mul(TRACE_FNV1A_PRIME);
        i += 1;
    }
    hash
}

/// Computes a deterministic 64-bit FNV-1a digest over a verified trace summary
/// and final RV64 architectural register state.
pub const fn trace_digest_fnv1a64(
    preset: SimpipePreset,
    arch: WorkloadArch,
    steps_checked: usize,
    state: &Rv64State,
) -> u64 {
    let mut h = TRACE_FNV1A_OFFSET;
    h = fnv1a_update_u64(h, TRACE_SCHEMA_VERSION as u64);
    h = fnv1a_update_u64(h, preset.as_u8() as u64);
    h = fnv1a_update_u64(h, arch.as_u8() as u64);
    h = fnv1a_update_u64(h, steps_checked as u64);
    h = fnv1a_update_u64(h, state.pc);
    h = fnv1a_update_u64(h, state.priv_mode as u64);
    let mut r = 0u8;
    while r < 32 {
        if let Ok(reg) = Rv64Reg::new(r) {
            h = fnv1a_update_u64(h, state.read_reg(reg));
        }
        r += 1;
    }
    h
}

fn fail_report(
    steps_checked: usize,
    step_idx: usize,
    mismatch: TraceMismatch,
    expected_pc: u64,
    observed_pc: u64,
    expected_rd_value: u64,
    observed_rd_value: u64,
) -> TraceDiffReport {
    TraceDiffReport {
        passed: false,
        steps_checked,
        first_mismatch_step: Some(step_idx),
        mismatch,
        expected_pc,
        observed_pc,
        expected_rd_value,
        observed_rd_value,
        digest_fnv1a64: 0,
    }
}

/// Verifies every step of `trace` against `elysian-riscv64-model` starting from `initial`.
///
/// Returns `Err(OracleError::InvalidMetricValue)` on schema mismatch,
/// `Err(OracleError::InvalidWorkloadArch)` on non-RV64 architectures, and
/// `Ok(TraceDiffReport)` carrying the exact first mismatch or pass digest.
pub fn verify_rv64_trace(
    trace: &TraceRecord,
    initial: Rv64State,
) -> Result<TraceDiffReport, OracleError> {
    if trace.schema_version != TRACE_SCHEMA_VERSION || trace.len > MAX_TRACE_STEPS {
        return Err(OracleError::InvalidMetricValue);
    }
    if !matches!(
        trace.arch,
        WorkloadArch::Riscv64gc | WorkloadArch::Riscv64gcv
    ) {
        return Err(OracleError::InvalidWorkloadArch);
    }
    if trace.len == 0 {
        return Ok(TraceDiffReport {
            passed: false,
            steps_checked: 0,
            first_mismatch_step: None,
            mismatch: TraceMismatch::EmptyTrace,
            expected_pc: initial.pc,
            observed_pc: initial.pc,
            expected_rd_value: 0,
            observed_rd_value: 0,
            digest_fnv1a64: 0,
        });
    }

    let mut state = initial;
    let mut idx = 0usize;
    while idx < trace.len {
        let step = trace.steps[idx].ok_or(OracleError::InvalidMetricValue)?;
        if step.seq != idx as u64 {
            return Ok(fail_report(
                idx,
                idx,
                TraceMismatch::NonMonotonicSeq,
                state.pc,
                step.pc,
                0,
                step.rd_value,
            ));
        }
        if validate_sp_align(step.sp).is_err() {
            return Ok(fail_report(
                idx,
                idx,
                TraceMismatch::UnalignedSp,
                state.pc,
                step.pc,
                0,
                step.rd_value,
            ));
        }
        if step.pc != state.pc {
            return Ok(fail_report(
                idx,
                idx,
                TraceMismatch::PcMismatch,
                state.pc,
                step.pc,
                0,
                step.rd_value,
            ));
        }
        if step.insn_word != 0 && classify_rv64_insn(step.insn_word) != step.kind.expected_class() {
            return Ok(fail_report(
                idx,
                idx,
                TraceMismatch::InsnClassMismatch,
                state.pc,
                step.pc,
                0,
                step.rd_value,
            ));
        }
        let Ok(decoded) = step.kind.to_decoded(step.rd, step.rs1, step.rs2, step.imm) else {
            return Ok(fail_report(
                idx,
                idx,
                TraceMismatch::InvalidEncoding,
                state.pc,
                step.pc,
                0,
                step.rd_value,
            ));
        };
        let Ok(outcome) = step_rv64(&mut state, decoded) else {
            return Ok(fail_report(
                idx,
                idx,
                TraceMismatch::InvalidEncoding,
                state.pc,
                step.next_pc,
                0,
                step.rd_value,
            ));
        };
        let model_ecall = matches!(outcome, StepOutcome::Ecall(_));
        if model_ecall != step.ecall_raised {
            return Ok(fail_report(
                idx,
                idx,
                TraceMismatch::OutcomeMismatch,
                state.pc,
                step.next_pc,
                0,
                step.rd_value,
            ));
        }
        if state.pc != step.next_pc {
            return Ok(fail_report(
                idx,
                idx,
                TraceMismatch::NextPcMismatch,
                state.pc,
                step.next_pc,
                0,
                step.rd_value,
            ));
        }
        if step.kind.writes_rd() {
            let Ok(rd_reg) = Rv64Reg::new(step.rd) else {
                return Ok(fail_report(
                    idx,
                    idx,
                    TraceMismatch::InvalidEncoding,
                    state.pc,
                    step.next_pc,
                    0,
                    step.rd_value,
                ));
            };
            let expected_rd = state.read_reg(rd_reg);
            if expected_rd != step.rd_value {
                return Ok(fail_report(
                    idx,
                    idx,
                    TraceMismatch::RdValueMismatch,
                    state.pc,
                    step.next_pc,
                    expected_rd,
                    step.rd_value,
                ));
            }
        }
        idx += 1;
    }

    let digest = trace_digest_fnv1a64(trace.preset, trace.arch, trace.len, &state);
    Ok(TraceDiffReport {
        passed: true,
        steps_checked: trace.len,
        first_mismatch_step: None,
        mismatch: TraceMismatch::None,
        expected_pc: state.pc,
        observed_pc: state.pc,
        expected_rd_value: 0,
        observed_rd_value: 0,
        digest_fnv1a64: digest,
    })
}

/// Builds a canonical `Rv64State` for User-mode trace verification at `pc`.
pub const fn user_initial_state(pc: u64) -> Result<Rv64State, OracleError> {
    match Rv64State::new(pc, PrivilegeMode::User) {
        Ok(s) => Ok(s),
        Err(_) => Err(OracleError::InvalidMetricValue),
    }
}

struct TraceJsonCursor<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> TraceJsonCursor<'a> {
    fn new(bytes: &'a [u8]) -> Result<Self, OracleError> {
        if bytes.is_empty() || bytes.len() > MAX_TRACE_JSON_BYTES {
            return Err(OracleError::InvalidJson);
        }
        for &b in bytes {
            if b == 0 || (b < 0x20 && !matches!(b, b'\n' | b'\r' | b'\t')) {
                return Err(OracleError::InvalidJson);
            }
        }
        Ok(Self { bytes, pos: 0 })
    }

    fn skip_ws(&mut self) {
        while self.pos < self.bytes.len() {
            match self.bytes[self.pos] {
                b' ' | b'\n' | b'\r' | b'\t' => self.pos += 1,
                _ => break,
            }
        }
    }

    fn peek(&mut self) -> Option<u8> {
        self.skip_ws();
        self.bytes.get(self.pos).copied()
    }

    fn expect_byte(&mut self, expected: u8) -> Result<(), OracleError> {
        self.skip_ws();
        if self.bytes.get(self.pos).copied() != Some(expected) {
            return Err(OracleError::InvalidJson);
        }
        self.pos += 1;
        Ok(())
    }

    fn expect_eof(&mut self) -> Result<(), OracleError> {
        self.skip_ws();
        if self.pos != self.bytes.len() {
            return Err(OracleError::InvalidJson);
        }
        Ok(())
    }

    fn read_str(&mut self) -> Result<&'a str, OracleError> {
        self.expect_byte(b'"')?;
        let start = self.pos;
        while self.pos < self.bytes.len() {
            let b = self.bytes[self.pos];
            if b == b'"' {
                let s = core::str::from_utf8(&self.bytes[start..self.pos])
                    .map_err(|_| OracleError::InvalidJson)?;
                self.pos += 1;
                return Ok(s);
            }
            if b < 0x20 || b == b'\\' {
                return Err(OracleError::InvalidJson);
            }
            self.pos += 1;
        }
        Err(OracleError::InvalidJson)
    }

    fn read_u64(&mut self) -> Result<u64, OracleError> {
        self.skip_ws();
        let start = self.pos;
        while self.pos < self.bytes.len() && self.bytes[self.pos].is_ascii_digit() {
            self.pos += 1;
        }
        if self.pos == start {
            return Err(OracleError::InvalidJson);
        }
        let s = core::str::from_utf8(&self.bytes[start..self.pos])
            .map_err(|_| OracleError::InvalidJson)?;
        if s.len() > 1 && s.starts_with('0') {
            return Err(OracleError::InvalidJson);
        }
        s.parse::<u64>().map_err(|_| OracleError::IntegerOverflow)
    }

    fn read_i64(&mut self) -> Result<i64, OracleError> {
        self.skip_ws();
        let start = self.pos;
        if self.bytes.get(self.pos).copied() == Some(b'-') {
            self.pos += 1;
        }
        let digits_start = self.pos;
        while self.pos < self.bytes.len() && self.bytes[self.pos].is_ascii_digit() {
            self.pos += 1;
        }
        if self.pos == digits_start {
            return Err(OracleError::InvalidJson);
        }
        let s = core::str::from_utf8(&self.bytes[start..self.pos])
            .map_err(|_| OracleError::InvalidJson)?;
        s.parse::<i64>().map_err(|_| OracleError::IntegerOverflow)
    }

    fn read_bool(&mut self) -> Result<bool, OracleError> {
        self.skip_ws();
        if self.bytes[self.pos..].starts_with(b"true") {
            self.pos += 4;
            return Ok(true);
        }
        if self.bytes[self.pos..].starts_with(b"false") {
            self.pos += 5;
            return Ok(false);
        }
        Err(OracleError::InvalidJson)
    }
}

fn mark_seen(seen: &mut u32, bit: u32) -> Result<(), OracleError> {
    if (*seen & bit) != 0 {
        return Err(OracleError::DuplicateKey);
    }
    *seen |= bit;
    Ok(())
}

fn parse_trace_step(cur: &mut TraceJsonCursor<'_>) -> Result<TraceStep, OracleError> {
    cur.expect_byte(b'{')?;
    let mut seen = 0u32;
    let mut seq = 0u64;
    let mut pc = 0u64;
    let mut insn_word = 0u32;
    let mut kind = TraceInsnKind::Addi;
    let mut rd = 0u8;
    let mut rs1 = 0u8;
    let mut rs2 = 0u8;
    let mut imm = 0i64;
    let mut next_pc = 0u64;
    let mut rd_value = 0u64;
    let mut sp = 0u64;
    let mut ecall_raised = false;

    const ALL_STEP_BITS: u32 = (1 << 12) - 1;
    let mut first = true;
    loop {
        if cur.peek() == Some(b'}') {
            cur.expect_byte(b'}')?;
            break;
        }
        if !first {
            cur.expect_byte(b',')?;
        }
        first = false;
        let key = cur.read_str()?;
        cur.expect_byte(b':')?;
        match key {
            "seq" => {
                mark_seen(&mut seen, 1 << 0)?;
                seq = cur.read_u64()?;
            }
            "pc" => {
                mark_seen(&mut seen, 1 << 1)?;
                pc = cur.read_u64()?;
            }
            "insn_word" => {
                mark_seen(&mut seen, 1 << 2)?;
                let raw = cur.read_u64()?;
                insn_word = u32::try_from(raw).map_err(|_| OracleError::InvalidMetricValue)?;
            }
            "kind" => {
                mark_seen(&mut seen, 1 << 3)?;
                kind = TraceInsnKind::parse(cur.read_str()?)?;
            }
            "rd" => {
                mark_seen(&mut seen, 1 << 4)?;
                let raw = cur.read_u64()?;
                rd = u8::try_from(raw).map_err(|_| OracleError::InvalidMetricValue)?;
            }
            "rs1" => {
                mark_seen(&mut seen, 1 << 5)?;
                let raw = cur.read_u64()?;
                rs1 = u8::try_from(raw).map_err(|_| OracleError::InvalidMetricValue)?;
            }
            "rs2" => {
                mark_seen(&mut seen, 1 << 6)?;
                let raw = cur.read_u64()?;
                rs2 = u8::try_from(raw).map_err(|_| OracleError::InvalidMetricValue)?;
            }
            "imm" => {
                mark_seen(&mut seen, 1 << 7)?;
                imm = cur.read_i64()?;
            }
            "next_pc" => {
                mark_seen(&mut seen, 1 << 8)?;
                next_pc = cur.read_u64()?;
            }
            "rd_value" => {
                mark_seen(&mut seen, 1 << 9)?;
                rd_value = cur.read_u64()?;
            }
            "sp" => {
                mark_seen(&mut seen, 1 << 10)?;
                sp = cur.read_u64()?;
            }
            "ecall_raised" => {
                mark_seen(&mut seen, 1 << 11)?;
                ecall_raised = cur.read_bool()?;
            }
            _ => return Err(OracleError::UnknownField),
        }
    }
    if seen != ALL_STEP_BITS {
        return Err(OracleError::MissingField);
    }
    Ok(TraceStep {
        seq,
        pc,
        insn_word,
        kind,
        rd,
        rs1,
        rs2,
        imm,
        next_pc,
        rd_value,
        sp,
        ecall_raised,
    })
}

/// Parses a strict bounded differential trace JSON payload into a [`TraceRecord`].
///
/// Rejects oversized payloads, control bytes, escaped strings, duplicate keys,
/// unknown keys, missing required fields, trailing bytes, and more than
/// [`MAX_TRACE_STEPS`] entries.
pub fn parse_trace_json(bytes: &[u8]) -> Result<TraceRecord, OracleError> {
    let mut cur = TraceJsonCursor::new(bytes)?;
    cur.expect_byte(b'{')?;
    let mut seen = 0u32;
    let mut schema_version = 0u32;
    let mut preset = SimpipePreset::Teaching5Stage;
    let mut arch = WorkloadArch::Riscv64gc;
    let mut steps = [None; MAX_TRACE_STEPS];
    let mut len = 0usize;

    const ALL_TOP_BITS: u32 = (1 << 4) - 1;
    let mut first = true;
    loop {
        if cur.peek() == Some(b'}') {
            cur.expect_byte(b'}')?;
            break;
        }
        if !first {
            cur.expect_byte(b',')?;
        }
        first = false;
        let key = cur.read_str()?;
        cur.expect_byte(b':')?;
        match key {
            "schema_version" => {
                mark_seen(&mut seen, 1 << 0)?;
                let raw = cur.read_u64()?;
                schema_version = u32::try_from(raw).map_err(|_| OracleError::InvalidMetricValue)?;
            }
            "preset" => {
                mark_seen(&mut seen, 1 << 1)?;
                preset = SimpipePreset::parse(cur.read_str()?)?;
            }
            "arch" => {
                mark_seen(&mut seen, 1 << 2)?;
                arch = WorkloadArch::parse(cur.read_str()?)?;
            }
            "steps" => {
                mark_seen(&mut seen, 1 << 3)?;
                cur.expect_byte(b'[')?;
                let mut sfirst = true;
                loop {
                    if cur.peek() == Some(b']') {
                        cur.expect_byte(b']')?;
                        break;
                    }
                    if !sfirst {
                        cur.expect_byte(b',')?;
                    }
                    sfirst = false;
                    if len >= MAX_TRACE_STEPS {
                        return Err(OracleError::InvalidMetricValue);
                    }
                    steps[len] = Some(parse_trace_step(&mut cur)?);
                    len += 1;
                }
            }
            _ => return Err(OracleError::UnknownField),
        }
    }
    cur.expect_eof()?;
    if seen != ALL_TOP_BITS {
        return Err(OracleError::MissingField);
    }
    Ok(TraceRecord {
        schema_version,
        preset,
        arch,
        steps,
        len,
    })
}
