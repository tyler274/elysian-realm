//! Self-contained synthesis IR bridge decoupling `elysian-synth` from RTL
//! frontends (`DAB-1438`, Milestone M25.2).

use alloc::vec::Vec;

/// Maximum number of combinational IR nodes accepted per design (DoS bound).
pub const MAX_IR_NODES: usize = 4096;
/// Maximum number of primary inputs accepted per design.
pub const MAX_INPUTS: usize = 64;
/// Maximum number of primary outputs accepted per design.
pub const MAX_OUTPUTS: usize = 64;
/// Maximum number of MAC/multiply patterns accepted per design.
pub const MAX_MAC_PATTERNS: usize = 64;
/// Maximum number of memory/BRAM patterns accepted per design.
pub const MAX_BRAM_PATTERNS: usize = 64;
/// Maximum number of primary inputs supported by exhaustive truth-table check.
pub const MAX_EQUIV_INPUTS: usize = 12;

/// Fail-closed error returned by `elysian-synth` validation, optimization, or
/// technology mapping passes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SynthError {
    /// Design exceeded [`MAX_IR_NODES`].
    TooManyNodes,
    /// Design exceeded [`MAX_INPUTS`].
    TooManyInputs,
    /// Design exceeded [`MAX_OUTPUTS`].
    TooManyOutputs,
    /// Design exceeded [`MAX_MAC_PATTERNS`] or [`MAX_BRAM_PATTERNS`].
    TooManyPatterns,
    /// A node reference index is out of range or violates topological order.
    InvalidNodeRef,
    /// A primary input index is out of range.
    InvalidInputIndex,
    /// Requested `K`-LUT arity is outside `2..=6`.
    InvalidLutK,
    /// A `DSP48E2` or `BRAM` pattern has invalid bit/address widths.
    InvalidPattern,
    /// Input count exceeded [`MAX_EQUIV_INPUTS`] for exhaustive equivalence.
    TooManyEquivInputs,
    /// Truth-table equivalence check found a mismatch.
    EquivalenceMismatch,
    /// Arithmetic overflow detected while computing tile or capacity bounds.
    Overflow,
}

/// Combinational logic primitive emitted by an RTL frontend adapter.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NetSignal {
    /// Constant logic `0`.
    Const0,
    /// Constant logic `1`.
    Const1,
    /// Primary input `idx` (`idx < input_count`).
    Input(u32),
    /// Logical negation of an earlier node.
    Not(u32),
    /// Two-input AND of earlier nodes.
    And(u32, u32),
    /// Two-input OR of earlier nodes.
    Or(u32, u32),
    /// Two-input XOR of earlier nodes.
    Xor(u32, u32),
    /// 2:1 multiplexer: `if sel { if_true } else { if_false }`.
    Mux {
        /// Selector node index.
        sel: u32,
        /// Node index chosen when `sel == 1`.
        if_true: u32,
        /// Node index chosen when `sel == 0`.
        if_false: u32,
    },
    /// Three-input majority gate (`MIG` primitive): `1` when at least two inputs are `1`.
    Maj3(u32, u32, u32),
}

/// Arithmetic multiply-accumulate pattern candidate for `DSP48E2` inference.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MacPattern {
    /// Unique identifier for netlist emission.
    pub id: u32,
    /// Width of multiplicand `A` in bits.
    pub a_width: u16,
    /// Width of multiplicand `B` in bits.
    pub b_width: u16,
    /// Accumulator/output width in bits.
    pub acc_width: u16,
    /// `true` if the pattern includes post-multiply addition/accumulation.
    pub has_add: bool,
    /// `true` if the pattern includes a pipeline output register.
    pub has_pipeline_reg: bool,
}

/// Memory array pattern candidate for `LUTRAM`/`BRAM` inference.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BramPattern {
    /// Unique identifier for netlist emission.
    pub id: u32,
    /// Address bus width in bits (`1..=16`).
    pub addr_width: u16,
    /// Word data width in bits (`1..=72`).
    pub data_width: u16,
    /// `true` for dual-port access.
    pub dual_port: bool,
    /// `true` for synchronous registered read output.
    pub sync_read: bool,
}

/// Trait allowing external RTL IR crates (such as `elysian-eda-ir`) to lower
/// directly into [`SynthDesign`] without introducing a hard dependency cycle.
pub trait SynthInputIr {
    /// Lowers the frontend representation into a validated [`SynthDesign`].
    fn lower_to_synth_design(&self) -> Result<SynthDesign, SynthError>;
}

/// Bounded, topologically ordered combinational + macro-pattern synthesis input.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SynthDesign {
    /// Number of primary inputs (`<= MAX_INPUTS`).
    pub input_count: usize,
    /// Topologically ordered combinational nodes (references strictly `< idx`).
    pub nodes: Vec<NetSignal>,
    /// Indices into `nodes` driving primary outputs.
    pub outputs: Vec<u32>,
    /// Candidate `DSP48E2` multiply-accumulate patterns.
    pub mac_patterns: Vec<MacPattern>,
    /// Candidate `BRAM`/`LUTRAM` memory patterns.
    pub bram_patterns: Vec<BramPattern>,
}

impl SynthDesign {
    /// Validates all DoS bounds, input indices, and acyclic topological order.
    pub fn validate(&self) -> Result<(), SynthError> {
        if self.input_count > MAX_INPUTS {
            return Err(SynthError::TooManyInputs);
        }
        if self.nodes.len() > MAX_IR_NODES {
            return Err(SynthError::TooManyNodes);
        }
        if self.outputs.len() > MAX_OUTPUTS {
            return Err(SynthError::TooManyOutputs);
        }
        if self.mac_patterns.len() > MAX_MAC_PATTERNS
            || self.bram_patterns.len() > MAX_BRAM_PATTERNS
        {
            return Err(SynthError::TooManyPatterns);
        }

        for (idx, sig) in self.nodes.iter().enumerate() {
            let check_ref = |r: u32| -> Result<(), SynthError> {
                let ru = usize::try_from(r).map_err(|_| SynthError::InvalidNodeRef)?;
                if ru >= idx {
                    return Err(SynthError::InvalidNodeRef);
                }
                Ok(())
            };
            match *sig {
                NetSignal::Const0 | NetSignal::Const1 => {}
                NetSignal::Input(i) => {
                    let iu = usize::try_from(i).map_err(|_| SynthError::InvalidInputIndex)?;
                    if iu >= self.input_count {
                        return Err(SynthError::InvalidInputIndex);
                    }
                }
                NetSignal::Not(a) => check_ref(a)?,
                NetSignal::And(a, b) | NetSignal::Or(a, b) | NetSignal::Xor(a, b) => {
                    check_ref(a)?;
                    check_ref(b)?;
                }
                NetSignal::Mux {
                    sel,
                    if_true,
                    if_false,
                } => {
                    check_ref(sel)?;
                    check_ref(if_true)?;
                    check_ref(if_false)?;
                }
                NetSignal::Maj3(a, b, c) => {
                    check_ref(a)?;
                    check_ref(b)?;
                    check_ref(c)?;
                }
            }
        }

        for &out in &self.outputs {
            let ou = usize::try_from(out).map_err(|_| SynthError::InvalidNodeRef)?;
            if ou >= self.nodes.len() {
                return Err(SynthError::InvalidNodeRef);
            }
        }

        Ok(())
    }

    /// Evaluates every primary output bit for a packed input assignment `in_bits`
    /// (`bit i` holds primary input `i`), returning a `u64` output mask.
    pub fn eval_bits(&self, in_bits: u64) -> Result<u64, SynthError> {
        self.validate()?;
        let mut vals: Vec<bool> = Vec::with_capacity(self.nodes.len());
        for sig in &self.nodes {
            let v = match *sig {
                NetSignal::Const0 => false,
                NetSignal::Const1 => true,
                NetSignal::Input(i) => ((in_bits >> i) & 1) != 0,
                NetSignal::Not(a) => !vals[a as usize],
                NetSignal::And(a, b) => vals[a as usize] && vals[b as usize],
                NetSignal::Or(a, b) => vals[a as usize] || vals[b as usize],
                NetSignal::Xor(a, b) => vals[a as usize] ^ vals[b as usize],
                NetSignal::Mux {
                    sel,
                    if_true,
                    if_false,
                } => {
                    if vals[sel as usize] {
                        vals[if_true as usize]
                    } else {
                        vals[if_false as usize]
                    }
                }
                NetSignal::Maj3(a, b, c) => {
                    let count = u8::from(vals[a as usize])
                        + u8::from(vals[b as usize])
                        + u8::from(vals[c as usize]);
                    count >= 2
                }
            };
            vals.push(v);
        }

        let mut out_bits = 0u64;
        for (idx, &o) in self.outputs.iter().enumerate() {
            if vals[o as usize] {
                out_bits |= 1u64 << idx;
            }
        }
        Ok(out_bits)
    }
}

impl SynthInputIr for SynthDesign {
    fn lower_to_synth_design(&self) -> Result<SynthDesign, SynthError> {
        self.validate()?;
        Ok(self.clone())
    }
}
