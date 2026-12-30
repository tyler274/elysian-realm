//! Clean-room `#![no_std]` + `alloc`, `#![forbid(unsafe_code)]`,
//! `#![warn(missing_docs)]` SASS-to-SPIR-V 1.6 lifter (`DAB-1606`).
//!
//! Consumes typed SM75/SM80/SM89/SM90 instructions produced by
//! `elysian-sass-ir` and `elysian-sass-decode`, builds a bounded structured CFG
//! with `BSSY`/`BSYNC` reconvergence, constructs SSA form with value and
//! predicate phi nodes, performs checked Buffer Device Address (BDA) and
//! `Workgroup` shared-memory lowering, and emits SPIR-V 1.6 modules targeting
//! Vulkan 1.3.

#![no_std]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

extern crate alloc;

pub mod cfg;
pub mod spirv_emit;
pub mod ssa;

#[cfg(kani)]
mod kani_proofs;

use alloc::vec::Vec;
#[cfg(not(all(test, loom)))]
use core::sync::atomic::{AtomicU8, Ordering};
#[cfg(all(test, loom))]
use loom::sync::atomic::{AtomicU8, Ordering};

use elysian_sass_decode::{SassDecodeError, decode_stream};
use elysian_sass_ir::{SassArch, SassInstruction, SassOpcode};

pub use cfg::{
    BasicBlock, BlockId, ControlFlowGraph, ReconvergencePoint, StructuredRegion, Terminator,
    build_cfg, check_structured_depth_push,
};
pub use spirv_emit::{emit_spirv_1_6, encode_op, encode_spirv_header};
pub use ssa::{
    SsaBlock, SsaId, SsaModule, SsaOp, SsaPhi, SsaTerminator, SsaType, build_ssa, check_bda_offset,
    check_workgroup_offset,
};

/// SPIR-V magic number (`0x07230203`), matching `elysian-cuda-vk-core::spirv`.
pub const SPIRV_MAGIC: u32 = 0x0723_0203;
/// SPIR-V 1.6 version word (`0x00010600`, Vulkan 1.3 default), matching
/// `elysian-cuda-vk-core::spirv`.
pub const SPIRV_VERSION_1_6: u32 = 0x0001_0600;
/// Generator magic (`"ELYS"`), matching `elysian-cuda-vk-core::spirv`.
pub const SPIRV_GENERATOR_ELYSIA: u32 = 0x454C_5953;
/// Maximum permitted nested structured control-flow depth, matching
/// `elysian-cuda-vk-core::spirv`.
pub const MAX_STRUCTURED_CFG_DEPTH: u32 = 64;
/// Maximum basic blocks permitted in a single lifted kernel.
pub const MAX_CFG_BLOCKS: usize = 4_096;
/// Maximum `Workgroup` shared memory bytes permitted per lifted kernel (48 KiB).
pub const MAX_WORKGROUP_BYTES: u32 = 49_152;
/// Default compute workgroup dimensions (`[64, 1, 1]`).
pub const DEFAULT_LOCAL_SIZE: [u32; 3] = [64, 1, 1];

/// Options controlling SASS-to-SPIR-V 1.6 lifting.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LiftOptions {
    /// Compute workgroup dimensions `[x, y, z]`.
    pub local_size: [u32; 3],
    /// Declared `Workgroup` shared memory bytes (`0` if unused, multiple of `4`).
    pub shared_bytes: u32,
    /// When `true`, emit `PhysicalStorageBuffer64` checked BDA lowering;
    /// otherwise emit `Logical` `StorageBuffer` descriptor lowering.
    pub use_bda: bool,
}

impl Default for LiftOptions {
    fn default() -> Self {
        Self {
            local_size: DEFAULT_LOCAL_SIZE,
            shared_bytes: 0,
            use_bda: false,
        }
    }
}

/// Fail-closed diagnostics returned by the SASS-to-SPIR-V 1.6 lifter.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LiftError {
    /// Input instruction stream was empty.
    EmptyStream,
    /// Underlying 128-bit container decode failed.
    Decode(SassDecodeError),
    /// CFG exceeded [`MAX_CFG_BLOCKS`].
    TooManyBlocks {
        /// Observed basic-block count.
        count: usize,
        /// Configured upper bound.
        limit: usize,
    },
    /// Branch or `BSSY` target offset was misaligned, overflowed, or out of range.
    InvalidBranchTarget {
        /// Source instruction index.
        pc: usize,
        /// Relative byte offset operand.
        rel_offset: i32,
    },
    /// Encountered an unmatched `BSSY` reconvergence token.
    UnmatchedBssy {
        /// Block containing the unmatched `BSSY`.
        block: u32,
        /// Barrier token register index (`0xff` if missing/invalid).
        token_reg: u8,
    },
    /// Encountered an unmatched or mismatched `BSYNC` reconvergence token.
    UnmatchedBsync {
        /// Block containing the unmatched `BSYNC`.
        block: u32,
        /// Barrier token register index (`0xff` if missing/invalid).
        token_reg: u8,
    },
    /// Detected an irreducible control-flow cycle whose target does not dominate the back-edge source.
    IrreducibleCfg {
        /// Back-edge source block.
        from_block: u32,
        /// Non-dominating cycle target block.
        to_block: u32,
    },
    /// Structured control-flow nesting exceeded [`MAX_STRUCTURED_CFG_DEPTH`].
    StructuredCfgDepthExceeded {
        /// Observed nesting depth.
        depth: u32,
        /// Enforced limit (`64`).
        limit: u32,
    },
    /// Encountered an unsupported tensor/matrix opcode (`WMMA`) without a lowered path.
    UnsupportedTensorOp {
        /// Target architecture.
        arch: SassArch,
        /// Unsupported opcode.
        opcode: SassOpcode,
    },
    /// Declared `Workgroup` shared-memory size is misaligned or exceeds [`MAX_WORKGROUP_BYTES`].
    InvalidWorkgroupSize {
        /// Requested byte size.
        shared_bytes: u32,
        /// Maximum supported byte size.
        limit: u32,
    },
    /// Static `Workgroup` load/store offset exceeded declared shared memory or was unaligned.
    WorkgroupOutOfBounds {
        /// Instruction index of the invalid access.
        pc: usize,
        /// Requested byte offset.
        offset: u32,
        /// Declared shared memory size.
        shared_bytes: u32,
    },
    /// Static global/BDA memory access offset was negative or unaligned.
    MisalignedMemoryAccess {
        /// Instruction index of the misaligned access.
        pc: usize,
        /// Invalid signed byte offset.
        offset: i64,
    },
    /// Internal SPIR-V emission invariant failed.
    EmissionError(&'static str),
}

impl From<SassDecodeError> for LiftError {
    fn from(err: SassDecodeError) -> Self {
        Self::Decode(err)
    }
}

/// Complete lifted output and structural telemetry for a SASS kernel.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LiftedModule {
    /// Emitted SPIR-V 1.6 word stream.
    pub spirv_words: Vec<u32>,
    /// Recovered CFG metadata.
    pub cfg: ControlFlowGraph,
    /// Lowered SSA module metadata.
    pub ssa: SsaModule,
}

impl LiftedModule {
    /// Returns the emitted SPIR-V 1.6 module as little-endian bytes.
    #[must_use]
    pub fn spirv_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(self.spirv_words.len() * 4);
        for &w in &self.spirv_words {
            out.extend_from_slice(&w.to_le_bytes());
        }
        out
    }

    /// Returns `true` iff the emitted word stream carries a valid SPIR-V 1.6 header.
    #[must_use]
    pub fn has_valid_spirv_1_6_header(&self) -> bool {
        self.spirv_words.len() >= 5
            && self.spirv_words[0] == SPIRV_MAGIC
            && self.spirv_words[1] == SPIRV_VERSION_1_6
            && self.spirv_words[2] == SPIRV_GENERATOR_ELYSIA
            && self.spirv_words[3] >= 1
            && self.spirv_words[4] == 0
    }
}

/// Lifts a slice of decoded [`SassInstruction`] values into a SPIR-V 1.6 module.
pub fn lift_instructions(
    arch: SassArch,
    insts: &[SassInstruction],
    opts: LiftOptions,
) -> Result<LiftedModule, LiftError> {
    let cfg = build_cfg(insts)?;
    let ssa = build_ssa(arch, insts, &cfg, opts)?;
    let spirv_words = emit_spirv_1_6(&cfg, &ssa, opts)?;
    Ok(LiftedModule {
        spirv_words,
        cfg,
        ssa,
    })
}

/// Decodes a raw 128-bit SASS instruction container stream and lifts it to SPIR-V 1.6.
pub fn lift_stream(
    arch: SassArch,
    bytes: &[u8],
    opts: LiftOptions,
) -> Result<LiftedModule, LiftError> {
    let insts = decode_stream(arch, bytes)?;
    lift_instructions(arch, &insts, opts)
}

/// Lift lifecycle state: Idle.
pub const LIFT_IDLE: u8 = 0;
/// Lift lifecycle state: Lifting in progress.
pub const LIFT_RUNNING: u8 = 1;
/// Lift lifecycle state: Emitted valid SPIR-V 1.6 (terminal).
pub const LIFT_EMITTED: u8 = 2;
/// Lift lifecycle state: Failed closed (absorbing terminal).
pub const LIFT_FAILED: u8 = 3;

/// Monotonic atomic lift session latch (`Idle -> Running -> Emitted | Failed`).
pub struct AtomicLiftLatch {
    state: AtomicU8,
}

impl Default for AtomicLiftLatch {
    fn default() -> Self {
        Self::new()
    }
}

impl AtomicLiftLatch {
    /// Creates a new latch in [`LIFT_IDLE`].
    #[cfg(not(all(test, loom)))]
    #[must_use]
    pub const fn new() -> Self {
        Self {
            state: AtomicU8::new(LIFT_IDLE),
        }
    }

    /// Creates a new latch in [`LIFT_IDLE`] under `cfg(all(test, loom))`.
    #[cfg(all(test, loom))]
    #[must_use]
    pub fn new() -> Self {
        Self {
            state: AtomicU8::new(LIFT_IDLE),
        }
    }

    /// Reads the current latch state with acquire ordering.
    #[must_use]
    pub fn state(&self) -> u8 {
        self.state.load(Ordering::Acquire)
    }

    /// Attempts `Idle -> Running`.
    #[must_use]
    pub fn begin(&self) -> bool {
        self.state
            .compare_exchange(LIFT_IDLE, LIFT_RUNNING, Ordering::AcqRel, Ordering::Acquire)
            .is_ok()
    }

    /// Marks the session `Emitted` iff currently `Running`.
    #[must_use]
    pub fn finish_ok(&self) -> bool {
        self.state
            .compare_exchange(
                LIFT_RUNNING,
                LIFT_EMITTED,
                Ordering::AcqRel,
                Ordering::Acquire,
            )
            .is_ok()
    }

    /// Marks the session `Failed` (absorbing from `Idle` or `Running`).
    pub fn fail(&self) -> bool {
        loop {
            let cur = self.state.load(Ordering::Acquire);
            if cur == LIFT_FAILED || cur == LIFT_EMITTED {
                return false;
            }
            if self
                .state
                .compare_exchange(cur, LIFT_FAILED, Ordering::AcqRel, Ordering::Acquire)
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
    use elysian_sass_ir::{ControlWord, PredGuard, SassOperand, SpecialReg};

    fn mk(
        opcode: SassOpcode,
        dst: Option<SassOperand>,
        src: [Option<SassOperand>; 3],
    ) -> SassInstruction {
        SassInstruction {
            arch: SassArch::Sm89,
            guard: PredGuard::ALWAYS,
            opcode,
            dst,
            src,
            ctrl: ControlWord::default(),
        }
    }

    #[test]
    fn lifts_straight_line_alu_and_fma() {
        let insts = [
            mk(
                SassOpcode::Mov,
                Some(SassOperand::Gpr(0)),
                [Some(SassOperand::Special(SpecialReg::TidX)), None, None],
            ),
            mk(
                SassOpcode::Imad,
                Some(SassOperand::Gpr(1)),
                [
                    Some(SassOperand::Gpr(0)),
                    Some(SassOperand::Imm32(4)),
                    Some(SassOperand::Imm32(0)),
                ],
            ),
            mk(
                SassOpcode::Ffma,
                Some(SassOperand::Gpr(2)),
                [
                    Some(SassOperand::Gpr(0)),
                    Some(SassOperand::Gpr(0)),
                    Some(SassOperand::Imm32(1)),
                ],
            ),
            mk(SassOpcode::Exit, None, [None, None, None]),
        ];
        let lifted =
            lift_instructions(SassArch::Sm89, &insts, LiftOptions::default()).expect("lift");
        assert!(lifted.has_valid_spirv_1_6_header());
        assert_eq!(lifted.cfg.reachable_block_count(), 1);
    }

    #[test]
    fn rejects_wmma_tensor_op_with_explicit_diagnostic() {
        let insts = [
            mk(
                SassOpcode::Wmma,
                Some(SassOperand::Gpr(8)),
                [
                    Some(SassOperand::Gpr(12)),
                    Some(SassOperand::Gpr(16)),
                    Some(SassOperand::Gpr(20)),
                ],
            ),
            mk(SassOpcode::Exit, None, [None, None, None]),
        ];
        assert_eq!(
            lift_instructions(SassArch::Sm89, &insts, LiftOptions::default()),
            Err(LiftError::UnsupportedTensorOp {
                arch: SassArch::Sm89,
                opcode: SassOpcode::Wmma,
            })
        );
    }

    #[test]
    fn rejects_depth_over_64() {
        assert_eq!(check_structured_depth_push(63), Some(64));
        assert_eq!(check_structured_depth_push(64), None);
        let mut insts = Vec::new();
        for _ in 0..65 {
            insts.push(mk(
                SassOpcode::Bssy,
                Some(SassOperand::Gpr(0)),
                [Some(SassOperand::RelOffset(16)), None, None],
            ));
        }
        insts.push(mk(SassOpcode::Exit, None, [None, None, None]));
        assert_eq!(
            build_cfg(&insts),
            Err(LiftError::StructuredCfgDepthExceeded {
                depth: 65,
                limit: MAX_STRUCTURED_CFG_DEPTH,
            })
        );
    }

    #[test]
    fn rejects_workgroup_oob_and_misaligned_global() {
        let bad_wg = [
            mk(
                SassOpcode::Lds,
                Some(SassOperand::Gpr(0)),
                [Some(SassOperand::Imm32(64)), None, None],
            ),
            mk(SassOpcode::Exit, None, [None, None, None]),
        ];
        assert_eq!(
            lift_instructions(
                SassArch::Sm89,
                &bad_wg,
                LiftOptions {
                    shared_bytes: 64,
                    ..LiftOptions::default()
                },
            ),
            Err(LiftError::WorkgroupOutOfBounds {
                pc: 0,
                offset: 64,
                shared_bytes: 64,
            })
        );

        let bad_align = [
            mk(
                SassOpcode::Ldg,
                Some(SassOperand::Gpr(0)),
                [Some(SassOperand::Imm32(6)), None, None],
            ),
            mk(SassOpcode::Exit, None, [None, None, None]),
        ];
        assert_eq!(
            lift_instructions(SassArch::Sm89, &bad_align, LiftOptions::default()),
            Err(LiftError::MisalignedMemoryAccess { pc: 0, offset: 6 })
        );
    }

    #[cfg(not(all(test, loom)))]
    #[test]
    fn latch_transitions_are_monotonic() {
        let latch = AtomicLiftLatch::new();
        assert_eq!(latch.state(), LIFT_IDLE);
        assert!(latch.begin());
        assert!(!latch.begin());
        assert!(latch.finish_ok());
        assert!(!latch.fail());
        assert_eq!(latch.state(), LIFT_EMITTED);
    }
}

#[cfg(all(test, loom))]
mod loom_tests {
    use super::*;
    use loom::sync::Arc;
    use loom::thread;

    #[test]
    fn loom_atomic_lift_latch_exclusive_finish_or_fail() {
        loom::model(|| {
            let latch = Arc::new(AtomicLiftLatch::new());
            assert!(latch.begin());
            let l1 = Arc::clone(&latch);
            let l2 = Arc::clone(&latch);
            let t1 = thread::spawn(move || l1.finish_ok());
            let t2 = thread::spawn(move || l2.fail());
            let ok = t1.join().expect("t1");
            let failed = t2.join().expect("t2");
            assert_ne!(ok, failed);
            let st = latch.state();
            assert!(st == LIFT_EMITTED || st == LIFT_FAILED);
        });
    }
}
