//! Clean-room `#![no_std]` (`+ alloc`), `#![forbid(unsafe_code)]`
//! Multi-Corner Multi-Mode (MCMM) Static Timing Analysis (STA) engine.
//!
//! Includes:
//! - [`sdc`]: strictly bounded `SDC`/`XDC` constraint parser using exact
//!   integer picosecond and femtofarad scaling.
//! - [`graph`]: iterative DAG timing engine with setup/hold propagation
//!   (`WNS`/`TNS`/`WHS`/`THS`), critical-path extraction, and a fail-closed
//!   CPU verifier for GPU-accelerated STA backends.
//! - [`power`]: checked-arithmetic static, dynamic, and internal power model.
//! - [`sdf`]: deterministic, escaped, bounded `SDF` 3.0 delay exporter.
//! - [`status`]: lock-free monotonic epoch-tagged STA job latch.

#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;

pub mod graph;
pub mod power;
pub mod sdc;
pub mod sdf;
pub mod status;

#[cfg(kani)]
mod kani_proofs;

#[cfg(all(test, loom))]
mod loom_tests;

pub use graph::{
    Corner, CornerModeResult, CpuReferenceBackend, CriticalPath, GpuStubBackend, McmmReport, Mode,
    StaAcceleratorBackend, StaError, TimingEdge, TimingGraph, TimingNode, TimingNodeKind,
    compute_corner_mode, compute_mcmm, verify_gpu_sta_result,
};
pub use power::{CornerPowerReport, PowerParams, compute_power};
pub use sdc::{
    MAX_CLOCK_PERIOD_PS, MAX_DELAY_MAGNITUDE_PS, MAX_SDC_CONSTRAINTS, MAX_SDC_INPUT_BYTES,
    MAX_SDC_LINE_BYTES, MAX_SDC_LINES, MAX_SDC_NAME_BYTES, MAX_SDC_NESTING_DEPTH,
    MAX_SDC_TOKENS_PER_LINE, MAX_SDC_TOTAL_TOKENS, SdcConstraint, SdcDocument, SdcError, parse_sdc,
    validate_sdc_bounds,
};
pub use sdf::{MAX_SDF_OUTPUT_BYTES, export_sdf};
pub use status::{
    AtomicStaJobState, MAX_STA_EPOCH, STA_PHASE_ANALYZING, STA_PHASE_FAILED, STA_PHASE_IDLE,
    STA_PHASE_PARSING, STA_PHASE_REJECTED, STA_PHASE_SHIFT, STA_PHASE_VERIFIED,
    STA_PHASE_VERIFYING, StaJobPhase, StaJobSnapshot, pack_sta_state, unpack_sta_state,
};
