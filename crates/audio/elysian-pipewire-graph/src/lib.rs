//! Clean-room PipeWire audio graph compiler, lock-free double-buffer swap,
//! adaptive DLL clock-drift compensation, and zero-alloc DSP contracts
//! (`DAB-1686`, Milestone M37.3).

#![cfg_attr(not(any(test, loom)), no_std)]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

extern crate alloc;

pub mod dll;
pub mod dsp;
pub mod graph;

#[cfg(kani)]
mod kani_proofs;

#[cfg(all(test, loom))]
mod loom_tests;

pub use dll::{
    DllClockState, MAX_DLL_DRIFT_Q16, RATIO_MAX_Q16, RATIO_MIN_Q16, RATIO_ONE_Q16, clamp_ratio_q16,
};
pub use dsp::{
    MAX_RESAMPLER_TAPS, MIN_RESAMPLER_TAPS, ResamplerSpec, SAMPLE_RATE_44K1, SampleFormat,
    convert_f32_to_s24, convert_s24_to_f32, is_supported_graph_rate, mix_f32_in_place,
    mix_s32_saturating_in_place, resample_phase_step_q16, validate_resampler_spec,
};
pub use graph::{
    AtomicNodeActivation, CompiledGraph, DoubleBufferGraphSwap, EdgeDesc, MAX_GRAPH_EDGES,
    MAX_GRAPH_NODES, NODE_ACTIVE_BIT, NODE_FAULT_BIT, NODE_GEN_MASK, NodeDesc, NodeKind,
    compile_dag, pack_node_activation, unpack_node_activation,
};

/// Errors produced by graph compilation, DSP mixing, and resampler validation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GraphError {
    /// Node or edge count exceeded configured bounds.
    CapacityExceeded,
    /// Duplicate node identifier in graph input.
    DuplicateNodeId,
    /// Edge referenced an unknown node ID or formed a self-loop.
    InvalidEdge,
    /// Graph contains a cycle and cannot be topologically ordered.
    CycleDetected,
    /// Sample rate is outside `{44_100, 48_000, 96_000, 192_000}` Hz.
    UnsupportedSampleRate,
    /// Buffer lengths did not match or gain was non-finite.
    InvalidBuffer,
    /// Resampler tap count or descriptor failed bounds validation.
    InvalidResampler,
    /// Invalid node descriptor (zero channels or exceeding `MAX_CHANNELS`).
    InvalidNode,
}
