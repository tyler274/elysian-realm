//! Pure-safe A/V pipeline verification models and deterministic CC0 media synthesizer.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod dmabuf;
pub mod graph;
pub mod ring;
pub mod synth;

#[cfg(kani)]
mod kani_proofs;

/// Errors returned by A/V ring buffers, DMA-BUF pools, and graph lifecycle guards.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MediaError {
    /// Ring buffer or handle pool has reached compile-time capacity.
    Full,
    /// Sample rate is zero or exceeds the supported upper bound (384 kHz).
    InvalidSampleRate,
    /// Channel count is zero or exceeds 8 channels.
    InvalidChannelCount,
    /// Source slice length is zero.
    EmptySource,
    /// Handle slot is out of range, free, or has a mismatched generation.
    StaleOrInvalidHandle,
    /// Reference count would overflow `u32::MAX`.
    RefCountOverflow,
    /// Attempted an invalid PipeWire graph lifecycle transition.
    InvalidTransition,
    /// Arithmetic overflow during index or byte accounting.
    Overflow,
}
