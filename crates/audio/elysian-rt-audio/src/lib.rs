//! Clean-room real-time audio contracts (`DAB-1676`, Milestone M36.3).
//!
//! Provides a wait-free SPSC ring buffer, sub-2ms quantum scheduler
//! (48/96/192 kHz), PipeWire SPA-Pod and ALSA PCM mmap shim validators, and
//! a lock-free absorbing xrun/fault latch.

#![cfg_attr(not(any(test, loom)), no_std)]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

extern crate alloc;

pub mod latch;
pub mod ring;
pub mod scheduler;
pub mod shims;

#[cfg(kani)]
mod kani_proofs;

#[cfg(all(test, loom))]
mod loom_tests;

pub use latch::{
    AUDIO_FAULT_BIT, AUDIO_XRUN_MASK, AtomicAudioLatch, pack_audio_latch, unpack_audio_latch,
};
pub use ring::{MAX_RING_CAPACITY, SpscAudioRing, ring_available_read, ring_available_write};
pub use scheduler::{
    MAX_QUANTUM_NS, QuantumConfig, SAMPLE_RATE_48K, SAMPLE_RATE_96K, SAMPLE_RATE_192K,
    is_deadline_met, is_supported_sample_rate, quantum_duration_ns, validate_quantum_config,
};
pub use shims::{
    AlsaPcmMmapDesc, MAX_CHANNELS, MAX_MMAP_PERIODS, MAX_SPA_POD_BYTES, SpaPodHeader,
    validate_alsa_mmap_desc, validate_spa_pod_header,
};

/// Errors produced by real-time audio contract validation and ring operations.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AudioError {
    /// Ring capacity was zero, non-power-of-two, or exceeded [`MAX_RING_CAPACITY`].
    InvalidCapacity,
    /// Ring buffer has no free slot for writing.
    BufferFull,
    /// Ring buffer has no queued sample for reading.
    BufferEmpty,
    /// Sample rate is outside the supported `{48_000, 96_000, 192_000}` Hz set.
    UnsupportedSampleRate,
    /// Quantum frame count is zero or exceeds the sub-2ms budget.
    QuantumOutOfRange,
    /// SPA-Pod header or ALSA PCM mmap descriptor failed bounds checks.
    InvalidDescriptor,
    /// Arithmetic overflow while computing buffer byte sizes or durations.
    Overflow,
}
