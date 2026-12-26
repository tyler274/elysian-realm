//! Sub-2ms real-time audio quantum scheduler (`48 kHz`, `96 kHz`, `192 kHz`).

use crate::AudioError;

/// Maximum permitted audio quantum duration in nanoseconds (`2 ms`).
pub const MAX_QUANTUM_NS: u64 = 2_000_000;

/// Supported sample rate: `48 kHz`.
pub const SAMPLE_RATE_48K: u32 = 48_000;
/// Supported sample rate: `96 kHz`.
pub const SAMPLE_RATE_96K: u32 = 96_000;
/// Supported sample rate: `192 kHz`.
pub const SAMPLE_RATE_192K: u32 = 192_000;

/// Returns `true` iff `rate_hz` is in `{48_000, 96_000, 192_000}`.
#[inline]
#[must_use]
pub const fn is_supported_sample_rate(rate_hz: u32) -> bool {
    rate_hz == SAMPLE_RATE_48K || rate_hz == SAMPLE_RATE_96K || rate_hz == SAMPLE_RATE_192K
}

/// Computes the exact rounded-up quantum duration in nanoseconds using `u128`.
#[must_use]
pub const fn quantum_duration_ns(rate_hz: u32, frames: u32) -> Option<u64> {
    if !is_supported_sample_rate(rate_hz) || frames == 0 {
        return None;
    }
    let num = (frames as u128) * 1_000_000_000u128;
    let den = rate_hz as u128;
    let ns = num.div_ceil(den);
    if ns > u64::MAX as u128 {
        None
    } else {
        Some(ns as u64)
    }
}

/// Returns `true` iff an observed callback time fits within the quantum budget.
#[inline]
#[must_use]
pub const fn is_deadline_met(elapsed_ns: u64, quantum_ns: u64) -> bool {
    quantum_ns > 0 && quantum_ns <= MAX_QUANTUM_NS && elapsed_ns <= quantum_ns
}

/// Validated real-time audio quantum configuration.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct QuantumConfig {
    /// Sample rate in Hz (`48_000`, `96_000`, or `192_000`).
    pub sample_rate_hz: u32,
    /// Frames processed per scheduling quantum.
    pub quantum_frames: u32,
    /// Channel count (`1..=32`).
    pub channels: u16,
}

/// Validates that `cfg` uses a supported rate, valid channel count, and sub-2ms quantum.
pub const fn validate_quantum_config(cfg: &QuantumConfig) -> Result<u64, AudioError> {
    if !is_supported_sample_rate(cfg.sample_rate_hz) {
        return Err(AudioError::UnsupportedSampleRate);
    }
    if cfg.channels == 0 || cfg.channels > 32 {
        return Err(AudioError::InvalidDescriptor);
    }
    let Some(dur_ns) = quantum_duration_ns(cfg.sample_rate_hz, cfg.quantum_frames) else {
        return Err(AudioError::QuantumOutOfRange);
    };
    if dur_ns > MAX_QUANTUM_NS {
        return Err(AudioError::QuantumOutOfRange);
    }
    Ok(dur_ns)
}
