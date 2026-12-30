//! Bounded PipeWire SPA-Pod and ALSA PCM mmap shim validators.

use crate::AudioError;
use crate::scheduler::{MAX_QUANTUM_NS, is_supported_sample_rate, quantum_duration_ns};

/// Maximum permitted SPA-Pod payload size in bytes (`1 MiB`).
pub const MAX_SPA_POD_BYTES: usize = 1_048_576;

/// Maximum permitted audio channel count.
pub const MAX_CHANNELS: u16 = 32;

/// Maximum permitted ALSA PCM mmap period count.
pub const MAX_MMAP_PERIODS: u32 = 16;

/// PipeWire SPA-Pod 8-byte framing header (`size` + `pod_type`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SpaPodHeader {
    /// Body size in bytes (excluding the 8-byte header).
    pub size: u32,
    /// SPA-Pod type discriminator (must be non-zero).
    pub pod_type: u32,
}

/// Validates a SPA-Pod header against `buffer_len` with 8-byte alignment and size cap.
pub const fn validate_spa_pod_header(
    hdr: SpaPodHeader,
    buffer_len: usize,
) -> Result<usize, AudioError> {
    if hdr.pod_type == 0 {
        return Err(AudioError::InvalidDescriptor);
    }
    let body = hdr.size as usize;
    if body > MAX_SPA_POD_BYTES || (body & 7) != 0 {
        return Err(AudioError::InvalidDescriptor);
    }
    let Some(total) = body.checked_add(8) else {
        return Err(AudioError::Overflow);
    };
    if total > buffer_len {
        return Err(AudioError::InvalidDescriptor);
    }
    Ok(total)
}

/// ALSA PCM mmap ring geometry descriptor.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AlsaPcmMmapDesc {
    /// Interleaved channel count (`1..=MAX_CHANNELS`).
    pub channels: u16,
    /// Sample rate in Hz (`48_000`, `96_000`, or `192_000`).
    pub sample_rate_hz: u32,
    /// Frames per period (must fit within sub-2ms quantum).
    pub period_frames: u32,
    /// Number of periods in the ring (`2..=MAX_MMAP_PERIODS`).
    pub periods: u32,
    /// Sample width in bytes (`2`, `3`, or `4`).
    pub bytes_per_sample: u8,
}

/// Validates an ALSA PCM mmap descriptor and returns the total ring size in bytes.
pub const fn validate_alsa_mmap_desc(desc: &AlsaPcmMmapDesc) -> Result<usize, AudioError> {
    if !is_supported_sample_rate(desc.sample_rate_hz) {
        return Err(AudioError::UnsupportedSampleRate);
    }
    if desc.channels == 0
        || desc.channels > MAX_CHANNELS
        || desc.periods < 2
        || desc.periods > MAX_MMAP_PERIODS
        || !matches!(desc.bytes_per_sample, 2..=4)
    {
        return Err(AudioError::InvalidDescriptor);
    }
    let Some(dur_ns) = quantum_duration_ns(desc.sample_rate_hz, desc.period_frames) else {
        return Err(AudioError::QuantumOutOfRange);
    };
    if dur_ns > MAX_QUANTUM_NS {
        return Err(AudioError::QuantumOutOfRange);
    }
    let Some(frame_bytes) = (desc.channels as usize).checked_mul(desc.bytes_per_sample as usize)
    else {
        return Err(AudioError::Overflow);
    };
    let Some(period_bytes) = frame_bytes.checked_mul(desc.period_frames as usize) else {
        return Err(AudioError::Overflow);
    };
    let Some(total_bytes) = period_bytes.checked_mul(desc.periods as usize) else {
        return Err(AudioError::Overflow);
    };
    Ok(total_bytes)
}
