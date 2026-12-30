//! Zero-allocation `F32`/`S24`/`S32` mixer and polyphase/windowed-sinc
//! resampler contracts (`44.1 / 48 / 96 / 192 kHz`).

use elysian_rt_audio::{SAMPLE_RATE_48K, SAMPLE_RATE_96K, SAMPLE_RATE_192K};

use crate::GraphError;

/// Additional CD-class sample rate supported by the resampler (`44.1 kHz`).
pub const SAMPLE_RATE_44K1: u32 = 44_100;
/// Minimum tap count for a windowed-sinc / polyphase resampler.
pub const MIN_RESAMPLER_TAPS: u16 = 4;
/// Maximum tap count for a windowed-sinc / polyphase resampler.
pub const MAX_RESAMPLER_TAPS: u16 = 64;

/// Maximum signed 24-bit integer sample magnitude (`2^23 - 1`).
pub const S24_MAX: i32 = 8_388_607;
/// Minimum signed 24-bit integer sample magnitude (`-2^23`).
pub const S24_MIN: i32 = -8_388_608;

/// Returns `true` iff `rate_hz` is in `{44_100, 48_000, 96_000, 192_000}`.
#[inline]
#[must_use]
pub const fn is_supported_graph_rate(rate_hz: u32) -> bool {
    rate_hz == SAMPLE_RATE_44K1
        || rate_hz == SAMPLE_RATE_48K
        || rate_hz == SAMPLE_RATE_96K
        || rate_hz == SAMPLE_RATE_192K
}

/// Supported zero-alloc graph mixing/resampling sample formats.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SampleFormat {
    /// IEEE 754 binary32 normalized `[-1.0, 1.0]`.
    F32,
    /// Signed 24-bit PCM stored in `i32`.
    S24,
    /// Signed 32-bit PCM.
    S32,
}

/// Polyphase / windowed-sinc resampler configuration descriptor.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ResamplerSpec {
    /// Input domain sample rate in Hz.
    pub in_rate_hz: u32,
    /// Output domain sample rate in Hz.
    pub out_rate_hz: u32,
    /// Symmetric FIR tap count per phase (`4..=64`, even).
    pub taps: u16,
    /// Sample representation.
    pub format: SampleFormat,
}

/// Computes the Q16.16 phase increment (`in_rate / out_rate * 65536`).
#[must_use]
pub const fn resample_phase_step_q16(in_rate_hz: u32, out_rate_hz: u32) -> Option<u32> {
    if !is_supported_graph_rate(in_rate_hz) || !is_supported_graph_rate(out_rate_hz) {
        return None;
    }
    let step = ((in_rate_hz as u64) << 16) / (out_rate_hz as u64);
    if step == 0 || step > u32::MAX as u64 {
        None
    } else {
        Some(step as u32)
    }
}

/// Validates a [`ResamplerSpec`] fail-closed and returns its Q16.16 phase step.
pub const fn validate_resampler_spec(spec: &ResamplerSpec) -> Result<u32, GraphError> {
    if !is_supported_graph_rate(spec.in_rate_hz) || !is_supported_graph_rate(spec.out_rate_hz) {
        return Err(GraphError::UnsupportedSampleRate);
    }
    if spec.taps < MIN_RESAMPLER_TAPS || spec.taps > MAX_RESAMPLER_TAPS || (spec.taps & 1) != 0 {
        return Err(GraphError::InvalidResampler);
    }
    match resample_phase_step_q16(spec.in_rate_hz, spec.out_rate_hz) {
        Some(step) => Ok(step),
        None => Err(GraphError::InvalidResampler),
    }
}

/// Zero-alloc `F32` accumulate-mix (`dst[i] += src[i] * gain`).
pub fn mix_f32_in_place(dst: &mut [f32], src: &[f32], gain: f32) -> Result<(), GraphError> {
    if dst.len() != src.len() || !gain.is_finite() {
        return Err(GraphError::InvalidBuffer);
    }
    for (d, &s) in dst.iter_mut().zip(src.iter()) {
        *d += s * gain;
    }
    Ok(())
}

/// Zero-alloc saturating `S32` accumulate-mix (`dst[i] = dst[i].saturating_add(src[i])`).
pub fn mix_s32_saturating_in_place(dst: &mut [i32], src: &[i32]) -> Result<(), GraphError> {
    if dst.len() != src.len() {
        return Err(GraphError::InvalidBuffer);
    }
    for (d, &s) in dst.iter_mut().zip(src.iter()) {
        *d = d.saturating_add(s);
    }
    Ok(())
}

/// Converts a signed 24-bit sample (clamped to `[S24_MIN, S24_MAX]`) to normalized `f32`.
#[inline]
#[must_use]
pub fn convert_s24_to_f32(sample: i32) -> f32 {
    let clamped = sample.clamp(S24_MIN, S24_MAX);
    (clamped as f32) / 8_388_608.0
}

/// Converts a normalized `f32` sample (clamped to `[-1.0, 1.0]`) to signed 24-bit `i32`.
#[inline]
#[must_use]
pub fn convert_f32_to_s24(sample: f32) -> i32 {
    if !sample.is_finite() {
        return 0;
    }
    let scaled = sample.clamp(-1.0, 1.0) * 8_388_608.0;
    (scaled as i32).clamp(S24_MIN, S24_MAX)
}
