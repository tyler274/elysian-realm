// SPDX-FileCopyrightText: Copyright 2026 Tyler Port
// SPDX-License-Identifier: MIT OR Apache-2.0

//! WASAPI to `elysian-libpipewire-abi` zero-copy RT audio ring contracts and
//! 4-channel DualSense voice-coil / haptic actuator routing validation.

use crate::IoHapticsError;

/// Maximum channel count accepted for WASAPI game mix streams.
pub const WASAPI_MAX_CHANNELS: u8 = 8;
/// Exact channel count for DualSense haptic audio (stereo L/R + rear L/R actuators).
pub const DUALSENSE_HAPTIC_CHANNELS: u8 = 4;
/// Sub-2ms real-time audio quantum ceiling in nanoseconds.
pub const AUDIO_MAX_QUANTUM_NS: u64 = 2_000_000;
/// Supported sample rate: 48 kHz.
pub const AUDIO_RATE_48K: u32 = 48_000;
/// Supported sample rate: 96 kHz.
pub const AUDIO_RATE_96K: u32 = 96_000;
/// Supported sample rate: 192 kHz.
pub const AUDIO_RATE_192K: u32 = 192_000;
/// Maximum permitted haptic gain in permille (`1000` = unity `1.0`).
pub const HAPTIC_MAX_GAIN_PERMILLE: u16 = 1_000;

/// Sample representation bridged into `elysian-libpipewire-abi`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AudioSampleFormat {
    /// 32-bit IEEE floating-point PCM.
    F32,
    /// 24-bit signed integer PCM in 32-bit container.
    S24,
}

/// Descriptor for a WASAPI stream routed through `elysian-libpipewire-abi`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WasapiStreamDesc {
    /// Stream sample rate in Hz (`48000`, `96000`, or `192000`).
    pub sample_rate_hz: u32,
    /// Channel count (`1..=WASAPI_MAX_CHANNELS`).
    pub channels: u8,
    /// Audio frames per RT callback quantum.
    pub frames_per_quantum: u32,
    /// PCM sample format.
    pub format: AudioSampleFormat,
    /// True when the stream uses shared mixer mode (exclusive mode also valid).
    pub shared_mode: bool,
    /// True when `elysian-libpipewire-abi` backend is initialized and healthy.
    pub pipewire_ready: bool,
}

/// Return `true` when `rate_hz` is one of the supported RT rates.
#[must_use]
pub const fn is_supported_wasapi_rate(rate_hz: u32) -> bool {
    rate_hz == AUDIO_RATE_48K || rate_hz == AUDIO_RATE_96K || rate_hz == AUDIO_RATE_192K
}

/// Compute quantum duration in nanoseconds using widened overflow-safe math.
#[must_use]
pub const fn wasapi_quantum_ns(rate_hz: u32, frames: u32) -> Option<u64> {
    if rate_hz == 0 || frames == 0 {
        return None;
    }
    let num = (frames as u128).saturating_mul(1_000_000_000u128);
    let ns = num / (rate_hz as u128);
    if ns <= (u64::MAX as u128) {
        Some(ns as u64)
    } else {
        None
    }
}

/// Validate a WASAPI stream descriptor and return its quantum duration in ns.
pub const fn validate_wasapi_stream(desc: WasapiStreamDesc) -> Result<u64, IoHapticsError> {
    if !desc.pipewire_ready {
        return Err(IoHapticsError::AudioBackendUnavailable);
    }
    if !is_supported_wasapi_rate(desc.sample_rate_hz)
        || desc.channels == 0
        || desc.channels > WASAPI_MAX_CHANNELS
    {
        return Err(IoHapticsError::InvalidAudioConfig);
    }
    match wasapi_quantum_ns(desc.sample_rate_hz, desc.frames_per_quantum) {
        Some(ns) if ns > 0 && ns <= AUDIO_MAX_QUANTUM_NS => Ok(ns),
        _ => Err(IoHapticsError::InvalidAudioConfig),
    }
}

/// Validate metadata for one 4-channel DualSense haptic audio routing frame.
pub const fn validate_dualsense_haptic_frame(
    channels: u8,
    gain_permille: u16,
    sample_finite: bool,
) -> Result<(), IoHapticsError> {
    if channels != DUALSENSE_HAPTIC_CHANNELS
        || gain_permille > HAPTIC_MAX_GAIN_PERMILLE
        || !sample_finite
    {
        Err(IoHapticsError::InvalidHapticFrame)
    } else {
        Ok(())
    }
}

/// Sanitize a single haptic audio sample against NaN, Inf, and over-unity gain.
#[must_use]
pub fn sanitize_haptic_sample(sample: f32, gain_permille: u16) -> f32 {
    if !sample.is_finite() {
        return 0.0;
    }
    let clamped_gain = if gain_permille > HAPTIC_MAX_GAIN_PERMILLE {
        HAPTIC_MAX_GAIN_PERMILLE
    } else {
        gain_permille
    };
    let scaled = sample * (f32::from(clamped_gain) / 1000.0);
    scaled.clamp(-1.0, 1.0)
}
