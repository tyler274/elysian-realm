//! Qwen3-TTS offline speech synthesis configuration, bounds checks, and WAV encoder.

use crate::elysian_ai::backend::{BackendError, InferenceBackend};

/// Default Qwen3-TTS output sample rate (24 kHz mono).
pub const DEFAULT_TTS_SAMPLE_RATE_HZ: u32 = 24_000;
/// Maximum allowed utterance duration in milliseconds (30 s).
pub const MAX_TTS_DURATION_MS: u32 = 30_000;
/// Maximum allowed UTF-8 input length in bytes.
pub const MAX_TTS_TEXT_BYTES: usize = 1024;

/// Configuration for offline Qwen3-TTS synthesis.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Qwen3TtsConfig {
    /// Output sample rate (`16_000`, `22_050`, `24_000`, or `48_000`).
    pub sample_rate_hz: u32,
    /// Output channel count (`1` = mono).
    pub channels: u16,
    /// Maximum utterance duration in milliseconds.
    pub max_duration_ms: u32,
    /// Voice identifier label.
    pub voice_id: String,
}

impl Default for Qwen3TtsConfig {
    fn default() -> Self {
        Self {
            sample_rate_hz: DEFAULT_TTS_SAMPLE_RATE_HZ,
            channels: 1,
            max_duration_ms: MAX_TTS_DURATION_MS,
            voice_id: "elysian-neutral-en".to_string(),
        }
    }
}

/// Errors produced by [`synthesize_speech`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TtsError {
    /// Input text was empty or whitespace-only.
    EmptyText,
    /// Input text exceeded [`MAX_TTS_TEXT_BYTES`].
    TextTooLong,
    /// Unsupported sample rate or channel count.
    UnsupportedFormat,
    /// Duration exceeded [`MAX_TTS_DURATION_MS`].
    DurationExceeded,
    /// Underlying backend error.
    Backend(BackendError),
}

/// Synthesized mono/multi-channel PCM-16 audio buffer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AudioFrame {
    /// Sample rate in Hz.
    pub sample_rate_hz: u32,
    /// Channel count.
    pub channels: u16,
    /// Interleaved signed 16-bit PCM samples.
    pub samples: Vec<i16>,
}

/// Validates sample rate, channel count, and maximum sample budget without overflow.
#[must_use]
pub const fn validated_max_samples(
    sample_rate_hz: u32,
    channels: u16,
    max_duration_ms: u32,
) -> Option<usize> {
    let rate_ok = matches!(sample_rate_hz, 16_000 | 22_050 | 24_000 | 48_000);
    if !rate_ok || channels != 1 || max_duration_ms == 0 || max_duration_ms > MAX_TTS_DURATION_MS {
        return None;
    }
    let total = (sample_rate_hz as u64) * (max_duration_ms as u64) / 1000;
    if total == 0 || total > usize::MAX as u64 {
        None
    } else {
        Some(total as usize)
    }
}

/// Computes the exact byte length of a PCM-16LE RIFF/WAVE file header + payload.
#[must_use]
pub const fn wav_total_bytes(sample_count: usize) -> Option<usize> {
    let Some(data_bytes) = sample_count.checked_mul(2) else {
        return None;
    };
    data_bytes.checked_add(44)
}

/// Synthesizes sanitized text into a bounded [`AudioFrame`].
pub fn synthesize_speech<B: InferenceBackend>(
    backend: &mut B,
    cfg: &Qwen3TtsConfig,
    text: &str,
) -> Result<AudioFrame, TtsError> {
    let Some(max_samples) =
        validated_max_samples(cfg.sample_rate_hz, cfg.channels, cfg.max_duration_ms)
    else {
        return Err(if cfg.max_duration_ms > MAX_TTS_DURATION_MS {
            TtsError::DurationExceeded
        } else {
            TtsError::UnsupportedFormat
        });
    };
    if text.len() > MAX_TTS_TEXT_BYTES {
        return Err(TtsError::TextTooLong);
    }
    let clean: String = text
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect();
    let trimmed = clean.trim();
    if trimmed.is_empty() {
        return Err(TtsError::EmptyText);
    }
    let samples = backend
        .synthesize_pcm(trimmed, cfg.sample_rate_hz, max_samples)
        .map_err(TtsError::Backend)?;
    Ok(AudioFrame {
        sample_rate_hz: cfg.sample_rate_hz,
        channels: cfg.channels,
        samples,
    })
}

/// Encodes an [`AudioFrame`] as a standard 44-byte-header PCM-16LE RIFF/WAVE buffer.
/// Uses overflow-checked arithmetic for header byte counts.
pub fn try_encode_wav_pcm16_le(frame: &AudioFrame) -> Result<Vec<u8>, TtsError> {
    let data_bytes_usize = frame
        .samples
        .len()
        .checked_mul(2)
        .ok_or(TtsError::DurationExceeded)?;
    let data_bytes = u32::try_from(data_bytes_usize).map_err(|_| TtsError::DurationExceeded)?;
    let riff_size = 36u32
        .checked_add(data_bytes)
        .ok_or(TtsError::DurationExceeded)?;
    let byte_rate = frame
        .sample_rate_hz
        .checked_mul(u32::from(frame.channels))
        .and_then(|v| v.checked_mul(2))
        .ok_or(TtsError::UnsupportedFormat)?;
    let block_align = frame
        .channels
        .checked_mul(2)
        .ok_or(TtsError::UnsupportedFormat)?;
    let total_cap = 44usize
        .checked_add(data_bytes_usize)
        .ok_or(TtsError::DurationExceeded)?;
    let mut out = Vec::with_capacity(total_cap);
    out.extend_from_slice(b"RIFF");
    out.extend_from_slice(&riff_size.to_le_bytes());
    out.extend_from_slice(b"WAVE");
    out.extend_from_slice(b"fmt ");
    out.extend_from_slice(&16u32.to_le_bytes());
    out.extend_from_slice(&1u16.to_le_bytes()); // PCM
    out.extend_from_slice(&frame.channels.to_le_bytes());
    out.extend_from_slice(&frame.sample_rate_hz.to_le_bytes());
    out.extend_from_slice(&byte_rate.to_le_bytes());
    out.extend_from_slice(&block_align.to_le_bytes());
    out.extend_from_slice(&16u16.to_le_bytes()); // bits per sample
    out.extend_from_slice(b"data");
    out.extend_from_slice(&data_bytes.to_le_bytes());
    for &s in &frame.samples {
        out.extend_from_slice(&s.to_le_bytes());
    }
    Ok(out)
}

/// Encodes an [`AudioFrame`] as a standard 44-byte-header PCM-16LE RIFF/WAVE buffer.
#[must_use]
pub fn encode_wav_pcm16_le(frame: &AudioFrame) -> Vec<u8> {
    try_encode_wav_pcm16_le(frame).unwrap_or_default()
}
