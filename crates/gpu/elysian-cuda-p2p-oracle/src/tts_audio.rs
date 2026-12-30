//! Offline Qwen4 / Qwen3-TTS PCM-16LE RIFF/WAVE header validator, deterministic
//! prosody cue generator, and signal sanity oracle (`#![no_std]`, zero `unsafe`).

/// Canonical RIFF/WAVE PCM-16LE header length in bytes.
pub const WAV_HEADER_BYTES: usize = 44;
/// Default Qwen3-TTS sample rate (24 kHz mono).
pub const DEFAULT_TTS_SAMPLE_RATE_HZ: u32 = 24_000;
/// Maximum allowed utterance duration in milliseconds (30 s), matching `elysian_ai`.
pub const MAX_TTS_DURATION_MS: u32 = 30_000;
/// Maximum allowed PCM-16LE sample count per single utterance (`48_000 * 30`).
pub const MAX_TTS_SAMPLES: usize = 1_440_000;

/// Supported Qwen3-TTS output sample rates.
#[must_use]
pub const fn is_supported_sample_rate(rate_hz: u32) -> bool {
    matches!(rate_hz, 16_000 | 22_050 | 24_000 | 48_000)
}

/// Parsed 44-byte canonical PCM-16LE RIFF/WAVE header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WavHeader {
    /// Total RIFF chunk size (`36 + data_bytes`).
    pub riff_size: u32,
    /// Audio format tag (`1` = linear PCM).
    pub audio_format: u16,
    /// Channel count (`1` = mono for Qwen3-TTS).
    pub channels: u16,
    /// Sample rate in Hz.
    pub sample_rate_hz: u32,
    /// Byte rate (`sample_rate_hz * channels * 2`).
    pub byte_rate: u32,
    /// Block alignment (`channels * 2`).
    pub block_align: u16,
    /// Bits per sample (`16`).
    pub bits_per_sample: u16,
    /// Payload size in bytes (`samples * block_align`).
    pub data_bytes: u32,
}

/// Errors produced by WAV validation and audio signal sanity checks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WavError {
    /// Buffer shorter than 44-byte canonical header.
    TruncatedHeader,
    /// Missing `RIFF`, `WAVE`, `fmt `, or `data` chunk tag.
    BadMagic,
    /// `fmt ` chunk size is not `16`.
    UnsupportedFmtSize,
    /// Audio format is not linear PCM (`1`) or bits per sample is not `16`.
    UnsupportedEncoding,
    /// Unsupported sample rate or non-mono channel count.
    UnsupportedFormat,
    /// Arithmetic overflow computing header fields.
    Overflow,
    /// `riff_size`, `byte_rate`, or `block_align` inconsistent with format fields.
    HeaderMismatch,
    /// Payload bytes shorter or longer than declared `data_bytes`, or odd byte count.
    PayloadSizeMismatch,
    /// Utterance exceeds [`MAX_TTS_DURATION_MS`] / [`MAX_TTS_SAMPLES`].
    DurationExceeded,
    /// Empty audio payload (`data_bytes == 0`).
    EmptyPayload,
}

/// Computes canonical PCM-16LE header fields with checked arithmetic.
pub const fn compute_canonical_header(
    sample_rate_hz: u32,
    channels: u16,
    sample_count: usize,
) -> Result<WavHeader, WavError> {
    if !is_supported_sample_rate(sample_rate_hz) || channels != 1 {
        return Err(WavError::UnsupportedFormat);
    }
    if sample_count == 0 {
        return Err(WavError::EmptyPayload);
    }
    if sample_count > MAX_TTS_SAMPLES {
        return Err(WavError::DurationExceeded);
    }
    let Some(data_bytes_usize) = sample_count.checked_mul(2) else {
        return Err(WavError::Overflow);
    };
    if data_bytes_usize > u32::MAX as usize {
        return Err(WavError::Overflow);
    }
    let data_bytes = data_bytes_usize as u32;
    let Some(riff_size) = 36u32.checked_add(data_bytes) else {
        return Err(WavError::Overflow);
    };
    let Some(block_align) = channels.checked_mul(2) else {
        return Err(WavError::Overflow);
    };
    let Some(byte_rate) = sample_rate_hz.checked_mul(block_align as u32) else {
        return Err(WavError::Overflow);
    };
    Ok(WavHeader {
        riff_size,
        audio_format: 1,
        channels,
        sample_rate_hz,
        byte_rate,
        block_align,
        bits_per_sample: 16,
        data_bytes,
    })
}

fn read_u16_le(buf: &[u8], off: usize) -> Option<u16> {
    let b0 = *buf.get(off)?;
    let b1 = *buf.get(off + 1)?;
    Some(u16::from_le_bytes([b0, b1]))
}

fn read_u32_le(buf: &[u8], off: usize) -> Option<u32> {
    let b0 = *buf.get(off)?;
    let b1 = *buf.get(off + 1)?;
    let b2 = *buf.get(off + 2)?;
    let b3 = *buf.get(off + 3)?;
    Some(u32::from_le_bytes([b0, b1, b2, b3]))
}

/// Strictly validates a canonical 44-byte-header PCM-16LE RIFF/WAVE buffer.
pub fn parse_and_validate_wav(bytes: &[u8]) -> Result<WavHeader, WavError> {
    if bytes.len() < WAV_HEADER_BYTES {
        return Err(WavError::TruncatedHeader);
    }
    if &bytes[0..4] != b"RIFF"
        || &bytes[8..12] != b"WAVE"
        || &bytes[12..16] != b"fmt "
        || &bytes[36..40] != b"data"
    {
        return Err(WavError::BadMagic);
    }
    let riff_size = read_u32_le(bytes, 4).ok_or(WavError::TruncatedHeader)?;
    let fmt_size = read_u32_le(bytes, 16).ok_or(WavError::TruncatedHeader)?;
    if fmt_size != 16 {
        return Err(WavError::UnsupportedFmtSize);
    }
    let audio_format = read_u16_le(bytes, 20).ok_or(WavError::TruncatedHeader)?;
    let channels = read_u16_le(bytes, 22).ok_or(WavError::TruncatedHeader)?;
    let sample_rate_hz = read_u32_le(bytes, 24).ok_or(WavError::TruncatedHeader)?;
    let byte_rate = read_u32_le(bytes, 28).ok_or(WavError::TruncatedHeader)?;
    let block_align = read_u16_le(bytes, 32).ok_or(WavError::TruncatedHeader)?;
    let bits_per_sample = read_u16_le(bytes, 34).ok_or(WavError::TruncatedHeader)?;
    let data_bytes = read_u32_le(bytes, 40).ok_or(WavError::TruncatedHeader)?;

    if audio_format != 1 || bits_per_sample != 16 {
        return Err(WavError::UnsupportedEncoding);
    }
    if !is_supported_sample_rate(sample_rate_hz) || channels != 1 {
        return Err(WavError::UnsupportedFormat);
    }
    if data_bytes == 0 {
        return Err(WavError::EmptyPayload);
    }
    if (data_bytes & 1) != 0 {
        return Err(WavError::PayloadSizeMismatch);
    }
    let expected_block_align = channels.checked_mul(2).ok_or(WavError::Overflow)?;
    let expected_byte_rate = sample_rate_hz
        .checked_mul(u32::from(expected_block_align))
        .ok_or(WavError::Overflow)?;
    let expected_riff = 36u32.checked_add(data_bytes).ok_or(WavError::Overflow)?;
    if block_align != expected_block_align
        || byte_rate != expected_byte_rate
        || riff_size != expected_riff
    {
        return Err(WavError::HeaderMismatch);
    }
    let sample_count = (data_bytes as usize) / 2;
    if sample_count > MAX_TTS_SAMPLES {
        return Err(WavError::DurationExceeded);
    }
    let expected_total = WAV_HEADER_BYTES
        .checked_add(data_bytes as usize)
        .ok_or(WavError::Overflow)?;
    if bytes.len() != expected_total {
        return Err(WavError::PayloadSizeMismatch);
    }
    Ok(WavHeader {
        riff_size,
        audio_format,
        channels,
        sample_rate_hz,
        byte_rate,
        block_align,
        bits_per_sample,
        data_bytes,
    })
}

/// Signal quality telemetry over decoded PCM-16LE samples.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AudioSignalStats {
    /// Total decoded sample count.
    pub sample_count: usize,
    /// Peak absolute sample amplitude (`0..=32768`).
    pub peak_abs: u32,
    /// Mean absolute amplitude (`0..=32768`).
    pub mean_abs: u32,
    /// Absolute DC offset (`|sum| / sample_count`).
    pub dc_offset_abs: u32,
    /// Count of samples hitting full-scale clipping (`-32768` or `32767`).
    pub clipped_samples: usize,
    /// Number of sign-change zero crossings (proxy for audible tone/prosody).
    pub zero_crossings: usize,
}

/// Computes pure-integer signal statistics over a validated WAV payload.
#[must_use]
pub fn analyze_wav_signal(wav_bytes: &[u8]) -> Option<AudioSignalStats> {
    let hdr = parse_and_validate_wav(wav_bytes).ok()?;
    let payload = &wav_bytes[WAV_HEADER_BYTES..];
    let sample_count = (hdr.data_bytes as usize) / 2;
    let mut peak_abs = 0u32;
    let mut sum_abs = 0u64;
    let mut sum_signed = 0i128;
    let mut clipped_samples = 0usize;
    let mut zero_crossings = 0usize;
    let mut prev_sign = 0i8;

    let mut i = 0;
    while i < sample_count {
        let s = i16::from_le_bytes([payload[i * 2], payload[i * 2 + 1]]);
        let abs = (s as i32).unsigned_abs();
        if abs > peak_abs {
            peak_abs = abs;
        }
        sum_abs = sum_abs.saturating_add(abs as u64);
        sum_signed += s as i128;
        if s == i16::MIN || s == i16::MAX {
            clipped_samples += 1;
        }
        let sign = if s > 0 {
            1
        } else if s < 0 {
            -1
        } else {
            0
        };
        if sign != 0 && prev_sign != 0 && sign != prev_sign {
            zero_crossings += 1;
        }
        if sign != 0 {
            prev_sign = sign;
        }
        i += 1;
    }

    let n = sample_count as u64;
    Some(AudioSignalStats {
        sample_count,
        peak_abs,
        mean_abs: (sum_abs / n) as u32,
        dc_offset_abs: (sum_signed.unsigned_abs() / (n as u128)) as u32,
        clipped_samples,
        zero_crossings,
    })
}

/// Checks whether a synthesized Qwen3-TTS cue passes offline audio sanity thresholds.
#[must_use]
pub const fn signal_is_healthy_cue(stats: AudioSignalStats) -> bool {
    stats.sample_count > 0
        && stats.peak_abs >= 1_000
        && stats.peak_abs <= 32_000
        && stats.clipped_samples == 0
        && stats.dc_offset_abs <= 512
        && stats.zero_crossings >= 2
}

/// Encodes a deterministic triangle-wave Qwen3-TTS prosody cue into `out`.
///
/// Returns the exact total byte length written (`44 + samples * 2`).
pub fn encode_synthetic_tts_cue(
    sample_rate_hz: u32,
    samples: usize,
    amplitude: i16,
    out: &mut [u8],
) -> Result<usize, WavError> {
    let hdr = compute_canonical_header(sample_rate_hz, 1, samples)?;
    let total = WAV_HEADER_BYTES
        .checked_add(hdr.data_bytes as usize)
        .ok_or(WavError::Overflow)?;
    if out.len() < total {
        return Err(WavError::PayloadSizeMismatch);
    }
    out[0..4].copy_from_slice(b"RIFF");
    out[4..8].copy_from_slice(&hdr.riff_size.to_le_bytes());
    out[8..12].copy_from_slice(b"WAVE");
    out[12..16].copy_from_slice(b"fmt ");
    out[16..20].copy_from_slice(&16u32.to_le_bytes());
    out[20..22].copy_from_slice(&hdr.audio_format.to_le_bytes());
    out[22..24].copy_from_slice(&hdr.channels.to_le_bytes());
    out[24..28].copy_from_slice(&hdr.sample_rate_hz.to_le_bytes());
    out[28..32].copy_from_slice(&hdr.byte_rate.to_le_bytes());
    out[32..34].copy_from_slice(&hdr.block_align.to_le_bytes());
    out[34..36].copy_from_slice(&hdr.bits_per_sample.to_le_bytes());
    out[36..40].copy_from_slice(b"data");
    out[40..44].copy_from_slice(&hdr.data_bytes.to_le_bytes());

    let period = 64usize;
    let half = period / 2;
    let quarter = period / 4;
    let amp = (amplitude as i32).abs().min(30_000);
    let mut i = 0;
    while i < samples {
        let phase = i % period;
        let val = if phase < quarter {
            (amp * phase as i32) / quarter as i32
        } else if phase < half + quarter {
            (amp * (half as i32 - phase as i32)) / quarter as i32
        } else {
            (amp * (phase as i32 - period as i32)) / quarter as i32
        };
        let bytes = (val as i16).to_le_bytes();
        out[WAV_HEADER_BYTES + i * 2] = bytes[0];
        out[WAV_HEADER_BYTES + i * 2 + 1] = bytes[1];
        i += 1;
    }
    Ok(total)
}
