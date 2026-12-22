//! Deterministic CC0 public-domain audio/video synthesizer with offline fallback.

use crate::MediaError;

/// Canonical CC0 public-domain reference clip metadata with SHA-256 integrity pin.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ClipSpec {
    /// Human-readable clip identifier.
    pub name: &'static str,
    /// Public-domain / CC0 license marker.
    pub license: &'static str,
    /// Expected SHA-256 hex digest when an external clip is supplied.
    pub sha256_hex: &'static str,
    /// Fallback duration in milliseconds for deterministic offline synthesis.
    pub duration_ms: u32,
}

/// Default offline-first CC0 harmonic test fixture descriptor.
pub const DEFAULT_CC0_FIXTURE: ClipSpec = ClipSpec {
    name: "elysian-cc0-harmonic-bars-v1",
    license: "CC0-1.0",
    sha256_hex: "0000000000000000000000000000000000000000000000000000000000000000",
    duration_ms: 2000,
};

/// Result of resolving a clip spec (always succeeds offline via synthesis).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClipSource {
    /// Verified external clip matched its expected SHA-256 digest.
    ExternalVerified,
    /// Deterministic offline CC0 synthesis used as fallback.
    OfflineSynthesized,
}

/// Select verified external clip when digest matches, else fall back offline.
#[must_use]
pub fn resolve_cc0_source(spec: ClipSpec, observed_sha256: Option<&str>) -> ClipSource {
    match observed_sha256 {
        Some(hex) if hex.eq_ignore_ascii_case(spec.sha256_hex) && !is_zero_digest(hex) => {
            ClipSource::ExternalVerified
        }
        _ => ClipSource::OfflineSynthesized,
    }
}

fn is_zero_digest(hex: &str) -> bool {
    !hex.is_empty() && hex.bytes().all(|b| b == b'0')
}

/// Fast deterministic sine approximation in `[-1.0, 1.0]` using `f64` radians.
#[must_use]
pub fn sine_wave(phase_0_1: f64) -> f64 {
    let wrapped = phase_0_1 - phase_0_1.floor();
    let x = wrapped * core::f64::consts::TAU;
    x.sin()
}

/// Synthesize deterministic multi-channel classical harmonic PCM (`i16`, interleaved).
///
/// Uses a CC0 C-major / A-minor / F-major / G7 progression with smooth
/// attack/release envelope to avoid DC offset or clipping across 1..=8 channels.
pub fn synthesize_harmonic_pcm_i16(
    sample_rate_hz: u32,
    channels: u8,
    duration_ms: u32,
) -> Result<Vec<i16>, MediaError> {
    if sample_rate_hz == 0 || sample_rate_hz > 384_000 {
        return Err(MediaError::InvalidSampleRate);
    }
    if channels == 0 || channels > 8 {
        return Err(MediaError::InvalidChannelCount);
    }
    let frames = (u64::from(sample_rate_hz) * u64::from(duration_ms)) / 1000;
    let total_samples = frames
        .checked_mul(u64::from(channels))
        .ok_or(MediaError::Overflow)?;
    let mut out =
        Vec::with_capacity(usize::try_from(total_samples).map_err(|_| MediaError::Overflow)?);

    // Four chords (Hz): C4-E4-G4, A3-C4-E4, F3-A3-C4, G3-B3-D4.
    const CHORDS: [[f64; 3]; 4] = [
        [261.6256, 329.6276, 391.9954],
        [220.0000, 261.6256, 329.6276],
        [174.6141, 220.0000, 261.6256],
        [195.9977, 246.9417, 293.6648],
    ];
    let chord_len = (frames / 4).max(1);
    let sr = f64::from(sample_rate_hz);

    for f in 0..frames {
        let chord_idx = ((f / chord_len) as usize).min(3);
        let local = f % chord_len;
        let t = (f as f64) / sr;
        let env = smooth_envelope(local, chord_len);
        let chord = CHORDS[chord_idx];
        let base_mix = (sine_wave(t * chord[0])
            + 0.7 * sine_wave(t * chord[1])
            + 0.5 * sine_wave(t * chord[2]))
            / 2.2;
        let lfe_wave = sine_wave(t * (chord[0] * 0.5));

        for ch in 0..channels {
            // Subtle per-channel harmonic phase variation for realistic stereo/5.1 downmix.
            let sample_f = match (channels, ch) {
                (6, 3) => 0.35 * env * lfe_wave, // LFE channel
                (6, 2) => 0.65 * env * base_mix, // Center channel
                _ => {
                    let detune = 1.0 + (f64::from(ch) * 0.0015);
                    let voice = sine_wave(t * chord[(ch as usize) % 3] * detune);
                    0.55 * env * (0.75 * base_mix + 0.25 * voice)
                }
            };
            let clamped = (sample_f * 20_000.0).clamp(-32_767.0, 32_767.0);
            out.push(clamped as i16);
        }
    }
    Ok(out)
}

fn smooth_envelope(local: u64, chord_len: u64) -> f64 {
    let ramp = (chord_len / 12).max(1);
    if local < ramp {
        (local as f64) / (ramp as f64)
    } else if local + ramp > chord_len {
        (chord_len.saturating_sub(local) as f64) / (ramp as f64)
    } else {
        1.0
    }
}

/// Encode interleaved `i16` PCM samples into a canonical RIFF/WAVE byte buffer.
pub fn encode_wav_i16(
    sample_rate_hz: u32,
    channels: u8,
    samples: &[i16],
) -> Result<Vec<u8>, MediaError> {
    if sample_rate_hz == 0 || sample_rate_hz > 384_000 {
        return Err(MediaError::InvalidSampleRate);
    }
    if channels == 0 || channels > 8 {
        return Err(MediaError::InvalidChannelCount);
    }
    let data_bytes = u32::try_from(samples.len().checked_mul(2).ok_or(MediaError::Overflow)?)
        .map_err(|_| MediaError::Overflow)?;
    let byte_rate = sample_rate_hz
        .checked_mul(u32::from(channels))
        .and_then(|v| v.checked_mul(2))
        .ok_or(MediaError::Overflow)?;
    let block_align = u16::from(channels) * 2;
    let riff_size = 36u32.checked_add(data_bytes).ok_or(MediaError::Overflow)?;

    let mut buf = Vec::with_capacity(44 + samples.len() * 2);
    buf.extend_from_slice(b"RIFF");
    buf.extend_from_slice(&riff_size.to_le_bytes());
    buf.extend_from_slice(b"WAVE");
    buf.extend_from_slice(b"fmt ");
    buf.extend_from_slice(&16u32.to_le_bytes());
    buf.extend_from_slice(&1u16.to_le_bytes()); // PCM
    buf.extend_from_slice(&u16::from(channels).to_le_bytes());
    buf.extend_from_slice(&sample_rate_hz.to_le_bytes());
    buf.extend_from_slice(&byte_rate.to_le_bytes());
    buf.extend_from_slice(&block_align.to_le_bytes());
    buf.extend_from_slice(&16u16.to_le_bytes());
    buf.extend_from_slice(b"data");
    buf.extend_from_slice(&data_bytes.to_le_bytes());
    for s in samples {
        buf.extend_from_slice(&s.to_le_bytes());
    }
    Ok(buf)
}

/// Generate one deterministic YUV420P frame with 8 color bars + binary timecode strip.
#[must_use]
pub fn generate_yuv420p_frame(width: usize, height: usize, frame_index: u32) -> Vec<u8> {
    let w = width & !1;
    let h = height & !1;
    // 8 standard BT.709-like (Y, U, V) color bars.
    const BARS: [(u8, u8, u8); 8] = [
        (235, 128, 128), // white
        (210, 16, 146),  // yellow
        (170, 166, 16),  // cyan
        (145, 54, 34),   // green
        (106, 202, 222), // magenta
        (81, 90, 240),   // red
        (41, 240, 110),  // blue
        (16, 128, 128),  // black
    ];
    let y_len = w * h;
    let uv_len = (w / 2) * (h / 2);
    let mut frame = vec![16u8; y_len + 2 * uv_len];
    let tc_height = (h / 8).max(2);
    let tc_y_start = h.saturating_sub(tc_height);
    let bit_w = (w / 16).max(1);

    for y in 0..h {
        let row_off = y * w;
        if y < tc_y_start {
            let shift = ((frame_index as usize) * 8) % w.max(1);
            for x in 0..w {
                let bar = (((x + shift) * 8) / w.max(1)) % 8;
                frame[row_off + x] = BARS[bar].0;
            }
        } else {
            // Bottom strip encodes 16-bit frame_index for deterministic sync checks.
            for x in 0..w {
                let bit_idx = (x / bit_w).min(15);
                let is_set = ((frame_index >> bit_idx) & 1) == 1;
                frame[row_off + x] = if is_set { 235 } else { 16 };
            }
        }
    }

    let u_off = y_len;
    let v_off = y_len + uv_len;
    for cy in 0..(h / 2) {
        let y = cy * 2;
        let uv_row = cy * (w / 2);
        if y < tc_y_start {
            let shift = ((frame_index as usize) * 8) % w.max(1);
            for cx in 0..(w / 2) {
                let x = cx * 2;
                let bar = (((x + shift) * 8) / w.max(1)) % 8;
                frame[u_off + uv_row + cx] = BARS[bar].1;
                frame[v_off + uv_row + cx] = BARS[bar].2;
            }
        } else {
            for cx in 0..(w / 2) {
                frame[u_off + uv_row + cx] = 128;
                frame[v_off + uv_row + cx] = 128;
            }
        }
    }
    frame
}
