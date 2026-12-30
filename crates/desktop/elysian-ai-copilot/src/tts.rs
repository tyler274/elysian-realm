//! Qwen3-TTS local speech synthesis adapter and PipeWire streaming PCM sink interface.

/// Supported PCM output sample rates for Qwen3-TTS local playback.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TtsSampleRate {
    /// 16 kHz narrow/voice rate.
    Hz16000 = 16_000,
    /// 22.05 kHz rate.
    Hz22050 = 22_050,
    /// 24 kHz default Qwen3-TTS rate.
    Hz24000 = 24_000,
    /// 48 kHz native PipeWire graph rate.
    Hz48000 = 48_000,
}

impl TtsSampleRate {
    /// Return the numeric sample rate in Hz.
    #[must_use]
    pub const fn as_hz(self) -> u32 {
        self as u32
    }
}

/// Errors returned by TTS sanitization, chunking, or PipeWire sink operations.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TtsError {
    /// Utterance was empty or exceeded the byte cap.
    InvalidUtterance,
    /// Utterance contained disallowed control characters.
    ForbiddenControlChar,
    /// Chunk size was zero or exceeded the safe frame limit.
    InvalidChunkSize,
    /// Downstream PipeWire sink was unavailable or rejected audio.
    SinkUnavailable,
}

/// Single mono or stereo PCM-16LE frame pushed into a PipeWire sink.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PcmFrame {
    /// Sample rate in Hz.
    pub sample_rate: TtsSampleRate,
    /// Channel count (`1` for mono, `2` for stereo).
    pub channels: u8,
    /// Interleaved signed 16-bit PCM samples.
    pub samples: Vec<i16>,
}

/// Checked duration helper safe against integer overflow for all `u32` inputs.
#[must_use]
pub const fn duration_ms_checked(sample_count: u32, sample_rate_hz: u32) -> Option<u64> {
    if sample_rate_hz == 0 {
        return None;
    }
    let numerator = match (sample_count as u64).checked_mul(1_000) {
        Some(value) => value,
        None => return None,
    };
    Some(numerator / (sample_rate_hz as u64))
}

/// Sanitize utterance text before synthesis (rejects ESC/BEL/DEL/C0 controls except space/tab/newline).
pub fn sanitize_utterance(text: &str, max_bytes: usize) -> Result<&str, TtsError> {
    let trimmed = text.trim();
    if trimmed.is_empty() || trimmed.len() > max_bytes {
        return Err(TtsError::InvalidUtterance);
    }
    for ch in trimmed.chars() {
        let code = ch as u32;
        if code == 0x1B || code == 0x7F || (code < 0x20 && ch != '\n' && ch != '\t') {
            return Err(TtsError::ForbiddenControlChar);
        }
    }
    Ok(trimmed)
}

/// PipeWire streaming audio sink interface.
pub trait PipeWireSink {
    /// Enqueue a single PCM frame for playback.
    fn push_frame(&mut self, frame: PcmFrame) -> Result<(), TtsError>;
    /// Flush queued audio immediately (used for barge-in / voice toggle mute).
    fn flush(&mut self);
}

/// Pure-safe in-memory PipeWire sink capturing streamed frames for offline tests.
#[derive(Debug, Default)]
pub struct RecordingPipeWireSink {
    /// Whether the sink accepts frames (false simulates headless/no-audio).
    pub available: bool,
    /// Frames pushed since last flush.
    pub frames: Vec<PcmFrame>,
    /// Number of flush invocations.
    pub flush_count: usize,
}

impl RecordingPipeWireSink {
    /// Create a sink with explicit availability.
    #[must_use]
    pub const fn new(available: bool) -> Self {
        Self {
            available,
            frames: Vec::new(),
            flush_count: 0,
        }
    }

    /// Total interleaved samples queued in the sink.
    #[must_use]
    pub fn total_samples(&self) -> usize {
        self.frames.iter().map(|f| f.samples.len()).sum()
    }
}

impl PipeWireSink for RecordingPipeWireSink {
    fn push_frame(&mut self, frame: PcmFrame) -> Result<(), TtsError> {
        if !self.available {
            return Err(TtsError::SinkUnavailable);
        }
        self.frames.push(frame);
        Ok(())
    }

    fn flush(&mut self) {
        self.frames.clear();
        self.flush_count += 1;
    }
}

/// Streaming Qwen3-TTS adapter emitting bounded synthetic PCM chunks offline.
#[derive(Debug, Clone, Copy)]
pub struct Qwen3TtsAdapter {
    /// Output sample rate.
    pub sample_rate: TtsSampleRate,
    /// Maximum UTF-8 utterance bytes accepted.
    pub max_utterance_bytes: usize,
    /// Samples per streamed PCM frame.
    pub chunk_samples: usize,
    /// Whether voice output is currently muted.
    pub muted: bool,
}

impl Default for Qwen3TtsAdapter {
    fn default() -> Self {
        Self {
            sample_rate: TtsSampleRate::Hz24000,
            max_utterance_bytes: 2048,
            chunk_samples: 256,
            muted: false,
        }
    }
}

impl Qwen3TtsAdapter {
    /// Synthesize sanitized text into chunked mono PCM-16LE frames pushed to `sink`.
    pub fn synthesize_streaming(
        &self,
        utterance: &str,
        sink: &mut impl PipeWireSink,
    ) -> Result<usize, TtsError> {
        let clean = sanitize_utterance(utterance, self.max_utterance_bytes)?;
        if self.chunk_samples == 0 || self.chunk_samples > 4096 {
            return Err(TtsError::InvalidChunkSize);
        }
        if self.muted {
            sink.flush();
            return Ok(0);
        }
        // Deterministic fixture waveform proportional to text length (no model weights required).
        let total_samples = clean.len().saturating_mul(16).max(self.chunk_samples);
        let mut emitted = 0usize;
        let mut pushed_frames = 0usize;
        while emitted < total_samples {
            let n = (total_samples - emitted).min(self.chunk_samples);
            let mut samples = Vec::with_capacity(n);
            for i in 0..n {
                let phase = ((emitted + i) % 32) as i16;
                samples.push((phase - 16) * 256);
            }
            sink.push_frame(PcmFrame {
                sample_rate: self.sample_rate,
                channels: 1,
                samples,
            })?;
            emitted += n;
            pushed_frames += 1;
        }
        Ok(pushed_frames)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn streaming_tts_sanitizes_and_flushes_on_mute() {
        let mut sink = RecordingPipeWireSink::new(true);
        let adapter = Qwen3TtsAdapter::default();
        let frames = adapter
            .synthesize_streaming("Ready for review", &mut sink)
            .unwrap();
        assert!(frames >= 1);
        assert_eq!(sink.total_samples(), "Ready for review".len() * 16);
        assert_eq!(
            duration_ms_checked(24_000, TtsSampleRate::Hz24000.as_hz()),
            Some(1_000)
        );
        assert_eq!(
            adapter.synthesize_streaming("bad\x1b[31mtext", &mut sink),
            Err(TtsError::ForbiddenControlChar)
        );

        let muted = Qwen3TtsAdapter {
            muted: true,
            ..adapter
        };
        assert_eq!(muted.synthesize_streaming("quiet", &mut sink), Ok(0));
        assert_eq!(sink.total_samples(), 0);
        assert_eq!(sink.flush_count, 1);

        let mut absent = RecordingPipeWireSink::new(false);
        assert_eq!(
            adapter.synthesize_streaming("hello", &mut absent),
            Err(TtsError::SinkUnavailable)
        );
    }
}
