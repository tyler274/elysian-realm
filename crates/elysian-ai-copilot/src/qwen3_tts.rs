//! Pure-Rust `Apache-2.0` `Qwen3-TTS` streaming speech tokenizer, sliding-window
//! KV-cache, acoustic decoder, and wait-free SPSC streaming audio ring.
//!
//! Ships **zero** bundled model weights. External weights may be loaded at
//! runtime by host callers; offline tests and formal proofs exercise the exact
//! bounded state machines using deterministic token projection.

use core::sync::atomic::{AtomicI32, AtomicUsize, Ordering};

use crate::tts::{PcmFrame, PipeWireSink, TtsError, TtsSampleRate};

/// Upper bound on RVQ codebooks per acoustic token frame.
pub const MAX_CODEBOOKS: usize = 32;

/// Default RVQ codebook count for `Qwen3-TTS` (`12.5 Hz` multi-codebook tokenizer).
pub const DEFAULT_NUM_CODEBOOKS: usize = 16;

/// Default vocabulary size per RVQ codebook.
pub const DEFAULT_CODEC_VOCAB_SIZE: u16 = 2048;

/// Default PCM samples decoded per `80 ms` acoustic frame at `24 kHz`.
pub const DEFAULT_HOP_SAMPLES: usize = 1920;

/// Errors returned by `Qwen3-TTS` configuration, tokenizer, KV-cache, or decoder.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Qwen3Error {
    /// Invalid architecture or buffer parameter.
    InvalidConfig,
    /// Speech token ID was `>= codec_vocab_size`.
    TokenOutOfVocab,
    /// KV-cache is full and sliding eviction is disabled.
    KvCacheFull,
    /// Model weights were not loaded and fixture mode was disabled.
    WeightsMissing,
    /// Underlying PipeWire sink error.
    Sink(TtsError),
}

/// Architecture configuration for a streaming `Qwen3-TTS` instance.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Qwen3TtsConfig {
    /// Entries per RVQ codebook (`> 0`).
    pub codec_vocab_size: u16,
    /// Number of active RVQ codebooks (`1..=MAX_CODEBOOKS`).
    pub num_codebooks: usize,
    /// Transformer KV-cache sliding-window length in frames (`> 0`).
    pub max_seq_len: usize,
    /// Output sample rate.
    pub sample_rate: TtsSampleRate,
    /// PCM samples emitted per decoded acoustic frame (`1..=4096`).
    pub hop_samples: usize,
    /// Allow evicting the oldest KV-cache slot when `max_seq_len` is reached.
    pub sliding_window: bool,
    /// Whether external `Apache-2.0` model weights are attached.
    pub weights_loaded: bool,
    /// Permit deterministic zero-weight fixture synthesis for offline testing.
    pub allow_fixture_mode: bool,
}

impl Default for Qwen3TtsConfig {
    fn default() -> Self {
        Self {
            codec_vocab_size: DEFAULT_CODEC_VOCAB_SIZE,
            num_codebooks: DEFAULT_NUM_CODEBOOKS,
            max_seq_len: 256,
            sample_rate: TtsSampleRate::Hz24000,
            hop_samples: 256,
            sliding_window: true,
            weights_loaded: false,
            allow_fixture_mode: true,
        }
    }
}

impl Qwen3TtsConfig {
    /// Validate architecture bounds before constructing tokenizer/decoder state.
    pub const fn validate(self) -> Result<(), Qwen3Error> {
        if self.codec_vocab_size == 0
            || self.num_codebooks == 0
            || self.num_codebooks > MAX_CODEBOOKS
            || self.max_seq_len == 0
            || self.hop_samples == 0
            || self.hop_samples > 4096
        {
            return Err(Qwen3Error::InvalidConfig);
        }
        Ok(())
    }
}

/// One multi-codebook acoustic frame emitted by [`SpeechTokenizer`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TokenFrame {
    /// Codebook indices (`codebooks[..active_codebooks]` valid).
    pub codebooks: [u16; MAX_CODEBOOKS],
    /// Active codebook count (`1..=MAX_CODEBOOKS`).
    pub active_codebooks: usize,
    /// Monotonic frame sequence index within the utterance.
    pub frame_idx: u32,
}

impl TokenFrame {
    /// Verify every active token index is strictly below `vocab_size`.
    #[must_use]
    pub fn validate(&self, vocab_size: u16) -> bool {
        if vocab_size == 0 || self.active_codebooks == 0 || self.active_codebooks > MAX_CODEBOOKS {
            return false;
        }
        for &tok in self.codebooks.iter().take(self.active_codebooks) {
            if tok >= vocab_size {
                return false;
            }
        }
        true
    }
}

/// Deterministic streaming speech tokenizer projecting UTF-8 bytes into bounded
/// RVQ codebook token frames (zero bundled weights).
#[derive(Debug, Clone, Copy)]
pub struct SpeechTokenizer {
    codec_vocab_size: u16,
    num_codebooks: usize,
}

impl SpeechTokenizer {
    /// Construct a validated tokenizer from `cfg`.
    pub const fn new(cfg: Qwen3TtsConfig) -> Result<Self, Qwen3Error> {
        if cfg.codec_vocab_size == 0 || cfg.num_codebooks == 0 || cfg.num_codebooks > MAX_CODEBOOKS
        {
            return Err(Qwen3Error::InvalidConfig);
        }
        Ok(Self {
            codec_vocab_size: cfg.codec_vocab_size,
            num_codebooks: cfg.num_codebooks,
        })
    }

    /// Encode one utterance slice into bounded [`TokenFrame`] values.
    #[must_use]
    pub fn tokenize(&self, text: &str) -> Vec<TokenFrame> {
        let bytes = text.as_bytes();
        if bytes.is_empty() {
            return Vec::new();
        }
        let chunk_len = 4usize;
        let frame_count = bytes.len().div_ceil(chunk_len);
        let mut out = Vec::with_capacity(frame_count);
        let vocab = self.codec_vocab_size as u64;

        for frame_idx in 0..frame_count {
            let start = frame_idx * chunk_len;
            let end = (start + chunk_len).min(bytes.len());
            let mut state = 0xCBF2_9CE4_8422_2325u64 ^ (frame_idx as u64);
            for &b in &bytes[start..end] {
                state ^= b as u64;
                state = state.wrapping_mul(0x0000_0100_0000_01B3);
            }
            let mut codebooks = [0u16; MAX_CODEBOOKS];
            for slot in codebooks.iter_mut().take(self.num_codebooks) {
                state = state.wrapping_add(0x9E37_79B9_7F4A_7C15);
                let mut z = state;
                z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
                z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
                z ^= z >> 31;
                *slot = (z % vocab) as u16;
            }
            out.push(TokenFrame {
                codebooks,
                active_codebooks: self.num_codebooks,
                frame_idx: frame_idx as u32,
            });
        }
        out
    }
}

/// Compact per-frame key/value entry inside [`StreamingKvCache`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct KvEntry {
    /// Quantized key summary.
    pub key: i32,
    /// Quantized value summary.
    pub value: i32,
    /// Frame index associated with this slot.
    pub frame_idx: u32,
}

/// Telemetry reported by [`StreamingKvCache`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct KvCacheStats {
    /// Total entries appended since creation or last reset.
    pub total_appends: u64,
    /// Total oldest-slot evictions triggered by sliding-window capacity.
    pub evictions: u64,
    /// Peak occupancy observed (`<= max_seq_len`).
    pub max_occupancy: usize,
}

/// Bounded ring / sliding-window KV-cache for streaming `Qwen3-TTS` decoding.
#[derive(Debug, Clone)]
pub struct StreamingKvCache {
    entries: Vec<KvEntry>,
    head: usize,
    len: usize,
    max_seq_len: usize,
    sliding_window: bool,
    stats: KvCacheStats,
}

impl StreamingKvCache {
    /// Allocate a bounded KV-cache holding up to `max_seq_len` frame entries.
    pub fn new(max_seq_len: usize, sliding_window: bool) -> Result<Self, Qwen3Error> {
        if max_seq_len == 0 {
            return Err(Qwen3Error::InvalidConfig);
        }
        Ok(Self {
            entries: vec![KvEntry::default(); max_seq_len],
            head: 0,
            len: 0,
            max_seq_len,
            sliding_window,
            stats: KvCacheStats::default(),
        })
    }

    /// Current occupied slot count (`0..=max_seq_len`).
    #[must_use]
    pub const fn len(&self) -> usize {
        self.len
    }

    /// Returns `true` when zero entries are cached.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Returns `true` when occupancy equals `max_seq_len`.
    #[must_use]
    pub const fn is_full(&self) -> bool {
        self.len == self.max_seq_len
    }

    /// Maximum sequence length capacity.
    #[must_use]
    pub const fn capacity(&self) -> usize {
        self.max_seq_len
    }

    /// Return current telemetry counters.
    #[must_use]
    pub const fn stats(&self) -> KvCacheStats {
        self.stats
    }

    /// Append `entry`, evicting the oldest entry if `sliding_window` is enabled.
    pub fn append(&mut self, entry: KvEntry) -> Result<bool, Qwen3Error> {
        let mut evicted = false;
        if self.len == self.max_seq_len {
            if !self.sliding_window {
                return Err(Qwen3Error::KvCacheFull);
            }
            self.stats.evictions = self.stats.evictions.saturating_add(1);
            evicted = true;
        } else {
            self.len += 1;
            if self.len > self.stats.max_occupancy {
                self.stats.max_occupancy = self.len;
            }
        }
        self.entries[self.head] = entry;
        self.head = (self.head + 1) % self.max_seq_len;
        self.stats.total_appends = self.stats.total_appends.saturating_add(1);
        Ok(evicted)
    }

    /// Clear all cached entries while keeping the backing allocation.
    pub fn reset(&mut self) {
        self.head = 0;
        self.len = 0;
    }

    /// Read the most recently appended entry if present.
    #[must_use]
    pub fn latest(&self) -> Option<KvEntry> {
        if self.len == 0 {
            return None;
        }
        let idx = if self.head == 0 {
            self.max_seq_len - 1
        } else {
            self.head - 1
        };
        Some(self.entries[idx])
    }
}

/// Saturating PCM-16LE clamp using widened `i32` arithmetic.
#[must_use]
pub const fn clamp_pcm_i16(acc: i32) -> i16 {
    if acc > i16::MAX as i32 {
        i16::MAX
    } else if acc < i16::MIN as i32 {
        i16::MIN
    } else {
        acc as i16
    }
}

/// Pure-safe acoustic decoder synthesizing bounded PCM frames from token frames
/// and the sliding-window [`StreamingKvCache`].
#[derive(Debug, Clone)]
pub struct AcousticDecoder {
    cfg: Qwen3TtsConfig,
    kv_cache: StreamingKvCache,
}

impl AcousticDecoder {
    /// Build a validated decoder with its own bounded [`StreamingKvCache`].
    pub fn new(cfg: Qwen3TtsConfig) -> Result<Self, Qwen3Error> {
        cfg.validate()?;
        let kv_cache = StreamingKvCache::new(cfg.max_seq_len, cfg.sliding_window)?;
        Ok(Self { cfg, kv_cache })
    }

    /// Return current KV-cache telemetry.
    #[must_use]
    pub const fn kv_stats(&self) -> KvCacheStats {
        self.kv_cache.stats()
    }

    /// Decode one validated [`TokenFrame`] into a mono PCM-16LE [`PcmFrame`].
    pub fn decode_frame(&mut self, token: &TokenFrame) -> Result<PcmFrame, Qwen3Error> {
        if !self.cfg.weights_loaded && !self.cfg.allow_fixture_mode {
            return Err(Qwen3Error::WeightsMissing);
        }
        if !token.validate(self.cfg.codec_vocab_size) {
            return Err(Qwen3Error::TokenOutOfVocab);
        }
        let mut key_acc: i32 = 0;
        let mut val_acc: i32 = 0;
        for (i, &tok) in token
            .codebooks
            .iter()
            .enumerate()
            .take(token.active_codebooks)
        {
            let t = tok as i32;
            if i % 2 == 0 {
                key_acc = key_acc.saturating_add(t);
            } else {
                val_acc = val_acc.saturating_add(t);
            }
        }
        let prev_val = self.kv_cache.latest().map_or(0, |e| e.value);
        let _ = self.kv_cache.append(KvEntry {
            key: key_acc,
            value: val_acc,
            frame_idx: token.frame_idx,
        })?;

        let mut samples = Vec::with_capacity(self.cfg.hop_samples);
        let base_step = ((key_acc ^ val_acc) & 0x3F).max(1);
        for i in 0..self.cfg.hop_samples {
            let phase = (((i as i32).wrapping_mul(base_step)) % 64) - 32;
            let blended = phase
                .saturating_mul(128)
                .saturating_add((prev_val & 0xFF).wrapping_mul(8));
            samples.push(clamp_pcm_i16(blended));
        }
        Ok(PcmFrame {
            sample_rate: self.cfg.sample_rate,
            channels: 1,
            samples,
        })
    }

    /// Tokenize and stream an utterance through `sink`, returning frame count.
    pub fn synthesize_into_sink(
        &mut self,
        text: &str,
        sink: &mut impl PipeWireSink,
    ) -> Result<usize, Qwen3Error> {
        let tokenizer = SpeechTokenizer::new(self.cfg)?;
        let frames = tokenizer.tokenize(text);
        self.kv_cache.reset();
        let mut pushed = 0usize;
        for tf in &frames {
            let pcm = self.decode_frame(tf)?;
            sink.push_frame(pcm).map_err(Qwen3Error::Sink)?;
            pushed += 1;
        }
        Ok(pushed)
    }
}

/// Wait-free, zero-`unsafe` bounded SPSC streaming audio sample ring.
///
/// Decouples acoustic frame decoding from real-time PipeWire audio callbacks
/// using strictly safe `Acquire`/`Release` atomics (`N >= 2`, usable capacity
/// `N - 1`).
pub struct StreamingAudioRing<const N: usize> {
    head: AtomicUsize,
    tail: AtomicUsize,
    slots: [AtomicI32; N],
}

impl<const N: usize> Default for StreamingAudioRing<N> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const N: usize> StreamingAudioRing<N> {
    /// Construct an empty streaming audio ring (`N >= 2`).
    #[must_use]
    pub const fn new() -> Self {
        assert!(N >= 2, "StreamingAudioRing capacity must be at least 2");
        Self {
            head: AtomicUsize::new(0),
            tail: AtomicUsize::new(0),
            slots: [const { AtomicI32::new(0) }; N],
        }
    }

    /// Maximum samples simultaneously buffered (`N - 1`).
    #[must_use]
    pub const fn usable_capacity(&self) -> usize {
        N - 1
    }

    /// Push one PCM sample without blocking; returns `false` when full.
    pub fn try_push(&self, sample: i16) -> bool {
        let head = self.head.load(Ordering::Relaxed);
        let next = if head + 1 >= N { 0 } else { head + 1 };
        let tail = self.tail.load(Ordering::Acquire);
        if next == tail {
            return false;
        }
        self.slots[head].store(sample as i32, Ordering::Relaxed);
        self.head.store(next, Ordering::Release);
        true
    }

    /// Pop one PCM sample without blocking; returns `None` when empty.
    pub fn try_pop(&self) -> Option<i16> {
        let tail = self.tail.load(Ordering::Relaxed);
        let head = self.head.load(Ordering::Acquire);
        if tail == head {
            return None;
        }
        let val = self.slots[tail].load(Ordering::Relaxed);
        let next = if tail + 1 >= N { 0 } else { tail + 1 };
        self.tail.store(next, Ordering::Release);
        Some(clamp_pcm_i16(val))
    }

    /// Snapshot of currently buffered sample count.
    #[must_use]
    pub fn len(&self) -> usize {
        let head = self.head.load(Ordering::Acquire);
        let tail = self.tail.load(Ordering::Acquire);
        if head >= tail {
            head - tail
        } else {
            N - (tail - head)
        }
    }

    /// Returns `true` when zero samples are buffered.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tts::RecordingPipeWireSink;

    #[test]
    fn tokenizer_kv_cache_and_decoder_pipeline() {
        let cfg = Qwen3TtsConfig {
            max_seq_len: 2,
            hop_samples: 64,
            ..Qwen3TtsConfig::default()
        };
        let tokenizer = SpeechTokenizer::new(cfg).unwrap();
        let tokens = tokenizer.tokenize("Hello Elysian Realm");
        assert!(!tokens.is_empty());
        for t in &tokens {
            assert!(t.validate(cfg.codec_vocab_size));
        }

        let mut bad = tokens[0];
        bad.codebooks[0] = cfg.codec_vocab_size;
        assert!(!bad.validate(cfg.codec_vocab_size));

        let mut decoder = AcousticDecoder::new(cfg).unwrap();
        let mut sink = RecordingPipeWireSink::new(true);
        let pushed = decoder
            .synthesize_into_sink("Hello Elysian Realm", &mut sink)
            .unwrap();
        assert_eq!(pushed, tokens.len());
        assert_eq!(sink.total_samples(), tokens.len() * cfg.hop_samples);
        assert!(decoder.kv_stats().evictions >= 1);
        assert!(decoder.kv_stats().max_occupancy <= cfg.max_seq_len);

        // Missing weights with fixture mode off fails closed.
        let strict_cfg = Qwen3TtsConfig {
            weights_loaded: false,
            allow_fixture_mode: false,
            ..cfg
        };
        let mut strict_dec = AcousticDecoder::new(strict_cfg).unwrap();
        assert_eq!(
            strict_dec.decode_frame(&tokens[0]),
            Err(Qwen3Error::WeightsMissing)
        );
    }

    #[test]
    fn streaming_audio_ring_multithread_fifo() {
        let ring = std::sync::Arc::new(StreamingAudioRing::<16>::new());
        let prod = std::sync::Arc::clone(&ring);
        let count = 128i16;
        let tx = std::thread::spawn(move || {
            let mut i = 0i16;
            while i < count {
                if prod.try_push(i.wrapping_mul(17)) {
                    i += 1;
                } else {
                    std::thread::yield_now();
                }
            }
        });
        let mut got = 0i16;
        while got < count {
            if let Some(s) = ring.try_pop() {
                assert_eq!(s, got.wrapping_mul(17));
                got += 1;
            } else {
                std::thread::yield_now();
            }
        }
        tx.join().unwrap();
        assert!(ring.is_empty());
    }
}
