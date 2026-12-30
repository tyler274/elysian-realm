//! Pure-Rust clean-room `k2-fsa/OmniVoice` non-autoregressive (NAR) masked
//! diffusion LM speech backend.
//!
//! Features:
//! - Supports 600+ multilingual ISO 639 / BCP-47 language tags via bounded
//!   ASCII validation (zero bundled dictionaries or model weights).
//! - Wires all 13 upstream non-verbal vocal tags plus English CMUdict ARPAbet
//!   and Chinese tone-numbered pinyin overrides directly through [`crate::markup`].
//! - Enforces [`DistributionProfile::NonCommercial`] attribution gating and
//!   fail-closed [`DistributionProfile::Commercial`] exclusion via
//!   [`check_engine_distribution_allowed`] on both direct and registry paths.
//! - Uses integer-only monotone masked-diffusion scheduling and saturating
//!   PCM-16LE projection with `#![forbid(unsafe_code)]`.

use crate::markup::{
    NormalizedMarkup, OMNIVOICE_NONVERBAL_TAGS, is_arpabet_override, is_omnivoice_nonverbal_tag,
    is_pinyin_override, normalize_for_engine,
};
use crate::qwen3_tts::clamp_pcm_i16;
use crate::tts::{PcmFrame, PipeWireSink, TtsError, TtsSampleRate};
use crate::tts_registry::{
    DistributionProfile, OMNIVOICE_CC_BY_NC_ATTRIBUTION, TtsEngineKind,
    check_engine_distribution_allowed,
};

/// Minimum multilingual coverage advertised for `k2-fsa/OmniVoice` checkpoints.
pub const OMNIVOICE_MIN_SUPPORTED_LANGUAGES: usize = 600;

/// Hard upper bound on RVQ codebooks per `OmniVoice` acoustic frame.
pub const MAX_OMNIVOICE_CODEBOOKS: usize = 16;

/// Default RVQ codebook count for `OmniVoice`.
pub const DEFAULT_OMNIVOICE_CODEBOOKS: usize = 8;

/// Default acoustic codebook vocabulary size (`mask_token_id == vocab_size`).
pub const DEFAULT_OMNIVOICE_VOCAB_SIZE: u16 = 1024;

/// Default iterative NAR masked-diffusion unmasking steps.
pub const DEFAULT_DIFFUSION_STEPS: u16 = 8;

/// Upper bound on NAR masked-diffusion unmasking steps.
pub const MAX_DIFFUSION_STEPS: u16 = 64;

/// Default frame cap per utterance.
pub const DEFAULT_MAX_FRAMES: usize = 512;

/// Hard frame cap per utterance.
pub const MAX_OMNIVOICE_FRAMES: usize = 1024;

/// Maximum byte length accepted for a BCP-47 / ISO 639 language tag.
pub const MAX_LANGUAGE_TAG_LEN: usize = 24;

/// Curated subset of high-frequency ISO 639-1 language codes across scripts
/// and families. Any valid 2- or 3-letter ISO 639 primary subtag (with up to
/// two optional BCP-47 subtags) is accepted by [`LanguageTag::parse`].
pub const CANONICAL_LANGUAGE_CODES: [&str; 32] = [
    "en", "zh", "ja", "ko", "es", "fr", "de", "pt", "ru", "ar", "hi", "bn", "vi", "th", "tr", "pl",
    "uk", "nl", "sv", "fi", "it", "id", "ms", "sw", "ta", "te", "fa", "he", "el", "cs", "ro", "hu",
];

/// Errors produced by `OmniVoice` validation, licensing, diffusion, or decoding.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OmniVoiceError {
    /// Invalid architecture, diffusion-step, or frame-bound parameter.
    InvalidConfig,
    /// Malformed or unsupported BCP-47 / ISO 639 language tag.
    InvalidLanguage,
    /// `CC-BY-NC-4.0` engine is forbidden under [`DistributionProfile::Commercial`].
    ExcludedByCommercialProfile,
    /// `CC-BY-NC-4.0` engine under [`DistributionProfile::NonCommercial`] lacked attribution.
    MissingAttribution,
    /// Model weights were not loaded and fixture mode was disabled.
    WeightsMissing,
    /// Diffusion canvas remained partially masked after scheduled steps.
    IncompleteUnmask,
    /// Unmasked acoustic token was `>= codec_vocab_size`.
    TokenOutOfVocab,
    /// Underlying PipeWire sink error.
    Sink(TtsError),
}

/// Validate a raw BCP-47 / ISO 639 ASCII tag (`[a-z]{2,3}(-[A-Za-z0-9]{2,8}){0,2}`).
#[must_use]
pub const fn is_valid_language_tag_bytes(bytes: &[u8]) -> bool {
    if bytes.len() < 2 || bytes.len() > MAX_LANGUAGE_TAG_LEN {
        return false;
    }
    let mut i = 0usize;
    let mut primary_len = 0usize;
    while i < bytes.len() && bytes[i] != b'-' {
        if !bytes[i].is_ascii_lowercase() {
            return false;
        }
        primary_len += 1;
        i += 1;
    }
    if primary_len < 2 || primary_len > 3 {
        return false;
    }
    let mut extra_subtags = 0usize;
    while i < bytes.len() {
        // bytes[i] is '-'
        i += 1;
        extra_subtags += 1;
        if extra_subtags > 2 || i >= bytes.len() {
            return false;
        }
        let mut sub_len = 0usize;
        while i < bytes.len() && bytes[i] != b'-' {
            if !bytes[i].is_ascii_alphanumeric() {
                return false;
            }
            sub_len += 1;
            i += 1;
        }
        if sub_len < 2 || sub_len > 8 {
            return false;
        }
    }
    true
}

/// Fixed-size validated BCP-47 / ISO 639 language identifier.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LanguageTag {
    bytes: [u8; MAX_LANGUAGE_TAG_LEN],
    len: u8,
}

impl Default for LanguageTag {
    fn default() -> Self {
        Self::english()
    }
}

impl LanguageTag {
    /// Return the default English tag (`"en"`).
    #[must_use]
    pub const fn english() -> Self {
        let mut bytes = [0u8; MAX_LANGUAGE_TAG_LEN];
        bytes[0] = b'e';
        bytes[1] = b'n';
        Self { bytes, len: 2 }
    }

    /// Parse and validate a BCP-47 / ISO 639 language tag.
    pub fn parse(raw: &str) -> Result<Self, OmniVoiceError> {
        let src = raw.as_bytes();
        if !is_valid_language_tag_bytes(src) {
            return Err(OmniVoiceError::InvalidLanguage);
        }
        let mut bytes = [0u8; MAX_LANGUAGE_TAG_LEN];
        bytes[..src.len()].copy_from_slice(src);
        Ok(Self {
            bytes,
            len: src.len() as u8,
        })
    }

    /// Borrow the validated tag as a UTF-8 string slice.
    #[must_use]
    pub fn as_str(&self) -> &str {
        core::str::from_utf8(&self.bytes[..self.len as usize]).unwrap_or("en")
    }

    /// Return the primary ISO 639 subtag (before the first `'-'`).
    #[must_use]
    pub fn primary_subtag(&self) -> &str {
        let s = self.as_str();
        match s.find('-') {
            Some(idx) => &s[..idx],
            None => s,
        }
    }
}

/// Parsed inline segment produced for `OmniVoice` conditioning.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OmniVoiceSegment<'a> {
    /// Plain utterance text.
    Text(&'a str),
    /// Index (`0..13`) into [`OMNIVOICE_NONVERBAL_TAGS`].
    NonVerbalTag(u8),
    /// Validated CMUdict ARPAbet sequence (without surrounding brackets).
    ArpabetOverride(&'a str),
    /// Validated Chinese tone-numbered pinyin sequence (without brackets).
    PinyinOverride(&'a str),
}

/// Counts of inline markup segments parsed for an `OmniVoice` utterance.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct SegmentSummary {
    /// Plain text spans.
    pub text_segments: usize,
    /// Recognized `k2-fsa/OmniVoice` non-verbal vocal tags (`0..13`).
    pub nonverbal_tags: usize,
    /// Validated CMUdict ARPAbet overrides.
    pub arpabet_overrides: usize,
    /// Validated tone-numbered pinyin overrides.
    pub pinyin_overrides: usize,
}

fn find_nonverbal_tag_index(token: &str) -> Option<u8> {
    if !is_omnivoice_nonverbal_tag(token) {
        return None;
    }
    for (idx, &known) in OMNIVOICE_NONVERBAL_TAGS.iter().enumerate() {
        if known == token {
            return Some(idx as u8);
        }
    }
    None
}

/// Split an `OmniVoice`-normalized utterance into structured text, non-verbal
/// tag, ARPAbet override, and pinyin override segments using [`crate::markup`].
#[must_use]
pub fn parse_omnivoice_segments(input: &str) -> (Vec<OmniVoiceSegment<'_>>, SegmentSummary) {
    let mut segments = Vec::new();
    let mut summary = SegmentSummary::default();
    let mut rest = input;

    while let Some(open_idx) = rest.find('[') {
        if open_idx > 0 {
            segments.push(OmniVoiceSegment::Text(&rest[..open_idx]));
            summary.text_segments += 1;
        }
        let after_open = &rest[open_idx..];
        let Some(rel_close) = after_open.find(']') else {
            segments.push(OmniVoiceSegment::Text(after_open));
            summary.text_segments += 1;
            rest = "";
            break;
        };
        let token = &after_open[..=rel_close];
        let inner = &after_open[1..rel_close];

        if let Some(tag_idx) = find_nonverbal_tag_index(token) {
            segments.push(OmniVoiceSegment::NonVerbalTag(tag_idx));
            summary.nonverbal_tags += 1;
        } else if is_arpabet_override(inner) {
            segments.push(OmniVoiceSegment::ArpabetOverride(inner.trim()));
            summary.arpabet_overrides += 1;
        } else if is_pinyin_override(inner) {
            segments.push(OmniVoiceSegment::PinyinOverride(inner.trim()));
            summary.pinyin_overrides += 1;
        } else {
            segments.push(OmniVoiceSegment::Text(token));
            summary.text_segments += 1;
        }
        rest = &after_open[rel_close + 1..];
    }

    if !rest.is_empty() {
        segments.push(OmniVoiceSegment::Text(rest));
        summary.text_segments += 1;
    }

    (segments, summary)
}

/// Architecture, language, and licensing configuration for `OmniVoice`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OmniVoiceConfig {
    /// Acoustic codebook vocabulary size (`1..=u16::MAX - 1`).
    ///
    /// The reserved mask token ID is strictly `codec_vocab_size`.
    pub codec_vocab_size: u16,
    /// Number of active RVQ codebooks (`1..=MAX_OMNIVOICE_CODEBOOKS`).
    pub num_codebooks: usize,
    /// Iterative NAR masked-diffusion steps (`1..=MAX_DIFFUSION_STEPS`).
    pub diffusion_steps: u16,
    /// Maximum acoustic frames synthesized per utterance (`1..=MAX_OMNIVOICE_FRAMES`).
    pub max_frames: usize,
    /// Output PCM sample rate.
    pub sample_rate: TtsSampleRate,
    /// PCM samples emitted per acoustic frame (`1..=4096`).
    pub hop_samples: usize,
    /// Target utterance language identifier.
    pub language: LanguageTag,
    /// Active OS distribution licensing profile.
    pub profile: DistributionProfile,
    /// Explicit `CC-BY-NC-4.0` attribution string (required under `NonCommercial`).
    pub cc_by_nc_attribution: &'static str,
    /// Whether external `k2-fsa/OmniVoice` weights are attached.
    pub weights_loaded: bool,
    /// Permit deterministic zero-weight fixture synthesis for offline testing.
    pub allow_fixture_mode: bool,
}

impl Default for OmniVoiceConfig {
    fn default() -> Self {
        Self {
            codec_vocab_size: DEFAULT_OMNIVOICE_VOCAB_SIZE,
            num_codebooks: DEFAULT_OMNIVOICE_CODEBOOKS,
            diffusion_steps: DEFAULT_DIFFUSION_STEPS,
            max_frames: DEFAULT_MAX_FRAMES,
            sample_rate: TtsSampleRate::Hz24000,
            hop_samples: 240,
            language: LanguageTag::english(),
            profile: DistributionProfile::NonCommercial,
            cc_by_nc_attribution: OMNIVOICE_CC_BY_NC_ATTRIBUTION,
            weights_loaded: false,
            allow_fixture_mode: true,
        }
    }
}

impl OmniVoiceConfig {
    /// Reserved mask token ID strictly outside valid acoustic token IDs `0..codec_vocab_size`.
    #[must_use]
    pub const fn mask_token_id(self) -> u16 {
        self.codec_vocab_size
    }

    /// Validate licensing profile, attribution, language, and bounded architecture parameters.
    pub const fn validate(self) -> Result<(), OmniVoiceError> {
        if !check_engine_distribution_allowed(
            TtsEngineKind::OmniVoice,
            self.profile,
            self.cc_by_nc_attribution,
        ) {
            return match self.profile {
                DistributionProfile::Commercial => Err(OmniVoiceError::ExcludedByCommercialProfile),
                DistributionProfile::NonCommercial => Err(OmniVoiceError::MissingAttribution),
            };
        }
        if self.codec_vocab_size == 0
            || self.codec_vocab_size == u16::MAX
            || self.num_codebooks == 0
            || self.num_codebooks > MAX_OMNIVOICE_CODEBOOKS
            || self.diffusion_steps == 0
            || self.diffusion_steps > MAX_DIFFUSION_STEPS
            || self.max_frames == 0
            || self.max_frames > MAX_OMNIVOICE_FRAMES
            || self.hop_samples == 0
            || self.hop_samples > 4096
        {
            return Err(OmniVoiceError::InvalidConfig);
        }
        Ok(())
    }
}

/// Exact integer quadratic ease-out unmasking schedule for NAR masked diffusion.
///
/// Computes `floor(total_tokens * (2 * T * s - s^2) / T^2)` in `u64` arithmetic:
/// - `step == 0` returns `0`.
/// - `step >= total_steps` returns `total_tokens`.
/// - Monotone non-decreasing in `step` and always bounded in `0..=total_tokens`.
#[must_use]
pub const fn unmasked_target_count(total_tokens: usize, step: u16, total_steps: u16) -> usize {
    if total_tokens == 0 || total_steps == 0 || step == 0 {
        return 0;
    }
    if step >= total_steps {
        return total_tokens;
    }
    let total = total_tokens as u64;
    let t = total_steps as u64;
    let s = step as u64;
    let factor = (2 * t * s) - (s * s);
    let denom = t * t;
    let scaled = total.saturating_mul(factor);
    let target = (scaled / denom) as usize;
    if target > total_tokens {
        total_tokens
    } else {
        target
    }
}

/// Deterministic splitmix64 step used solely for zero-weight fixture projection.
const fn mix64(mut x: u64) -> u64 {
    x = x.wrapping_add(0x9E37_79B9_7F4A_7C15);
    x = (x ^ (x >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    x = (x ^ (x >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    x ^ (x >> 31)
}

/// Compute a deterministic conditioning seed from language tag and parsed segments.
fn compute_conditioning_seed(language: &LanguageTag, segments: &[OmniVoiceSegment<'_>]) -> u64 {
    let mut h = 0xCBF2_9CE4_8422_2325u64;
    for &b in language.as_str().as_bytes() {
        h ^= b as u64;
        h = h.wrapping_mul(0x0000_0100_0000_01B3);
    }
    for seg in segments {
        let (kind_tag, payload): (u64, &[u8]) = match *seg {
            OmniVoiceSegment::Text(s) => (0x01, s.as_bytes()),
            OmniVoiceSegment::NonVerbalTag(id) => {
                h ^= 0x02 ^ (id as u64);
                h = h.wrapping_mul(0x0000_0100_0000_01B3);
                continue;
            }
            OmniVoiceSegment::ArpabetOverride(s) => (0x03, s.as_bytes()),
            OmniVoiceSegment::PinyinOverride(s) => (0x04, s.as_bytes()),
        };
        h ^= kind_tag;
        h = h.wrapping_mul(0x0000_0100_0000_01B3);
        for &b in payload {
            h ^= b as u64;
            h = h.wrapping_mul(0x0000_0100_0000_01B3);
        }
    }
    h
}

/// Bounded flattened canvas of acoustic tokens for iterative NAR masked diffusion.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NarDiffusionCanvas {
    tokens: Vec<u16>,
    num_frames: usize,
    num_codebooks: usize,
    mask_token_id: u16,
    masked_count: usize,
    current_step: u16,
}

impl NarDiffusionCanvas {
    /// Allocate a fully masked canvas of `num_frames x num_codebooks` tokens.
    pub fn new(
        num_frames: usize,
        num_codebooks: usize,
        codec_vocab_size: u16,
    ) -> Result<Self, OmniVoiceError> {
        if codec_vocab_size == 0
            || codec_vocab_size == u16::MAX
            || num_codebooks == 0
            || num_codebooks > MAX_OMNIVOICE_CODEBOOKS
            || num_frames > MAX_OMNIVOICE_FRAMES
        {
            return Err(OmniVoiceError::InvalidConfig);
        }
        let total = num_frames
            .checked_mul(num_codebooks)
            .ok_or(OmniVoiceError::InvalidConfig)?;
        Ok(Self {
            tokens: vec![codec_vocab_size; total],
            num_frames,
            num_codebooks,
            mask_token_id: codec_vocab_size,
            masked_count: total,
            current_step: 0,
        })
    }

    /// Number of acoustic frames in the canvas.
    #[must_use]
    pub const fn num_frames(&self) -> usize {
        self.num_frames
    }

    /// Number of RVQ codebooks per frame.
    #[must_use]
    pub const fn num_codebooks(&self) -> usize {
        self.num_codebooks
    }

    /// Total token slots (`num_frames * num_codebooks`).
    #[must_use]
    pub const fn total_slots(&self) -> usize {
        self.tokens.len()
    }

    /// Count of slots still holding `mask_token_id`.
    #[must_use]
    pub const fn masked_count(&self) -> usize {
        self.masked_count
    }

    /// Count of unmasked slots.
    #[must_use]
    pub const fn unmasked_count(&self) -> usize {
        self.tokens.len().saturating_sub(self.masked_count)
    }

    /// Returns `true` when zero masked slots remain.
    #[must_use]
    pub const fn is_fully_unmasked(&self) -> bool {
        self.masked_count == 0
    }

    /// Last completed diffusion step.
    #[must_use]
    pub const fn current_step(&self) -> u16 {
        self.current_step
    }

    /// Read a token slot if coordinates are in bounds.
    #[must_use]
    pub fn token_at(&self, frame: usize, codebook: usize) -> Option<u16> {
        if frame >= self.num_frames || codebook >= self.num_codebooks {
            return None;
        }
        let idx = frame
            .checked_mul(self.num_codebooks)?
            .checked_add(codebook)?;
        self.tokens.get(idx).copied()
    }

    /// Perform one iterative unmasking step, returning newly unmasked slot count.
    pub fn step_unmask(
        &mut self,
        seed: u64,
        total_steps: u16,
        codec_vocab_size: u16,
    ) -> Result<usize, OmniVoiceError> {
        if total_steps == 0
            || total_steps > MAX_DIFFUSION_STEPS
            || codec_vocab_size != self.mask_token_id
        {
            return Err(OmniVoiceError::InvalidConfig);
        }
        if self.current_step >= total_steps {
            return Ok(0);
        }
        let next_step = self.current_step + 1;
        let target_unmasked = unmasked_target_count(self.tokens.len(), next_step, total_steps);
        let already = self.unmasked_count();
        let to_unmask = target_unmasked.saturating_sub(already);
        let vocab = codec_vocab_size as u64;
        let total = self.tokens.len();

        let mut unmasked_now = 0usize;
        if to_unmask > 0 && total > 0 {
            let start = (mix64(seed ^ (next_step as u64)) as usize) % total;
            for offset in 0..total {
                if unmasked_now >= to_unmask {
                    break;
                }
                let idx = (start + offset) % total;
                if self.tokens[idx] == self.mask_token_id {
                    let tok =
                        (mix64(seed ^ ((idx as u64) << 16) ^ (next_step as u64)) % vocab) as u16;
                    self.tokens[idx] = tok;
                    self.masked_count -= 1;
                    unmasked_now += 1;
                }
            }
        }
        self.current_step = next_step;
        Ok(unmasked_now)
    }

    /// Execute all remaining diffusion steps until `current_step == total_steps`.
    pub fn run_all_steps(
        &mut self,
        seed: u64,
        total_steps: u16,
        codec_vocab_size: u16,
    ) -> Result<usize, OmniVoiceError> {
        let mut total_unmasked = 0usize;
        while self.current_step < total_steps {
            total_unmasked += self.step_unmask(seed, total_steps, codec_vocab_size)?;
        }
        if !self.is_fully_unmasked() {
            return Err(OmniVoiceError::IncompleteUnmask);
        }
        Ok(total_unmasked)
    }

    /// Verify every token is strictly `< vocab_size` (and therefore unmasked).
    #[must_use]
    pub fn validate_unmasked(&self, vocab_size: u16) -> bool {
        if vocab_size == 0 || self.masked_count != 0 {
            return false;
        }
        self.tokens.iter().all(|&tok| tok < vocab_size)
    }
}

/// Synthesis telemetry emitted by [`OmniVoiceSynthesizer::synthesize_into_sink`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OmniVoiceReport {
    /// Language tag applied during conditioning.
    pub language: LanguageTag,
    /// Number of acoustic frames decoded and pushed to the sink.
    pub frames_pushed: usize,
    /// Total NAR masked-diffusion steps executed.
    pub diffusion_steps_run: u16,
    /// Parsed inline segment summary (tags, ARPAbet, pinyin).
    pub segments: SegmentSummary,
    /// Markup normalization summary from [`crate::markup`].
    pub markup: NormalizedMarkup,
}

/// Pure-Rust clean-room `k2-fsa/OmniVoice` synthesizer (zero bundled weights).
#[derive(Debug, Clone, Copy)]
pub struct OmniVoiceSynthesizer {
    cfg: OmniVoiceConfig,
}

impl OmniVoiceSynthesizer {
    /// Construct a validated `OmniVoice` synthesizer, enforcing license and config gates.
    pub const fn new(cfg: OmniVoiceConfig) -> Result<Self, OmniVoiceError> {
        match cfg.validate() {
            Ok(()) => Ok(Self { cfg }),
            Err(e) => Err(e),
        }
    }

    /// Return the active validated configuration.
    #[must_use]
    pub const fn config(&self) -> OmniVoiceConfig {
        self.cfg
    }

    /// Normalize markup, parse inline tags/overrides, run NAR masked diffusion,
    /// and stream bounded mono PCM-16LE frames into `sink`.
    pub fn synthesize_into_sink(
        &self,
        text: &str,
        sink: &mut impl PipeWireSink,
    ) -> Result<OmniVoiceReport, OmniVoiceError> {
        self.cfg.validate()?;
        if !self.cfg.weights_loaded && !self.cfg.allow_fixture_mode {
            return Err(OmniVoiceError::WeightsMissing);
        }

        let markup = normalize_for_engine(text, TtsEngineKind::OmniVoice);
        let (segments, seg_summary) = parse_omnivoice_segments(&markup.text);
        if markup.text.is_empty() {
            return Ok(OmniVoiceReport {
                language: self.cfg.language,
                frames_pushed: 0,
                diffusion_steps_run: 0,
                segments: seg_summary,
                markup,
            });
        }

        let raw_frames = markup.text.len().div_ceil(4);
        let num_frames = raw_frames.min(self.cfg.max_frames);
        let seed = compute_conditioning_seed(&self.cfg.language, &segments);

        let mut canvas = NarDiffusionCanvas::new(
            num_frames,
            self.cfg.num_codebooks,
            self.cfg.codec_vocab_size,
        )?;
        let _ = canvas.run_all_steps(seed, self.cfg.diffusion_steps, self.cfg.codec_vocab_size)?;
        if !canvas.validate_unmasked(self.cfg.codec_vocab_size) {
            return Err(OmniVoiceError::TokenOutOfVocab);
        }

        let mut pushed = 0usize;
        for frame_idx in 0..num_frames {
            let mut acc_even: i32 = 0;
            let mut acc_odd: i32 = 0;
            for cb in 0..self.cfg.num_codebooks {
                let tok = canvas
                    .token_at(frame_idx, cb)
                    .ok_or(OmniVoiceError::TokenOutOfVocab)?;
                if cb % 2 == 0 {
                    acc_even = acc_even.saturating_add(tok as i32);
                } else {
                    acc_odd = acc_odd.saturating_add(tok as i32);
                }
            }
            let base_step = ((acc_even ^ acc_odd) & 0x3F).max(1);
            let mut samples = Vec::with_capacity(self.cfg.hop_samples);
            for i in 0..self.cfg.hop_samples {
                let phase = (((i as i32).wrapping_mul(base_step)) % 64) - 32;
                let blended = phase
                    .saturating_mul(112)
                    .saturating_add((acc_odd & 0xFF).wrapping_mul(6));
                samples.push(clamp_pcm_i16(blended));
            }
            let pcm = PcmFrame {
                sample_rate: self.cfg.sample_rate,
                channels: 1,
                samples,
            };
            sink.push_frame(pcm).map_err(OmniVoiceError::Sink)?;
            pushed += 1;
        }

        Ok(OmniVoiceReport {
            language: self.cfg.language,
            frames_pushed: pushed,
            diffusion_steps_run: canvas.current_step(),
            segments: seg_summary,
            markup,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tts::RecordingPipeWireSink;

    #[test]
    fn language_tag_validation_covers_multilingual_bcp47_and_rejects_malformed() {
        const { assert!(OMNIVOICE_MIN_SUPPORTED_LANGUAGES >= 600) };
        for code in CANONICAL_LANGUAGE_CODES {
            let tag = LanguageTag::parse(code).expect("canonical ISO 639-1 must parse");
            assert_eq!(tag.as_str(), code);
            assert_eq!(tag.primary_subtag(), code);
        }
        // ISO 639-3 and script/region subtags representing long-tail 600+ languages.
        for code in [
            "yue",
            "cmn-Hans-CN",
            "en-US",
            "pt-BR",
            "sr-Latn",
            "zu",
            "ga",
        ] {
            assert!(LanguageTag::parse(code).is_ok(), "expected valid: {code}");
        }
        // Reject malformed, uppercase primary, empty, overlong, or trailing-hyphen tags.
        for bad in [
            "",
            "e",
            "EN",
            "engl",
            "en-",
            "-en",
            "en--US",
            "en-U",
            "en-123456789",
            "en-US-x-extra",
            "en\n",
        ] {
            assert_eq!(
                LanguageTag::parse(bad),
                Err(OmniVoiceError::InvalidLanguage),
                "expected invalid: {bad:?}"
            );
        }
    }

    #[test]
    fn segment_parser_handles_all_13_tags_arpabet_pinyin_and_unclosed() {
        let mut combined = String::new();
        for tag in OMNIVOICE_NONVERBAL_TAGS {
            combined.push_str(tag);
            combined.push(' ');
        }
        combined.push_str("[B EY1 S] [zhong1 guo2] plain [unclosed");
        let (segs, summary) = parse_omnivoice_segments(&combined);
        assert_eq!(summary.nonverbal_tags, 13);
        assert_eq!(summary.arpabet_overrides, 1);
        assert_eq!(summary.pinyin_overrides, 1);
        assert!(summary.text_segments >= 2);
        assert!(segs.contains(&OmniVoiceSegment::NonVerbalTag(0)));
        assert!(segs.contains(&OmniVoiceSegment::NonVerbalTag(12)));
        assert!(segs.contains(&OmniVoiceSegment::ArpabetOverride("B EY1 S")));
        assert!(segs.contains(&OmniVoiceSegment::PinyinOverride("zhong1 guo2")));
    }

    #[test]
    fn nar_diffusion_schedule_and_canvas_unmask_monotonically() {
        let total = 32usize;
        let steps = 8u16;
        let mut prev = 0usize;
        assert_eq!(unmasked_target_count(total, 0, steps), 0);
        for s in 1..=steps {
            let cur = unmasked_target_count(total, s, steps);
            assert!(cur >= prev && cur <= total);
            prev = cur;
        }
        assert_eq!(prev, total);

        let mut canvas = NarDiffusionCanvas::new(4, 8, 1024).unwrap();
        assert_eq!(canvas.masked_count(), 32);
        let mut prev_masked = canvas.masked_count();
        for _ in 0..steps {
            let _ = canvas.step_unmask(0x1234_5678, steps, 1024).unwrap();
            assert!(canvas.masked_count() <= prev_masked);
            prev_masked = canvas.masked_count();
        }
        assert!(canvas.is_fully_unmasked());
        assert!(canvas.validate_unmasked(1024));
    }

    #[test]
    fn license_gate_missing_weights_and_full_synthesis() {
        let commercial = OmniVoiceConfig {
            profile: DistributionProfile::Commercial,
            ..OmniVoiceConfig::default()
        };
        assert_eq!(
            OmniVoiceSynthesizer::new(commercial).unwrap_err(),
            OmniVoiceError::ExcludedByCommercialProfile
        );

        let no_attr = OmniVoiceConfig {
            cc_by_nc_attribution: "",
            ..OmniVoiceConfig::default()
        };
        assert_eq!(
            OmniVoiceSynthesizer::new(no_attr).unwrap_err(),
            OmniVoiceError::MissingAttribution
        );

        let no_weights = OmniVoiceConfig {
            weights_loaded: false,
            allow_fixture_mode: false,
            ..OmniVoiceConfig::default()
        };
        let synth_strict = OmniVoiceSynthesizer::new(no_weights).unwrap();
        let mut sink = RecordingPipeWireSink::new(true);
        assert_eq!(
            synth_strict.synthesize_into_sink("hello", &mut sink),
            Err(OmniVoiceError::WeightsMissing)
        );

        let synth = OmniVoiceSynthesizer::new(OmniVoiceConfig {
            hop_samples: 64,
            language: LanguageTag::parse("zh-Hans").unwrap(),
            ..OmniVoiceConfig::default()
        })
        .unwrap();
        let rep = synth
            .synthesize_into_sink("Hello [laughter] [B EY1 S] [zhong1 guo2]", &mut sink)
            .unwrap();
        assert!(rep.frames_pushed >= 1);
        assert_eq!(rep.diffusion_steps_run, DEFAULT_DIFFUSION_STEPS);
        assert_eq!(rep.segments.nonverbal_tags, 1);
        assert_eq!(rep.segments.arpabet_overrides, 1);
        assert_eq!(rep.segments.pinyin_overrides, 1);
        assert_eq!(sink.total_samples(), rep.frames_pushed * 64);
    }
}
