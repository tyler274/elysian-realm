//! Pluggable multi-engine TTS trait and distribution-profile engine registry.
//!
//! Supports `Qwen3-TTS` (primary, `Apache-2.0`), `OmniVoice`
//! (`CC-BY-NC-4.0`, permitted under [`DistributionProfile::NonCommercial`]
//! with explicit attribution and fail-closed excluded under
//! [`DistributionProfile::Commercial`]), and `Kokoro-82M` (compact CPU
//! fallback, `Apache-2.0`).

use crate::markup::{NormalizedMarkup, normalize_for_engine};
use crate::omnivoice::{OmniVoiceConfig, OmniVoiceError, OmniVoiceSynthesizer};
use crate::qwen3_tts::{AcousticDecoder, Qwen3Error, Qwen3TtsConfig};
use crate::tts::{PipeWireSink, Qwen3TtsAdapter, TtsError, TtsSampleRate};

/// Supported local speech synthesis engine families.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TtsEngineKind {
    /// Primary neural TTS engine (`Apache-2.0`).
    Qwen3Tts,
    /// Opt-in expressive TTS engine supporting 13 non-verbal tags and
    /// ARPAbet/pinyin overrides (`CC-BY-NC-4.0`).
    OmniVoice,
    /// Compact CPU fallback TTS engine (`Apache-2.0`).
    Kokoro82M,
}

/// Model license classification tracked by the engine registry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TtsEngineLicense {
    /// Apache License 2.0 (permitted by default).
    Apache2,
    /// Creative Commons Attribution-NonCommercial 4.0 (requires explicit opt-in).
    CcByNc4,
}

/// Static capability and licensing metadata for a registered TTS engine.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TtsEngineMetadata {
    /// Engine family identifier.
    pub kind: TtsEngineKind,
    /// Canonical model ID exposed via `/v1/models` and MCP tools.
    pub model_id: &'static str,
    /// Model license class.
    pub license: TtsEngineLicense,
    /// Native PCM output sample rate.
    pub default_sample_rate: TtsSampleRate,
    /// Whether the engine consumes the 13 `k2-fsa/OmniVoice` non-verbal tags.
    pub supports_nonverbal_tags: bool,
    /// Whether the engine consumes CMUdict ARPAbet and tone-numbered pinyin overrides.
    pub supports_pronunciation_override: bool,
    /// Whether the engine is suitable as a compact CPU fallback.
    pub cpu_fallback: bool,
}

/// Return static metadata for `kind`.
#[must_use]
pub const fn engine_metadata(kind: TtsEngineKind) -> TtsEngineMetadata {
    match kind {
        TtsEngineKind::Qwen3Tts => TtsEngineMetadata {
            kind,
            model_id: "qwen3-tts",
            license: TtsEngineLicense::Apache2,
            default_sample_rate: TtsSampleRate::Hz24000,
            supports_nonverbal_tags: false,
            supports_pronunciation_override: false,
            cpu_fallback: false,
        },
        TtsEngineKind::OmniVoice => TtsEngineMetadata {
            kind,
            model_id: "omnivoice",
            license: TtsEngineLicense::CcByNc4,
            default_sample_rate: TtsSampleRate::Hz24000,
            supports_nonverbal_tags: true,
            supports_pronunciation_override: true,
            cpu_fallback: false,
        },
        TtsEngineKind::Kokoro82M => TtsEngineMetadata {
            kind,
            model_id: "kokoro-82m",
            license: TtsEngineLicense::Apache2,
            default_sample_rate: TtsSampleRate::Hz24000,
            supports_nonverbal_tags: false,
            supports_pronunciation_override: false,
            cpu_fallback: true,
        },
    }
}

/// Default attribution string required when bundling `k2-fsa/OmniVoice`.
pub const OMNIVOICE_CC_BY_NC_ATTRIBUTION: &str =
    "k2-fsa/OmniVoice (CC-BY-NC-4.0, non-commercial use only)";

/// Declarative OS distribution licensing profile.
///
/// Defaults to [`DistributionProfile::NonCommercial`] so `OmniVoice` may ship
/// alongside `Qwen3-TTS` with proper `CC-BY-NC-4.0` attribution. Switching to
/// [`DistributionProfile::Commercial`] fail-closed excludes all `CC-BY-NC`
/// engines with a single toggle.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DistributionProfile {
    /// Non-commercial Elysian Realm profile: permits `CC-BY-NC` weights when
    /// an explicit non-empty attribution string is supplied.
    NonCommercial,
    /// Commercial-safe profile: strictly excludes all `CC-BY-NC` engines.
    Commercial,
}

impl DistributionProfile {
    /// Returns `true` when this profile forbids all `CC-BY-NC` engines.
    #[must_use]
    pub const fn is_commercial_safe(self) -> bool {
        matches!(self, DistributionProfile::Commercial)
    }
}

/// Check whether `kind` may be enabled under `profile` and `attribution`.
///
/// - `Apache-2.0` engines (`Qwen3Tts`, `Kokoro82M`) are always permitted.
/// - `CC-BY-NC` engines (`OmniVoice`) are **strictly excluded** under
///   [`DistributionProfile::Commercial`], and under
///   [`DistributionProfile::NonCommercial`] require a non-empty attribution
///   string.
#[must_use]
pub const fn check_engine_distribution_allowed(
    kind: TtsEngineKind,
    profile: DistributionProfile,
    attribution: &str,
) -> bool {
    match kind {
        TtsEngineKind::Qwen3Tts | TtsEngineKind::Kokoro82M => true,
        TtsEngineKind::OmniVoice => match profile {
            DistributionProfile::Commercial => false,
            DistributionProfile::NonCommercial => !attribution.is_empty(),
        },
    }
}

/// Errors produced by engine selection or synthesis dispatch.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RegistryError {
    /// `CC-BY-NC` engine is forbidden under [`DistributionProfile::Commercial`].
    ExcludedByCommercialProfile,
    /// `CC-BY-NC` engine under [`DistributionProfile::NonCommercial`] lacked attribution.
    MissingAttribution,
    /// Requested engine is unavailable and fallback is disabled or absent.
    EngineUnavailable,
    /// Underlying synthesis or PipeWire sink error.
    Synthesis(TtsError),
    /// Error from the pure-Rust `Qwen3-TTS` streaming backend.
    Qwen3Backend(Qwen3Error),
    /// Error from the pure-Rust `OmniVoice` NAR diffusion LM backend.
    OmniVoiceBackend(OmniVoiceError),
}

/// Request handed to a [`TtsEngine`] implementation.
#[derive(Debug, Clone)]
pub struct TtsSynthesisRequest<'a> {
    /// Raw utterance text (may contain non-verbal tags or pronunciation overrides).
    pub text: &'a str,
    /// Voice profile identifier.
    pub voice: &'a str,
    /// Speech rate multiplier (`0.5..=2.0`, default `1.0`).
    pub speed: f32,
}

/// Result of routing a synthesis request through [`TtsEngineRegistry`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SynthesisReport {
    /// Engine actually used (may be `Kokoro82M` on fallback).
    pub engine: TtsEngineKind,
    /// Number of PCM frames pushed into the sink.
    pub frames_pushed: usize,
    /// Markup normalization summary applied for `engine`.
    pub markup: NormalizedMarkup,
}

/// Pluggable local speech synthesis engine interface.
pub trait TtsEngine {
    /// Return static metadata describing this engine.
    fn metadata(&self) -> TtsEngineMetadata;

    /// Synthesize already-normalized text into `sink`.
    fn synthesize(
        &self,
        normalized_text: &str,
        req: &TtsSynthesisRequest<'_>,
        sink: &mut impl PipeWireSink,
    ) -> Result<usize, RegistryError>;
}

/// Pure-Rust `Apache-2.0` `Qwen3-TTS` engine wired into [`TtsEngine`].
#[derive(Debug, Clone, Copy)]
pub struct Qwen3TtsStreamingEngine {
    cfg: Qwen3TtsConfig,
}

impl Qwen3TtsStreamingEngine {
    /// Construct a `Qwen3-TTS` streaming engine from `cfg`.
    #[must_use]
    pub const fn new(cfg: Qwen3TtsConfig) -> Self {
        Self { cfg }
    }
}

impl TtsEngine for Qwen3TtsStreamingEngine {
    fn metadata(&self) -> TtsEngineMetadata {
        engine_metadata(TtsEngineKind::Qwen3Tts)
    }

    fn synthesize(
        &self,
        normalized_text: &str,
        _req: &TtsSynthesisRequest<'_>,
        sink: &mut impl PipeWireSink,
    ) -> Result<usize, RegistryError> {
        let mut decoder = AcousticDecoder::new(self.cfg).map_err(RegistryError::Qwen3Backend)?;
        decoder
            .synthesize_into_sink(normalized_text, sink)
            .map_err(RegistryError::Qwen3Backend)
    }
}

/// Pure-Rust `CC-BY-NC-4.0` `k2-fsa/OmniVoice` engine wired into [`TtsEngine`].
#[derive(Debug, Clone, Copy)]
pub struct OmniVoiceEngine {
    cfg: OmniVoiceConfig,
}

impl OmniVoiceEngine {
    /// Construct an `OmniVoice` NAR diffusion engine from `cfg`.
    #[must_use]
    pub const fn new(cfg: OmniVoiceConfig) -> Self {
        Self { cfg }
    }
}

impl TtsEngine for OmniVoiceEngine {
    fn metadata(&self) -> TtsEngineMetadata {
        engine_metadata(TtsEngineKind::OmniVoice)
    }

    fn synthesize(
        &self,
        normalized_text: &str,
        _req: &TtsSynthesisRequest<'_>,
        sink: &mut impl PipeWireSink,
    ) -> Result<usize, RegistryError> {
        let synth = OmniVoiceSynthesizer::new(self.cfg).map_err(RegistryError::OmniVoiceBackend)?;
        synth
            .synthesize_into_sink(normalized_text, sink)
            .map(|r| r.frames_pushed)
            .map_err(RegistryError::OmniVoiceBackend)
    }
}

/// Offline fixture adapter implementing [`TtsEngine`] on top of [`Qwen3TtsAdapter`].
#[derive(Debug, Clone, Copy)]
pub struct FixtureTtsEngine {
    kind: TtsEngineKind,
    adapter: Qwen3TtsAdapter,
}

impl FixtureTtsEngine {
    /// Build an offline engine adapter for `kind`.
    #[must_use]
    pub const fn new(kind: TtsEngineKind, adapter: Qwen3TtsAdapter) -> Self {
        Self { kind, adapter }
    }
}

impl TtsEngine for FixtureTtsEngine {
    fn metadata(&self) -> TtsEngineMetadata {
        engine_metadata(self.kind)
    }

    fn synthesize(
        &self,
        normalized_text: &str,
        _req: &TtsSynthesisRequest<'_>,
        sink: &mut impl PipeWireSink,
    ) -> Result<usize, RegistryError> {
        self.adapter
            .synthesize_streaming(normalized_text, sink)
            .map_err(RegistryError::Synthesis)
    }
}

/// Runtime availability bitflags for the three supported TTS engine families.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EngineAvailability {
    /// Whether `Qwen3-TTS` weights/runtime are available.
    pub qwen3_tts: bool,
    /// Whether `OmniVoice` weights/runtime are available.
    pub omnivoice: bool,
    /// Whether `Kokoro-82M` CPU fallback is available.
    pub kokoro_82m: bool,
}

impl EngineAvailability {
    /// Check whether `kind` is marked available.
    #[must_use]
    pub const fn has(self, kind: TtsEngineKind) -> bool {
        match kind {
            TtsEngineKind::Qwen3Tts => self.qwen3_tts,
            TtsEngineKind::OmniVoice => self.omnivoice,
            TtsEngineKind::Kokoro82M => self.kokoro_82m,
        }
    }
}

/// Multi-engine registry enforcing [`DistributionProfile`] licensing and CPU fallback.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TtsEngineRegistry {
    /// Primary preferred engine (defaults to low-latency `Qwen3Tts`).
    pub preferred: TtsEngineKind,
    /// Active OS distribution profile (defaults to `NonCommercial`).
    pub profile: DistributionProfile,
    /// Explicit `CC-BY-NC-4.0` attribution string required for `OmniVoice`.
    pub cc_by_nc_attribution: &'static str,
    /// Allow falling back to compact CPU `Kokoro82M` if primary is unavailable.
    pub allow_cpu_fallback: bool,
}

impl Default for TtsEngineRegistry {
    fn default() -> Self {
        Self {
            preferred: TtsEngineKind::Qwen3Tts,
            profile: DistributionProfile::NonCommercial,
            cc_by_nc_attribution: OMNIVOICE_CC_BY_NC_ATTRIBUTION,
            allow_cpu_fallback: true,
        }
    }
}

impl TtsEngineRegistry {
    /// Select an engine honoring [`DistributionProfile`] gating and fallback.
    pub const fn select_engine(
        self,
        requested: Option<TtsEngineKind>,
        avail: EngineAvailability,
    ) -> Result<TtsEngineKind, RegistryError> {
        let target = match requested {
            Some(kind) => kind,
            None => self.preferred,
        };

        if !check_engine_distribution_allowed(target, self.profile, self.cc_by_nc_attribution) {
            return match self.profile {
                DistributionProfile::Commercial => Err(RegistryError::ExcludedByCommercialProfile),
                DistributionProfile::NonCommercial => Err(RegistryError::MissingAttribution),
            };
        }
        if avail.has(target) {
            return Ok(target);
        }
        if self.allow_cpu_fallback
            && !matches!(target, TtsEngineKind::Kokoro82M)
            && avail.kokoro_82m
        {
            return Ok(TtsEngineKind::Kokoro82M);
        }
        Err(RegistryError::EngineUnavailable)
    }

    /// Normalize markup for the selected engine and synthesize into `sink`.
    pub fn synthesize_routed(
        self,
        requested: Option<TtsEngineKind>,
        avail: EngineAvailability,
        req: &TtsSynthesisRequest<'_>,
        adapter: Qwen3TtsAdapter,
        sink: &mut impl PipeWireSink,
    ) -> Result<SynthesisReport, RegistryError> {
        let selected = self.select_engine(requested, avail)?;
        let markup = normalize_for_engine(req.text, selected);
        let engine = FixtureTtsEngine::new(selected, adapter);
        let frames_pushed = engine.synthesize(&markup.text, req, sink)?;
        Ok(SynthesisReport {
            engine: selected,
            frames_pushed,
            markup,
        })
    }

    /// List all model IDs permitted under the current [`DistributionProfile`].
    #[must_use]
    pub fn permitted_models(self) -> Vec<TtsEngineMetadata> {
        let mut out = Vec::with_capacity(3);
        for kind in [
            TtsEngineKind::Qwen3Tts,
            TtsEngineKind::OmniVoice,
            TtsEngineKind::Kokoro82M,
        ] {
            if check_engine_distribution_allowed(kind, self.profile, self.cc_by_nc_attribution) {
                out.push(engine_metadata(kind));
            }
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tts::RecordingPipeWireSink;

    #[test]
    fn distribution_profile_gating_and_attribution() {
        let avail = EngineAvailability {
            qwen3_tts: true,
            omnivoice: true,
            kokoro_82m: true,
        };
        // Default NonCommercial permits OmniVoice with attribution while keeping Qwen3-TTS primary.
        let non_comm = TtsEngineRegistry::default();
        assert_eq!(non_comm.preferred, TtsEngineKind::Qwen3Tts);
        assert_eq!(
            non_comm.select_engine(Some(TtsEngineKind::OmniVoice), avail),
            Ok(TtsEngineKind::OmniVoice)
        );
        assert_eq!(non_comm.permitted_models().len(), 3);

        // NonCommercial without attribution fails closed.
        let no_attr = TtsEngineRegistry {
            cc_by_nc_attribution: "",
            ..non_comm
        };
        assert_eq!(
            no_attr.select_engine(Some(TtsEngineKind::OmniVoice), avail),
            Err(RegistryError::MissingAttribution)
        );
        assert_eq!(no_attr.permitted_models().len(), 2);

        // Commercial fail-closed excludes OmniVoice even with attribution present.
        let commercial = TtsEngineRegistry {
            profile: DistributionProfile::Commercial,
            ..non_comm
        };
        assert!(commercial.profile.is_commercial_safe());
        assert_eq!(
            commercial.select_engine(Some(TtsEngineKind::OmniVoice), avail),
            Err(RegistryError::ExcludedByCommercialProfile)
        );
        assert_eq!(commercial.permitted_models().len(), 2);
        assert_eq!(
            commercial.select_engine(Some(TtsEngineKind::Qwen3Tts), avail),
            Ok(TtsEngineKind::Qwen3Tts)
        );
        assert_eq!(
            commercial.select_engine(Some(TtsEngineKind::Kokoro82M), avail),
            Ok(TtsEngineKind::Kokoro82M)
        );
    }

    #[test]
    fn routes_fallback_and_normalizes_markup_per_engine() {
        let avail = EngineAvailability {
            qwen3_tts: false,
            omnivoice: false,
            kokoro_82m: true,
        };
        let reg = TtsEngineRegistry::default();
        let req = TtsSynthesisRequest {
            text: "Hello [laughter] world [B EY1 S]",
            voice: "default",
            speed: 1.0,
        };
        let mut sink = RecordingPipeWireSink::new(true);
        let rep = reg
            .synthesize_routed(None, avail, &req, Qwen3TtsAdapter::default(), &mut sink)
            .unwrap();
        assert_eq!(rep.engine, TtsEngineKind::Kokoro82M);
        assert_eq!(rep.markup.text, "Hello world");
        assert_eq!(rep.markup.tags_stripped, 1);
        assert_eq!(rep.markup.overrides_stripped, 1);
        assert!(rep.frames_pushed >= 1);
    }

    #[test]
    fn omnivoice_engine_enforces_profile_and_preserves_markup() {
        let req = TtsSynthesisRequest {
            text: "Test [sigh] [B EY1 S] [ni3 hao3]",
            voice: "default",
            speed: 1.0,
        };
        let mut sink = RecordingPipeWireSink::new(true);

        // NonCommercial with attribution synthesizes and preserves tags/overrides.
        let engine = OmniVoiceEngine::new(OmniVoiceConfig {
            hop_samples: 32,
            ..OmniVoiceConfig::default()
        });
        assert_eq!(engine.metadata().kind, TtsEngineKind::OmniVoice);
        assert_eq!(engine.metadata().license, TtsEngineLicense::CcByNc4);
        assert!(engine.metadata().supports_nonverbal_tags);
        assert!(engine.metadata().supports_pronunciation_override);
        let frames = engine.synthesize(req.text, &req, &mut sink).unwrap();
        assert!(frames >= 1);
        assert_eq!(sink.total_samples(), frames * 32);

        // Commercial profile fails closed even when bypassing TtsEngineRegistry::select_engine.
        let blocked = OmniVoiceEngine::new(OmniVoiceConfig {
            profile: DistributionProfile::Commercial,
            ..OmniVoiceConfig::default()
        });
        assert_eq!(
            blocked.synthesize(req.text, &req, &mut sink),
            Err(RegistryError::OmniVoiceBackend(
                OmniVoiceError::ExcludedByCommercialProfile
            ))
        );
    }
}
