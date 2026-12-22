//! Differential TTS benchmark harness and `DistributionProfile` policy matrix.
//!
//! Compares `Qwen3-TTS` (`Apache-2.0` primary streaming), `OmniVoice`
//! (`CC-BY-NC-4.0` opt-in, 600+ multilingual tags/overrides), and `Kokoro-82M`
//! (`Apache-2.0` compact CPU fallback) using **deterministic zero-weight offline
//! fixtures**. Real-weight acoustic quality, GPU VRAM, and hardware audio
//! latency are intentionally NOT fabricated here; those remain marked for
//! hardware/weight follow-up under `DAB-757`.

use std::time::Instant;

use crate::markup::{NormalizedMarkup, normalize_for_engine};
use crate::omnivoice::{LanguageTag, OmniVoiceConfig};
use crate::qwen3_tts::Qwen3TtsConfig;
use crate::tts::{
    PcmFrame, PipeWireSink, Qwen3TtsAdapter, TtsError, TtsSampleRate, duration_ms_checked,
};
use crate::tts_registry::{
    DistributionProfile, EngineAvailability, FixtureTtsEngine, OMNIVOICE_CC_BY_NC_ATTRIBUTION,
    OmniVoiceEngine, Qwen3TtsStreamingEngine, RegistryError, TtsEngine, TtsEngineKind,
    TtsEngineLicense, TtsSynthesisRequest, check_engine_distribution_allowed, engine_metadata,
};

/// Real-Time Factor threshold representing exact `1.0x` real-time speed
/// (`1_000_000` ppm = `1.0` second elapsed per `1.0` second of synthesized audio).
pub const REALTIME_RTF_PPM: u64 = 1_000_000;

/// Compute Real-Time Factor in parts-per-million (`elapsed_ns / audio_duration_ms`).
///
/// Since `audio_duration_ns = audio_duration_ms * 1_000_000`, multiplying the
/// ratio by `1_000_000` cancels cleanly to exact overflow-free integer division:
/// - Returns `None` when `audio_duration_ms == 0`.
/// - Values `<= REALTIME_RTF_PPM` mean faster-than-or-equal-to real-time.
#[must_use]
pub const fn compute_rtf_ppm(elapsed_ns: u64, audio_duration_ms: u64) -> Option<u64> {
    if audio_duration_ms == 0 {
        return None;
    }
    Some(elapsed_ns / audio_duration_ms)
}

/// Recommended operational role assigned to each TTS engine family.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EngineRole {
    /// Default low-latency streaming engine (`Apache-2.0`).
    PrimaryStreaming,
    /// Expressive / 600+ language opt-in engine (`CC-BY-NC-4.0`).
    ExpressiveMultilingualOptIn,
    /// Compact CPU fallback engine (`Apache-2.0`).
    CompactCpuFallback,
}

/// One row of the `DistributionProfile` engine selection policy matrix.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EnginePolicyRow {
    /// Engine family identifier.
    pub kind: TtsEngineKind,
    /// Canonical model ID string.
    pub model_id: &'static str,
    /// License class.
    pub license: TtsEngineLicense,
    /// Whether this engine is allowed under the evaluated profile/attribution.
    pub permitted: bool,
    /// Whether this engine is safe under [`DistributionProfile::Commercial`].
    pub commercial_safe: bool,
    /// Whether explicit attribution text is mandatory under `NonCommercial`.
    pub attribution_required: bool,
    /// Whether all 13 non-verbal tags are preserved.
    pub supports_nonverbal_tags: bool,
    /// Whether CMUdict ARPAbet and tone-numbered pinyin overrides are preserved.
    pub supports_pronunciation_override: bool,
    /// Whether the engine ships a wait-free SPSC streaming ring path.
    pub streaming_spsc: bool,
    /// Whether the engine targets compact CPU-only fallback.
    pub cpu_fallback: bool,
    /// Assigned operational role.
    pub role: EngineRole,
}

/// Build the complete 3-engine selection policy matrix for `profile` and `attribution`.
#[must_use]
pub const fn build_policy_matrix(
    profile: DistributionProfile,
    attribution: &str,
) -> [EnginePolicyRow; 3] {
    [
        policy_row_for(TtsEngineKind::Qwen3Tts, profile, attribution),
        policy_row_for(TtsEngineKind::OmniVoice, profile, attribution),
        policy_row_for(TtsEngineKind::Kokoro82M, profile, attribution),
    ]
}

const fn policy_row_for(
    kind: TtsEngineKind,
    profile: DistributionProfile,
    attribution: &str,
) -> EnginePolicyRow {
    let meta = engine_metadata(kind);
    let permitted = check_engine_distribution_allowed(kind, profile, attribution);
    let (commercial_safe, attribution_required, streaming_spsc, role) = match kind {
        TtsEngineKind::Qwen3Tts => (true, false, true, EngineRole::PrimaryStreaming),
        TtsEngineKind::OmniVoice => (false, true, false, EngineRole::ExpressiveMultilingualOptIn),
        TtsEngineKind::Kokoro82M => (true, false, false, EngineRole::CompactCpuFallback),
    };
    EnginePolicyRow {
        kind,
        model_id: meta.model_id,
        license: meta.license,
        permitted,
        commercial_safe,
        attribution_required,
        supports_nonverbal_tags: meta.supports_nonverbal_tags,
        supports_pronunciation_override: meta.supports_pronunciation_override,
        streaming_spsc,
        cpu_fallback: meta.cpu_fallback,
        role,
    }
}

/// Deterministic engine selection policy enforcing `DistributionProfile` gating.
///
/// - `DistributionProfile::Commercial` **never** selects `OmniVoice`.
/// - `DistributionProfile::NonCommercial` without attribution **never** selects `OmniVoice`.
/// - Expressive / non-English multilingual requests prefer `OmniVoice` when
///   permitted and available, falling back to `Qwen3Tts`, then `Kokoro82M`.
/// - Default low-latency requests prefer `Qwen3Tts`, then `Kokoro82M`.
pub const fn select_policy_engine(
    wants_expressive: bool,
    wants_multilingual_non_en: bool,
    profile: DistributionProfile,
    has_attribution: bool,
    avail: EngineAvailability,
) -> Result<TtsEngineKind, RegistryError> {
    let attr = if has_attribution {
        OMNIVOICE_CC_BY_NC_ATTRIBUTION
    } else {
        ""
    };
    if wants_expressive || wants_multilingual_non_en {
        let omni_allowed =
            check_engine_distribution_allowed(TtsEngineKind::OmniVoice, profile, attr);
        if omni_allowed && avail.omnivoice {
            return Ok(TtsEngineKind::OmniVoice);
        }
        if avail.qwen3_tts {
            return Ok(TtsEngineKind::Qwen3Tts);
        }
        if avail.kokoro_82m {
            return Ok(TtsEngineKind::Kokoro82M);
        }
        return match profile {
            DistributionProfile::Commercial => Err(RegistryError::ExcludedByCommercialProfile),
            DistributionProfile::NonCommercial if !has_attribution => {
                Err(RegistryError::MissingAttribution)
            }
            DistributionProfile::NonCommercial => Err(RegistryError::EngineUnavailable),
        };
    }

    if avail.qwen3_tts {
        return Ok(TtsEngineKind::Qwen3Tts);
    }
    if avail.kokoro_82m {
        return Ok(TtsEngineKind::Kokoro82M);
    }
    Err(RegistryError::EngineUnavailable)
}

/// Representative offline utterance fixture for differential benchmarking.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BenchUtterance {
    /// Short identifier for reporting.
    pub id: &'static str,
    /// BCP-47 / ISO 639 tag hint for multilingual engines.
    pub language: &'static str,
    /// Utterance text (may include non-verbal tags and pronunciation overrides).
    pub text: &'static str,
    /// Whether the utterance exercises expressive tags or pronunciation overrides.
    pub expressive: bool,
}

/// Default offline utterance suite exercising plain, tagged, and multilingual paths.
pub const DEFAULT_BENCH_UTTERANCES: [BenchUtterance; 3] = [
    BenchUtterance {
        id: "plain-en",
        language: "en",
        text: "Elysian Realm offline voice assistant ready.",
        expressive: false,
    },
    BenchUtterance {
        id: "expressive-tags",
        language: "en",
        text: "Great news [laughter] check [B EY1 S] and [zhong1 guo2] [sigh] now.",
        expressive: true,
    },
    BenchUtterance {
        id: "multilingual-zh",
        language: "zh-Hans",
        text: "System nominal [confirmation-en] [ni3 hao3].",
        expressive: true,
    },
];

/// Conservative synthetic fixture envelope checked by [`check_synthetic_envelope`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BenchEnvelope {
    /// Maximum tolerated synthetic RTF in ppm (`1_000_000` ppm = `1.0x` real time).
    pub max_rtf_ppm: u64,
    /// Require byte-exact PCM digest equality across repeated runs.
    pub require_determinism: bool,
}

impl Default for BenchEnvelope {
    fn default() -> Self {
        Self {
            max_rtf_ppm: REALTIME_RTF_PPM,
            require_determinism: true,
        }
    }
}

/// Zero-copy timing, peak-frame-byte, and FNV-1a determinism sink wrapper.
struct BenchMeasuringSink {
    start: Instant,
    first_frame_ns: Option<u64>,
    frames_pushed: usize,
    total_samples: usize,
    peak_frame_bytes: usize,
    last_sample_rate: TtsSampleRate,
    pcm_digest: u64,
}

impl BenchMeasuringSink {
    fn new(start: Instant) -> Self {
        Self {
            start,
            first_frame_ns: None,
            frames_pushed: 0,
            total_samples: 0,
            peak_frame_bytes: 0,
            last_sample_rate: TtsSampleRate::Hz24000,
            pcm_digest: 0xCBF2_9CE4_8422_2325,
        }
    }
}

impl PipeWireSink for BenchMeasuringSink {
    fn flush(&mut self) {}

    fn push_frame(&mut self, frame: PcmFrame) -> Result<(), TtsError> {
        if self.first_frame_ns.is_none() {
            self.first_frame_ns =
                Some(self.start.elapsed().as_nanos().min(u64::MAX as u128) as u64);
        }
        let frame_bytes = frame.samples.len().saturating_mul(size_of::<i16>());
        if frame_bytes > self.peak_frame_bytes {
            self.peak_frame_bytes = frame_bytes;
        }
        self.total_samples = self.total_samples.saturating_add(frame.samples.len());
        self.frames_pushed = self.frames_pushed.saturating_add(1);
        self.last_sample_rate = frame.sample_rate;
        for &s in &frame.samples {
            for b in s.to_le_bytes() {
                self.pcm_digest ^= b as u64;
                self.pcm_digest = self.pcm_digest.wrapping_mul(0x0000_0100_0000_01B3);
            }
        }
        Ok(())
    }
}

/// Measured synthetic host benchmark result for one `(engine, utterance)` pair.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BenchEntry {
    /// Engine evaluated.
    pub engine: TtsEngineKind,
    /// Utterance identifier.
    pub utterance_id: &'static str,
    /// Number of iterations averaged (`0` when blocked by license policy).
    pub iterations: u32,
    /// Non-`None` error when blocked fail-closed (for example under `Commercial`).
    pub blocked_reason: Option<RegistryError>,
    /// Mean wall-clock time-to-first-audio in nanoseconds (synthetic fixture).
    pub mean_ttfa_ns: u64,
    /// Mean wall-clock total synthesis latency in nanoseconds (synthetic fixture).
    pub mean_total_ns: u64,
    /// Synthesized audio duration in milliseconds at native sample rate.
    pub audio_duration_ms: u64,
    /// Real-time factor in parts-per-million (`1_000_000` ppm = `1.0x`).
    pub rtf_ppm: Option<u64>,
    /// Frames pushed per iteration.
    pub frames_pushed: usize,
    /// Peak single-frame PCM payload size in bytes.
    pub peak_frame_bytes: usize,
    /// FNV-1a digest of the synthesized PCM stream.
    pub pcm_digest: u64,
    /// Whether every iteration produced the exact same PCM digest.
    pub deterministic: bool,
    /// Markup normalization summary applied for `engine`.
    pub markup: NormalizedMarkup,
}

/// Complete differential benchmark output across all three engine families.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DifferentialBenchReport {
    /// Distribution profile applied during the benchmark.
    pub profile: DistributionProfile,
    /// Policy matrix corresponding to `profile`.
    pub policy_matrix: [EnginePolicyRow; 3],
    /// Per-`(engine, utterance)` measured synthetic results.
    pub entries: Vec<BenchEntry>,
    /// Always `false` for offline zero-weight runs (honesty marker).
    pub real_weights_measured: bool,
}

/// Check whether an unblocked synthetic entry satisfies `envelope`.
#[must_use]
pub const fn check_synthetic_envelope(entry: &BenchEntry, envelope: BenchEnvelope) -> bool {
    if entry.blocked_reason.is_some() {
        return true;
    }
    if entry.frames_pushed == 0 {
        return false;
    }
    if envelope.require_determinism && !entry.deterministic {
        return false;
    }
    match entry.rtf_ppm {
        Some(rtf) => rtf <= envelope.max_rtf_ppm,
        None => false,
    }
}

fn measure_one<E: TtsEngine>(
    engine_kind: TtsEngineKind,
    engine: &E,
    utterance: BenchUtterance,
    iterations: u32,
) -> BenchEntry {
    let iters = iterations.max(1);
    let markup = normalize_for_engine(utterance.text, engine_kind);
    let req = TtsSynthesisRequest {
        text: utterance.text,
        voice: "bench",
        speed: 1.0,
    };

    let mut sum_ttfa: u128 = 0;
    let mut sum_total: u128 = 0;
    let mut ref_digest: Option<u64> = None;
    let mut deterministic = true;
    let mut frames_pushed = 0usize;
    let mut total_samples = 0usize;
    let mut peak_frame_bytes = 0usize;
    let mut sample_rate = TtsSampleRate::Hz24000;
    let mut blocked_reason = None;

    for _ in 0..iters {
        let start = Instant::now();
        let mut sink = BenchMeasuringSink::new(start);
        match engine.synthesize(&markup.text, &req, &mut sink) {
            Ok(_) => {
                let total_ns = start.elapsed().as_nanos();
                let ttfa_ns = sink
                    .first_frame_ns
                    .unwrap_or(total_ns.min(u64::MAX as u128) as u64);
                sum_ttfa += ttfa_ns as u128;
                sum_total += total_ns;
                frames_pushed = sink.frames_pushed;
                total_samples = sink.total_samples;
                peak_frame_bytes = peak_frame_bytes.max(sink.peak_frame_bytes);
                sample_rate = sink.last_sample_rate;
                match ref_digest {
                    None => ref_digest = Some(sink.pcm_digest),
                    Some(prev) if prev != sink.pcm_digest => deterministic = false,
                    Some(_) => {}
                }
            }
            Err(err) => {
                blocked_reason = Some(err);
                deterministic = true;
                break;
            }
        }
    }

    if blocked_reason.is_some() {
        return BenchEntry {
            engine: engine_kind,
            utterance_id: utterance.id,
            iterations: 0,
            blocked_reason,
            mean_ttfa_ns: 0,
            mean_total_ns: 0,
            audio_duration_ms: 0,
            rtf_ppm: None,
            frames_pushed: 0,
            peak_frame_bytes: 0,
            pcm_digest: 0,
            deterministic,
            markup,
        };
    }

    let mean_ttfa_ns = (sum_ttfa / (iters as u128)).min(u64::MAX as u128) as u64;
    let mean_total_ns = (sum_total / (iters as u128)).min(u64::MAX as u128) as u64;
    let audio_duration_ms = duration_ms_checked(
        total_samples.min(u32::MAX as usize) as u32,
        sample_rate.as_hz(),
    )
    .unwrap_or(0);
    let rtf_ppm = compute_rtf_ppm(mean_total_ns, audio_duration_ms);

    BenchEntry {
        engine: engine_kind,
        utterance_id: utterance.id,
        iterations: iters,
        blocked_reason: None,
        mean_ttfa_ns,
        mean_total_ns,
        audio_duration_ms,
        rtf_ppm,
        frames_pushed,
        peak_frame_bytes,
        pcm_digest: ref_digest.unwrap_or(0),
        deterministic,
        markup,
    }
}

/// Run the synthetic differential benchmark across `Qwen3-TTS`, `OmniVoice`, and `Kokoro-82M`.
#[must_use]
pub fn run_differential_benchmark(
    utterances: &[BenchUtterance],
    profile: DistributionProfile,
    attribution: &'static str,
    iterations: u32,
) -> DifferentialBenchReport {
    let policy_matrix = build_policy_matrix(profile, attribution);
    let qwen_engine = Qwen3TtsStreamingEngine::new(Qwen3TtsConfig {
        hop_samples: 240,
        ..Qwen3TtsConfig::default()
    });
    let kokoro_engine = FixtureTtsEngine::new(TtsEngineKind::Kokoro82M, Qwen3TtsAdapter::default());

    let mut entries = Vec::with_capacity(utterances.len() * 3);
    for &utt in utterances {
        entries.push(measure_one(
            TtsEngineKind::Qwen3Tts,
            &qwen_engine,
            utt,
            iterations,
        ));

        let lang = LanguageTag::parse(utt.language).unwrap_or_else(|_| LanguageTag::english());
        let omni_engine = OmniVoiceEngine::new(OmniVoiceConfig {
            hop_samples: 240,
            language: lang,
            profile,
            cc_by_nc_attribution: attribution,
            ..OmniVoiceConfig::default()
        });
        entries.push(measure_one(
            TtsEngineKind::OmniVoice,
            &omni_engine,
            utt,
            iterations,
        ));

        entries.push(measure_one(
            TtsEngineKind::Kokoro82M,
            &kokoro_engine,
            utt,
            iterations,
        ));
    }

    DifferentialBenchReport {
        profile,
        policy_matrix,
        entries,
        real_weights_measured: false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn policy_matrix_and_selection_enforce_commercial_exclusion() {
        let non_comm = build_policy_matrix(
            DistributionProfile::NonCommercial,
            OMNIVOICE_CC_BY_NC_ATTRIBUTION,
        );
        assert!(non_comm[0].permitted && non_comm[1].permitted && non_comm[2].permitted);
        assert!(non_comm[0].streaming_spsc);
        assert!(non_comm[1].supports_nonverbal_tags && non_comm[1].supports_pronunciation_override);
        assert!(non_comm[2].cpu_fallback);

        let comm = build_policy_matrix(
            DistributionProfile::Commercial,
            OMNIVOICE_CC_BY_NC_ATTRIBUTION,
        );
        assert!(comm[0].permitted && !comm[1].permitted && comm[2].permitted);

        let all_avail = EngineAvailability {
            qwen3_tts: true,
            omnivoice: true,
            kokoro_82m: true,
        };
        assert_eq!(
            select_policy_engine(
                true,
                false,
                DistributionProfile::NonCommercial,
                true,
                all_avail
            ),
            Ok(TtsEngineKind::OmniVoice)
        );
        assert_eq!(
            select_policy_engine(
                true,
                false,
                DistributionProfile::Commercial,
                true,
                all_avail
            ),
            Ok(TtsEngineKind::Qwen3Tts)
        );
        assert_eq!(
            select_policy_engine(
                false,
                false,
                DistributionProfile::NonCommercial,
                true,
                all_avail
            ),
            Ok(TtsEngineKind::Qwen3Tts)
        );
        assert_eq!(
            select_policy_engine(
                true,
                true,
                DistributionProfile::NonCommercial,
                false,
                all_avail
            ),
            Ok(TtsEngineKind::Qwen3Tts)
        );
    }

    #[test]
    fn rtf_ppm_and_differential_benchmark_verify_determinism_and_markup() {
        assert_eq!(compute_rtf_ppm(100, 0), None);
        assert_eq!(
            compute_rtf_ppm(1_000_000_000, 1_000),
            Some(REALTIME_RTF_PPM)
        );
        assert_eq!(compute_rtf_ppm(250_000, 1_000), Some(250));

        // 1 iteration keeps Miri fast while still exercising all 3 engines + Commercial block.
        let report_nc = run_differential_benchmark(
            &DEFAULT_BENCH_UTTERANCES,
            DistributionProfile::NonCommercial,
            OMNIVOICE_CC_BY_NC_ATTRIBUTION,
            1,
        );
        assert!(!report_nc.real_weights_measured);
        assert_eq!(report_nc.entries.len(), 9);
        for e in &report_nc.entries {
            assert!(e.blocked_reason.is_none());
            assert!(e.deterministic);
            assert!(e.frames_pushed >= 1);
            assert!(e.peak_frame_bytes > 0);
            if e.utterance_id == "expressive-tags" {
                match e.engine {
                    TtsEngineKind::OmniVoice => {
                        assert_eq!(e.markup.tags_preserved, 2);
                        assert_eq!(e.markup.overrides_preserved, 2);
                    }
                    TtsEngineKind::Qwen3Tts | TtsEngineKind::Kokoro82M => {
                        assert_eq!(e.markup.tags_stripped, 2);
                        assert_eq!(e.markup.overrides_stripped, 2);
                    }
                }
            }
        }

        let report_c = run_differential_benchmark(
            &DEFAULT_BENCH_UTTERANCES[..1],
            DistributionProfile::Commercial,
            OMNIVOICE_CC_BY_NC_ATTRIBUTION,
            1,
        );
        let omni_c = report_c
            .entries
            .iter()
            .find(|e| e.engine == TtsEngineKind::OmniVoice)
            .unwrap();
        assert_eq!(
            omni_c.blocked_reason,
            Some(RegistryError::OmniVoiceBackend(
                crate::omnivoice::OmniVoiceError::ExcludedByCommercialProfile
            ))
        );
    }
}
