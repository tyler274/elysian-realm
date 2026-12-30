//! Synthetic offline differential TTS benchmark reporter (`DAB-757`).
//!
//! Emits actual host timing/memory/determinism numbers for zero-weight fixture
//! engines without fabricating real-weight acoustic measurements.

use elysian_ai_copilot::tts_bench::{
    BenchEnvelope, DEFAULT_BENCH_UTTERANCES, check_synthetic_envelope, run_differential_benchmark,
};
use elysian_ai_copilot::tts_registry::{DistributionProfile, OMNIVOICE_CC_BY_NC_ATTRIBUTION};

fn main() {
    let iterations = 16u32;
    let envelope = BenchEnvelope::default();

    for (label, profile) in [
        ("NonCommercial", DistributionProfile::NonCommercial),
        ("Commercial", DistributionProfile::Commercial),
    ] {
        let report = run_differential_benchmark(
            &DEFAULT_BENCH_UTTERANCES,
            profile,
            OMNIVOICE_CC_BY_NC_ATTRIBUTION,
            iterations,
        );
        println!(
            "=== profile={label} real_weights_measured={} ===",
            report.real_weights_measured
        );
        for row in &report.policy_matrix {
            println!(
                "POLICY model={} permitted={} commercial_safe={} attr_req={} tags={} overrides={} spsc={} cpu_fallback={}",
                row.model_id,
                row.permitted,
                row.commercial_safe,
                row.attribution_required,
                row.supports_nonverbal_tags,
                row.supports_pronunciation_override,
                row.streaming_spsc,
                row.cpu_fallback
            );
        }
        for e in &report.entries {
            let env_ok = check_synthetic_envelope(e, envelope);
            println!(
                "BENCH engine={:?} utt={} iters={} blocked={:?} ttfa_ns={} total_ns={} audio_ms={} rtf_ppm={:?} frames={} peak_frame_bytes={} det={} tags_p={} tags_s={} ovr_p={} ovr_s={} env_ok={} digest=0x{:016x}",
                e.engine,
                e.utterance_id,
                e.iterations,
                e.blocked_reason,
                e.mean_ttfa_ns,
                e.mean_total_ns,
                e.audio_duration_ms,
                e.rtf_ppm,
                e.frames_pushed,
                e.peak_frame_bytes,
                e.deterministic,
                e.markup.tags_preserved,
                e.markup.tags_stripped,
                e.markup.overrides_preserved,
                e.markup.overrides_stripped,
                env_ok,
                e.pcm_digest
            );
        }
    }
}
