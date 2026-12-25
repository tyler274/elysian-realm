//! Zero-`kani::assume` CBMC harnesses for `elysian-companion-oracle`.

use crate::studio::{
    MAX_STUDIO_FPS, STUDIO_SCHEMA_VERSION, StudioGpuBackend, StudioProjectSpec,
    validate_studio_project,
};
use crate::voicebox::{
    MAX_GAIN_BPS, StemMixConfig, WhispersyncCue, validate_stem_mix, validate_whispersync_cues,
};
use crate::website::{ProofTelemetryFeed, validate_proof_telemetry};

#[kani::proof]
fn kani_whispersync_cues_non_overlapping() {
    let s0: u64 = kani::any();
    let e0: u64 = kani::any();
    let s1: u64 = kani::any();
    let e1: u64 = kani::any();
    let total: u64 = kani::any();
    let cues = [
        WhispersyncCue {
            start_ms: s0,
            end_ms: e0,
        },
        WhispersyncCue {
            start_ms: s1,
            end_ms: e1,
        },
    ];
    if validate_whispersync_cues(&cues, total).is_ok() {
        assert!(e0 > s0);
        assert!(s1 >= e0);
        assert!(e1 > s1);
        assert!(e1 <= total);
    }
}

#[kani::proof]
fn kani_stem_mixer_gain_and_sample_rate_bounded() {
    let rate: u32 = kani::any();
    let g0: u16 = kani::any();
    let g1: u16 = kani::any();
    let normalized: bool = kani::any();
    let gains = [g0, g1];
    let cfg = StemMixConfig {
        sample_rate_hz: rate,
        stem_gains_bps: &gains,
        normalized,
    };
    if let Ok(sum) = validate_stem_mix(&cfg) {
        assert!(rate == 24_000 || rate == 44_100 || rate == 48_000);
        assert!(g0 <= MAX_GAIN_BPS && g1 <= MAX_GAIN_BPS);
        assert_eq!(sum, (g0 as u32) + (g1 as u32));
        if !normalized {
            assert!(sum <= MAX_GAIN_BPS as u32);
        }
    }
}

#[kani::proof]
fn kani_studio_gpu_backend_and_fps_bounded() {
    let gpu_opt_in: bool = kani::any();
    let allow_host_display_socket: bool = kani::any();
    let duration_ms: u64 = kani::any();
    let fps: u32 = kani::any();
    let spec = StudioProjectSpec {
        schema_version: STUDIO_SCHEMA_VERSION,
        slug: "studio-demo",
        backend: StudioGpuBackend::VulkanNvidia,
        gpu_opt_in,
        allow_host_display_socket,
        duration_ms,
        fps,
    };
    if validate_studio_project(&spec).is_ok() {
        assert!(gpu_opt_in);
        assert!(!allow_host_display_socket);
        assert!(duration_ms > 0);
        assert!(fps >= 1 && fps <= MAX_STUDIO_FPS);
    }
}

#[kani::proof]
fn kani_proof_telemetry_feed_requires_zero_errors_and_leaks() {
    let feed = ProofTelemetryFeed {
        verus_verified: kani::any(),
        verus_errors: kani::any(),
        kani_verified: kani::any(),
        kani_assumes: kani::any(),
        loom_tests: kani::any(),
        miri_leaks: kani::any(),
    };
    if validate_proof_telemetry(&feed).is_ok() {
        assert!(feed.verus_verified > 0);
        assert_eq!(feed.verus_errors, 0);
        assert!(feed.kani_verified > 0);
        assert_eq!(feed.kani_assumes, 0);
        assert_eq!(feed.miri_leaks, 0);
    }
}
