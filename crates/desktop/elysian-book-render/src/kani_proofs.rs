//! Zero-`kani::assume` bounded model-checking proofs for `elysian-book-render`.

use crate::align::{MAX_WHISPERSYNC_DRIFT_MS, is_valid_chapter_span, verify_drift_sla};
use crate::policy::{
    DistributionProfile, VoiceBackend, check_voice_backend_allowed,
    resolve_voice_backend_with_fallback,
};
use crate::qa::qa_gate_allows;

/// Proves `Commercial` profile never selects `CC-BY-NC-4.0` `OmniVoice` weights
/// and fallback always returns a commercially safe backend.
#[kani::proof]
fn kani_commercial_never_selects_cc_by_nc() {
    let attribution: bool = kani::any();
    let req = match kani::any::<u8>() % 3 {
        0 => VoiceBackend::OmniVoiceCcByNc,
        1 => VoiceBackend::VoiceboxApache2,
        _ => VoiceBackend::DesignedOriginalFallback,
    };

    if let Ok(sel) = check_voice_backend_allowed(DistributionProfile::Commercial, req, attribution)
    {
        assert!(!sel.is_non_commercial_only());
    }
    let fb = resolve_voice_backend_with_fallback(DistributionProfile::Commercial, req, attribution)
        .expect("commercial fallback must succeed");
    assert!(!fb.backend.is_non_commercial_only());
    if req == VoiceBackend::OmniVoiceCcByNc {
        assert!(fb.fallback_used);
        assert_eq!(fb.backend, VoiceBackend::DesignedOriginalFallback);
    }
}

/// Proves `NonCommercial` profile requires attribution for `OmniVoice`.
#[kani::proof]
fn kani_non_commercial_requires_attribution() {
    let attribution: bool = kani::any();
    let res = check_voice_backend_allowed(
        DistributionProfile::NonCommercial,
        VoiceBackend::OmniVoiceCcByNc,
        attribution,
    );
    assert_eq!(res.is_ok(), attribution);
}

/// Proves the Whispersync drift SLA strictly enforces `<= 150 ms`.
#[kani::proof]
fn kani_drift_sla_enforces_150ms_cap() {
    let drift: u64 = kani::any();
    assert_eq!(verify_drift_sla(drift), drift <= MAX_WHISPERSYNC_DRIFT_MS);
    assert!(!verify_drift_sla(151));
    assert!(verify_drift_sla(150));
}

/// Proves Whisper QA fails closed on excessive WER, missing terms, or semantic regression.
#[kani::proof]
fn kani_wer_and_semantic_regression_fail_closed() {
    let wer: u32 = kani::any();
    let max_wer: u32 = kani::any();
    let missing: usize = kani::any();
    let sem_reg: bool = kani::any();
    let ok = qa_gate_allows(wer, max_wer, missing, sem_reg);
    assert_eq!(ok, wer <= max_wer && missing == 0 && !sem_reg);
}

/// Proves chapter span validation guarantees non-negative duration.
#[kani::proof]
fn kani_chapter_span_non_negative() {
    let start: u64 = kani::any();
    let end: u64 = kani::any();
    assert_eq!(is_valid_chapter_span(start, end), end >= start);
}
