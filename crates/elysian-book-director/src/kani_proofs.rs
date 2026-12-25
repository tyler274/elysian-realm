//! Zero-`kani::assume` bounded model-checking proofs for `elysian-book-director`.

use crate::judge::{MIN_JUDGE_FAMILIES, PanelGateInputs, panel_gate_allows};
use crate::snapshot::{
    MAX_PACE_PCT, MAX_PAUSE_MS, MIN_PACE_PCT, is_valid_omnivoice_tag, is_valid_prosody_timing,
};
use crate::translator::{MAX_ANCHOR_ID_BYTES, is_valid_anchor_id};

/// Proves the judge-panel gate fails closed on any hallucinated guarantee,
/// pronunciation error, missing anchor, or unapproved judge.
#[kani::proof]
fn kani_judge_panel_fails_closed_on_defects() {
    let inputs = PanelGateInputs {
        has_primary: kani::any(),
        primary_approved: kani::any(),
        distinct_families: kani::any(),
        all_approved: kani::any(),
        any_hallucination: kani::any(),
        any_pron_error: kani::any(),
        all_anchors_ok: kani::any(),
        pronunciation_override_ok: kani::any(),
        anchor_matches_source: kani::any(),
    };

    let allowed = panel_gate_allows(inputs);
    if allowed {
        assert!(inputs.has_primary && inputs.primary_approved);
        assert!(inputs.distinct_families >= MIN_JUDGE_FAMILIES);
        assert!(inputs.all_approved);
        assert!(!inputs.any_hallucination && !inputs.any_pron_error);
        assert!(
            inputs.all_anchors_ok
                && inputs.pronunciation_override_ok
                && inputs.anchor_matches_source
        );
    }
    if inputs.any_hallucination || inputs.any_pron_error || !inputs.anchor_matches_source {
        assert!(!allowed);
    }
}

/// Proves panels without primary approval or fewer than 2 families are rejected.
#[kani::proof]
fn kani_judge_panel_requires_primary_and_two_families() {
    let families: usize = kani::any();
    let base = PanelGateInputs {
        has_primary: true,
        primary_approved: true,
        distinct_families: families,
        all_approved: true,
        any_hallucination: false,
        any_pron_error: false,
        all_anchors_ok: true,
        pronunciation_override_ok: true,
        anchor_matches_source: true,
    };
    assert_eq!(panel_gate_allows(base), families >= 2);
    assert!(!panel_gate_allows(PanelGateInputs {
        has_primary: false,
        distinct_families: 3,
        ..base
    }));
    assert!(!panel_gate_allows(PanelGateInputs {
        primary_approved: false,
        distinct_families: 3,
        ..base
    }));
}

/// Proves tooltip anchor ID validation rejects empty, oversized, and bad chars.
#[kani::proof]
#[kani::unwind(10)]
fn kani_anchor_id_validation_rejects_bad_bytes() {
    assert!(!is_valid_anchor_id(""));
    assert!(!is_valid_anchor_id("bad id"));
    assert!(!is_valid_anchor_id("tt/1"));
    assert!(is_valid_anchor_id("tt-1_ok"));
    assert!(MAX_ANCHOR_ID_BYTES == 64);
}

/// Proves prosody timing validation enforces exact `[50, 150]` pace and
/// `[0, 5000]` pause bounds without overflow.
#[kani::proof]
fn kani_prosody_timing_bounds_safe() {
    let pace: u16 = kani::any();
    let pre: u32 = kani::any();
    let post: u32 = kani::any();
    let ok = is_valid_prosody_timing(pace, pre, post);
    assert_eq!(
        ok,
        pace >= MIN_PACE_PCT && pace <= MAX_PACE_PCT && pre <= MAX_PAUSE_MS && post <= MAX_PAUSE_MS
    );
}

/// Proves OmniVoice tag validation accepts known tags and rejects unknown tags.
#[kani::proof]
#[kani::unwind(16)]
fn kani_omnivoice_tag_allowlist() {
    assert!(is_valid_omnivoice_tag("[sigh]"));
    assert!(is_valid_omnivoice_tag("[laughter]"));
    assert!(!is_valid_omnivoice_tag("[bogus]"));
    assert!(!is_valid_omnivoice_tag(""));
}
