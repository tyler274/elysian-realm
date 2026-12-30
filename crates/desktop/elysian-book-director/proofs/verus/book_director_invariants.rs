use vstd::prelude::*;

verus! {

// ============================================================================
// elysian-book-director: cross-LLM judge panel quorum, fail-closed hallucination
// / pronunciation gates, anchor bounds, and prosody timing invariants (DAB-1027).
// ============================================================================

pub spec const MIN_JUDGE_FAMILIES: u32 = 2;
pub spec const MAX_ANCHOR_ID_BYTES: u32 = 64;
pub spec const MIN_PACE_PCT: u16 = 50;
pub spec const MAX_PACE_PCT: u16 = 150;
pub spec const MAX_PAUSE_MS: u32 = 5000;

pub open spec fn spec_panel_allows(
    has_primary: bool,
    primary_approved: bool,
    distinct_families: u32,
    all_approved: bool,
    any_hallucination: bool,
    any_pron_error: bool,
    all_anchors_ok: bool,
    pron_override_ok: bool,
    anchor_matches_source: bool,
) -> bool {
    has_primary
        && primary_approved
        && distinct_families >= MIN_JUDGE_FAMILIES
        && all_approved
        && !any_hallucination
        && !any_pron_error
        && all_anchors_ok
        && pron_override_ok
        && anchor_matches_source
}

pub proof fn lemma_hallucination_or_pron_error_always_rejects(
    has_primary: bool,
    primary_approved: bool,
    distinct_families: u32,
    all_approved: bool,
    all_anchors_ok: bool,
    pron_override_ok: bool,
    anchor_matches_source: bool,
)
    ensures
        !spec_panel_allows(
            has_primary,
            primary_approved,
            distinct_families,
            all_approved,
            true,
            false,
            all_anchors_ok,
            pron_override_ok,
            anchor_matches_source,
        ),
        !spec_panel_allows(
            has_primary,
            primary_approved,
            distinct_families,
            all_approved,
            false,
            true,
            all_anchors_ok,
            pron_override_ok,
            anchor_matches_source,
        ),
        !spec_panel_allows(
            has_primary,
            primary_approved,
            distinct_families,
            all_approved,
            false,
            false,
            all_anchors_ok,
            pron_override_ok,
            false,
        ),
{
}

pub proof fn lemma_panel_requires_primary_and_quorum(distinct_families: u32)
    ensures
        distinct_families < MIN_JUDGE_FAMILIES ==> !spec_panel_allows(
            true,
            true,
            distinct_families,
            true,
            false,
            false,
            true,
            true,
            true,
        ),
        !spec_panel_allows(false, true, 3, true, false, false, true, true, true),
        !spec_panel_allows(true, false, 3, true, false, false, true, true, true),
{
}

pub open spec fn spec_prosody_timing_ok(pace_pct: u16, pause_before_ms: u32, pause_after_ms: u32) -> bool {
    pace_pct >= MIN_PACE_PCT
        && pace_pct <= MAX_PACE_PCT
        && pause_before_ms <= MAX_PAUSE_MS
        && pause_after_ms <= MAX_PAUSE_MS
}

pub proof fn lemma_prosody_bounds_sound(pace_pct: u16, pre: u32, post: u32)
    ensures
        spec_prosody_timing_ok(pace_pct, pre, post) ==> (pace_pct >= 50 && pace_pct <= 150 && pre <= 5000 && post <= 5000),
        !spec_prosody_timing_ok(49, 0, 0),
        !spec_prosody_timing_ok(151, 0, 0),
        !spec_prosody_timing_ok(100, 5001, 0),
{
}

pub open spec fn spec_anchor_len_ok(len: u32) -> bool {
    len >= 1 && len <= MAX_ANCHOR_ID_BYTES
}

pub proof fn witness_book_director_properties_reachable()
    ensures
        spec_panel_allows(true, true, 3, true, false, false, true, true, true),
        spec_prosody_timing_ok(92, 350, 400),
        spec_anchor_len_ok(4),
        !spec_anchor_len_ok(0),
        !spec_anchor_len_ok(65),
{
}

fn main() {}

} // verus!
