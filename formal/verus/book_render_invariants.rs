use vstd::prelude::*;

verus! {

// ============================================================================
// elysian-book-render: CC-BY-NC commercial license gate, Whisper STT WER /
// semantic regression gate, Whispersync 150ms p95 drift SLA, and monotonic
// chapter/anchor invariants (DAB-1028 / DAB-1023).
// ============================================================================

pub spec const MAX_WHISPERSYNC_DRIFT_MS: u64 = 150;
pub spec const MAX_WER_BPS: u32 = 500;
pub spec const MAX_QA_RETRIES: u32 = 3;

pub open spec fn spec_voice_allowed(is_commercial: bool, is_cc_by_nc: bool, has_attribution: bool) -> bool {
    if is_commercial && is_cc_by_nc {
        false
    } else if is_cc_by_nc {
        has_attribution
    } else {
        true
    }
}

pub proof fn lemma_commercial_blocks_cc_by_nc(has_attribution: bool)
    ensures
        !spec_voice_allowed(true, true, has_attribution),
        spec_voice_allowed(true, false, has_attribution),
        !spec_voice_allowed(false, true, false),
        spec_voice_allowed(false, true, true),
{
}

pub open spec fn spec_qa_allows(wer_bps: u32, max_wer_bps: u32, missing_terms: nat, semantic_regression: bool) -> bool {
    wer_bps <= max_wer_bps && missing_terms == 0 && !semantic_regression
}

pub proof fn lemma_qa_fails_closed(wer_bps: u32, max_wer_bps: u32, missing_terms: nat, semantic_regression: bool)
    ensures
        wer_bps > max_wer_bps ==> !spec_qa_allows(wer_bps, max_wer_bps, missing_terms, semantic_regression),
        missing_terms > 0 ==> !spec_qa_allows(wer_bps, max_wer_bps, missing_terms, semantic_regression),
        semantic_regression ==> !spec_qa_allows(wer_bps, max_wer_bps, missing_terms, semantic_regression),
{
}

pub open spec fn spec_drift_sla_ok(p95_drift_ms: u64) -> bool {
    p95_drift_ms <= MAX_WHISPERSYNC_DRIFT_MS
}

pub proof fn lemma_drift_sla_strict(p95_drift_ms: u64)
    ensures
        spec_drift_sla_ok(p95_drift_ms) ==> p95_drift_ms <= 150,
        !spec_drift_sla_ok(151),
{
}

pub open spec fn spec_chapter_span_ok(start_ms: u64, end_ms: u64) -> bool {
    end_ms >= start_ms
}

pub proof fn lemma_chapter_monotonic_chain(s0: u64, e0: u64, s1: u64, e1: u64)
    requires
        spec_chapter_span_ok(s0, e0),
        s1 >= e0,
        spec_chapter_span_ok(s1, e1),
    ensures
        s0 <= e1,
        s0 <= s1,
{
}

pub proof fn witness_book_render_properties_reachable()
    ensures
        spec_voice_allowed(false, true, true),
        spec_qa_allows(120, MAX_WER_BPS, 0, false),
        spec_drift_sla_ok(85),
        spec_chapter_span_ok(0, 2000),
        MAX_QA_RETRIES == 3,
{
}

fn main() {}

} // verus!
