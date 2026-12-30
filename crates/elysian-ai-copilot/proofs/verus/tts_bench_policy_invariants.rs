use vstd::prelude::*;

verus! {

// ============================================================================
// elysian-ai-copilot: Differential TTS benchmark RTF & policy matrix invariants
// ============================================================================

pub open spec fn rtf_ppm_spec(elapsed_ns: nat, audio_duration_ms: nat) -> Option<nat> {
    if audio_duration_ms == 0 {
        None
    } else {
        Some(elapsed_ns / audio_duration_ms)
    }
}

pub proof fn lemma_rtf_zero_duration_none(elapsed_ns: nat)
    ensures
        rtf_ppm_spec(elapsed_ns, 0) is None,
{
}

pub proof fn lemma_rtf_realtime_threshold(elapsed_ns: nat, audio_duration_ms: nat)
    requires
        audio_duration_ms > 0,
        elapsed_ns <= audio_duration_ms * 1_000_000,
    ensures
        rtf_ppm_spec(elapsed_ns, audio_duration_ms) matches Some(ppm) && ppm <= 1_000_000,
{
    assert(elapsed_ns / audio_duration_ms <= 1_000_000) by (nonlinear_arith)
        requires
            audio_duration_ms > 0,
            elapsed_ns <= audio_duration_ms * 1_000_000;
}

#[derive(PartialEq, Eq)]
pub enum SpecEngine {
    Qwen3Tts,
    OmniVoice,
    Kokoro82M,
}

pub open spec fn spec_omni_permitted(is_commercial: bool, has_attribution: bool) -> bool {
    !is_commercial && has_attribution
}

pub open spec fn spec_select_policy_engine(
    wants_expressive: bool,
    wants_multilingual: bool,
    is_commercial: bool,
    has_attribution: bool,
    has_qwen3: bool,
    has_omni: bool,
    has_kokoro: bool,
) -> Option<SpecEngine> {
    if wants_expressive || wants_multilingual {
        if spec_omni_permitted(is_commercial, has_attribution) && has_omni {
            Some(SpecEngine::OmniVoice)
        } else if has_qwen3 {
            Some(SpecEngine::Qwen3Tts)
        } else if has_kokoro {
            Some(SpecEngine::Kokoro82M)
        } else {
            None
        }
    } else if has_qwen3 {
        Some(SpecEngine::Qwen3Tts)
    } else if has_kokoro {
        Some(SpecEngine::Kokoro82M)
    } else {
        None
    }
}

pub proof fn lemma_commercial_never_selects_omnivoice(
    wants_expressive: bool,
    wants_multilingual: bool,
    has_attribution: bool,
    has_qwen3: bool,
    has_omni: bool,
    has_kokoro: bool,
)
    ensures
        spec_select_policy_engine(
            wants_expressive,
            wants_multilingual,
            true,
            has_attribution,
            has_qwen3,
            has_omni,
            has_kokoro,
        ) != Some(SpecEngine::OmniVoice),
{
}

pub proof fn lemma_missing_attribution_never_selects_omnivoice(
    wants_expressive: bool,
    wants_multilingual: bool,
    is_commercial: bool,
    has_qwen3: bool,
    has_omni: bool,
    has_kokoro: bool,
)
    ensures
        spec_select_policy_engine(
            wants_expressive,
            wants_multilingual,
            is_commercial,
            false,
            has_qwen3,
            has_omni,
            has_kokoro,
        ) != Some(SpecEngine::OmniVoice),
{
}

pub proof fn lemma_default_streaming_never_auto_selects_omnivoice(
    is_commercial: bool,
    has_attribution: bool,
    has_qwen3: bool,
    has_omni: bool,
    has_kokoro: bool,
)
    ensures
        spec_select_policy_engine(
            false,
            false,
            is_commercial,
            has_attribution,
            has_qwen3,
            has_omni,
            has_kokoro,
        ) != Some(SpecEngine::OmniVoice),
{
}

pub proof fn lemma_expressive_prefers_omnivoice_when_allowed_and_available(
    has_qwen3: bool,
    has_kokoro: bool,
)
    ensures
        spec_select_policy_engine(true, false, false, true, has_qwen3, true, has_kokoro)
            == Some(SpecEngine::OmniVoice),
{
}

pub proof fn witness_policy_matrix_reachable()
    ensures
        spec_select_policy_engine(true, false, true, true, true, true, true)
            == Some(SpecEngine::Qwen3Tts),
        spec_select_policy_engine(true, false, false, true, true, true, true)
            == Some(SpecEngine::OmniVoice),
        spec_select_policy_engine(false, false, true, false, false, true, true)
            == Some(SpecEngine::Kokoro82M),
        spec_select_policy_engine(true, false, true, true, false, true, false) is None,
{
}

fn main() {}

} // verus!
