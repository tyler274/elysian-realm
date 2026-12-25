//! Cross-LLM narration judge panel with fail-closed hallucination,
//! pronunciation, and anchor-preservation enforcement.

use elysian_book_audiobook::pronunciation::validate_pronunciation_token;

use crate::DirectorError;
use crate::translator::{DirectedSegment, SourceArtifact};

/// Primary open-weight judge model required on every narration panel.
pub const PRIMARY_JUDGE_MODEL: &str = "MobiusDevelopment/Qwen4-35B-A3B-Uncensored-A8E4-128K";
/// Minimum distinct open-weight model families required for quorum.
pub const MIN_JUDGE_FAMILIES: usize = 2;

/// Open-weight model family identifier for multi-family independence checks.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum JudgeFamily {
    /// Qwen family (primary `Qwen4-35B-A3B`).
    Qwen,
    /// Llama family.
    Llama,
    /// Mistral family.
    Mistral,
    /// Gemma family.
    Gemma,
    /// DeepSeek family.
    DeepSeek,
    /// Phi family.
    Phi,
}

/// Configuration for one judge participating in the panel.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct JudgeSpec {
    /// Canonical model identifier.
    pub model_id: String,
    /// Open-weight family classification.
    pub family: JudgeFamily,
    /// Whether this entry is the required primary judge.
    pub is_primary: bool,
}

/// One judge's structured evaluation of a directed narration segment.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct JudgeVerdict {
    /// Model identifier returning this verdict.
    pub model_id: String,
    /// Model family classification.
    pub family: JudgeFamily,
    /// Overall approval flag.
    pub approved: bool,
    /// True if narration invented or overstated a formal guarantee.
    pub hallucinated_guarantee: bool,
    /// True if narration contains a pronunciation violation.
    pub pronunciation_error: bool,
    /// True if verbatim `tooltip_anchor_id` linkage was preserved.
    pub anchor_preserved: bool,
    /// Concise judge rationale.
    pub rationale: String,
}

/// Aggregated fail-closed decision from the cross-LLM judge panel.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PanelDecision {
    /// `true` iff every gate passed with zero rejections or errors.
    pub approved: bool,
    /// Whether the required primary judge approved.
    pub primary_approved: bool,
    /// Count of distinct open-weight model families represented in verdicts.
    pub distinct_families: usize,
    /// Models that rejected or flagged a defect.
    pub rejecting_models: Vec<String>,
    /// Human-readable reasons why approval was withheld.
    pub failure_reasons: Vec<String>,
}

/// Abstract judge evaluation transport (mocked cleanly in deterministic tests).
pub trait JudgeTransport {
    /// Evaluates one directed narration segment against its source artifact.
    fn evaluate(
        &self,
        spec: &JudgeSpec,
        segment: &DirectedSegment,
        source: &SourceArtifact,
    ) -> Result<JudgeVerdict, DirectorError>;
}

/// Boolean and quorum inputs evaluated by [`panel_gate_allows`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PanelGateInputs {
    /// Whether the required primary judge model is present in the panel.
    pub has_primary: bool,
    /// Whether the required primary judge approved.
    pub primary_approved: bool,
    /// Distinct open-weight model families represented in verdicts.
    pub distinct_families: usize,
    /// Whether every judge returned an approving verdict.
    pub all_approved: bool,
    /// True if any judge flagged a hallucinated guarantee.
    pub any_hallucination: bool,
    /// True if any judge flagged a pronunciation error.
    pub any_pron_error: bool,
    /// Whether every judge confirmed anchor preservation.
    pub all_anchors_ok: bool,
    /// Whether any pronunciation override token passed validation.
    pub pronunciation_override_ok: bool,
    /// Whether the segment anchor ID matches the source artifact verbatim.
    pub anchor_matches_source: bool,
}

/// Pure boolean gate used by both runtime panel evaluation and formal proofs.
#[must_use]
pub const fn panel_gate_allows(inputs: PanelGateInputs) -> bool {
    inputs.has_primary
        && inputs.primary_approved
        && inputs.distinct_families >= MIN_JUDGE_FAMILIES
        && inputs.all_approved
        && !inputs.any_hallucination
        && !inputs.any_pron_error
        && inputs.all_anchors_ok
        && inputs.pronunciation_override_ok
        && inputs.anchor_matches_source
}

/// Evaluates pre-collected verdicts under strict fail-closed panel policy.
#[must_use]
pub fn evaluate_panel_verdicts(
    specs: &[JudgeSpec],
    verdicts: &[JudgeVerdict],
    segment: &DirectedSegment,
    source: &SourceArtifact,
) -> PanelDecision {
    let mut failure_reasons = Vec::new();
    let mut rejecting_models = Vec::new();

    let anchor_matches_source = !segment.tooltip_anchor_id.is_empty()
        && segment.tooltip_anchor_id == source.tooltip_anchor_id;
    if !anchor_matches_source {
        failure_reasons.push("tooltip anchor mismatch with source artifact".to_owned());
    }

    let pronunciation_override_ok = match &segment.pronunciation_override {
        Some(tok) => validate_pronunciation_token(tok).is_ok(),
        None => true,
    };
    if !pronunciation_override_ok {
        failure_reasons.push("invalid pronunciation override token".to_owned());
    }

    let has_primary = specs
        .iter()
        .any(|s| s.is_primary && s.model_id == PRIMARY_JUDGE_MODEL);
    if !has_primary {
        failure_reasons.push("panel missing required primary judge model".to_owned());
    }

    let mut families = Vec::new();
    let mut primary_approved = false;
    let mut all_approved = true;
    let mut any_hallucination = false;
    let mut any_pron_error = false;
    let mut all_anchors_ok = true;

    for spec in specs {
        let Some(v) = verdicts.iter().find(|v| v.model_id == spec.model_id) else {
            all_approved = false;
            rejecting_models.push(spec.model_id.clone());
            failure_reasons.push("missing verdict from panel judge".to_owned());
            continue;
        };
        if !families.contains(&v.family) {
            families.push(v.family);
        }
        if spec.is_primary && spec.model_id == PRIMARY_JUDGE_MODEL && v.approved {
            primary_approved = true;
        }
        if v.hallucinated_guarantee {
            any_hallucination = true;
            failure_reasons.push("hallucinated guarantee flagged".to_owned());
        }
        if v.pronunciation_error {
            any_pron_error = true;
            failure_reasons.push("pronunciation error flagged".to_owned());
        }
        if !v.anchor_preserved {
            all_anchors_ok = false;
            failure_reasons.push("tooltip anchor not preserved".to_owned());
        }
        if !v.approved || v.hallucinated_guarantee || v.pronunciation_error || !v.anchor_preserved {
            all_approved = false;
            rejecting_models.push(v.model_id.clone());
        }
    }

    let distinct_families = families.len();
    if distinct_families < MIN_JUDGE_FAMILIES {
        failure_reasons.push("fewer than two distinct model families in panel".to_owned());
    }

    let approved = panel_gate_allows(PanelGateInputs {
        has_primary,
        primary_approved,
        distinct_families,
        all_approved,
        any_hallucination,
        any_pron_error,
        all_anchors_ok,
        pronunciation_override_ok,
        anchor_matches_source,
    });

    PanelDecision {
        approved,
        primary_approved,
        distinct_families,
        rejecting_models,
        failure_reasons,
    }
}

/// Runs the configured judge panel through `transport`, failing closed on any
/// transport error by withholding approval.
#[must_use]
pub fn run_judge_panel(
    specs: &[JudgeSpec],
    transport: &dyn JudgeTransport,
    segment: &DirectedSegment,
    source: &SourceArtifact,
) -> PanelDecision {
    let mut verdicts = Vec::with_capacity(specs.len());
    let mut transport_failures = Vec::new();
    for spec in specs {
        match transport.evaluate(spec, segment, source) {
            Ok(v) => verdicts.push(v),
            Err(_) => transport_failures.push(spec.model_id.clone()),
        }
    }
    let mut decision = evaluate_panel_verdicts(specs, &verdicts, segment, source);
    if !transport_failures.is_empty() {
        decision.approved = false;
        for m in transport_failures {
            if !decision.rejecting_models.contains(&m) {
                decision.rejecting_models.push(m);
            }
        }
        decision
            .failure_reasons
            .push("judge transport error (fail-closed)".to_owned());
    }
    decision
}

/// Default 3-family judge panel led by [`PRIMARY_JUDGE_MODEL`].
#[must_use]
pub fn default_judge_panel() -> Vec<JudgeSpec> {
    vec![
        JudgeSpec {
            model_id: PRIMARY_JUDGE_MODEL.to_owned(),
            family: JudgeFamily::Qwen,
            is_primary: true,
        },
        JudgeSpec {
            model_id: "meta-llama/Llama-4-Scout".to_owned(),
            family: JudgeFamily::Llama,
            is_primary: false,
        },
        JudgeSpec {
            model_id: "mistralai/Mistral-Small-3.1".to_owned(),
            family: JudgeFamily::Mistral,
            is_primary: false,
        },
    ]
}
