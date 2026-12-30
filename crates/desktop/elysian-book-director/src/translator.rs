//! Formal-proof, code-block, and mathematical-expression narration translator.
//!
//! Translates Verus, Kani, Loom, Miri, Lean 4, math, and code listings into
//! spoken narration segments while preserving every `tooltip_anchor_id`
//! verbatim.

use elysian_book_audiobook::epub::ProofBadge;

use crate::DirectorError;

/// Maximum allowed byte length of a tooltip anchor ID.
pub const MAX_ANCHOR_ID_BYTES: usize = 64;

/// Category of technical artifact translated into spoken narration.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ArtifactKind {
    /// Verus SMT specification or proof lemma.
    VerusProof,
    /// Kani / CBMC bounded model-checking harness.
    KaniHarness,
    /// Loom DPOR concurrency test.
    LoomModel,
    /// Miri Tree Borrows / strict-provenance verification block.
    MiriCheck,
    /// Lean 4 mechanized theorem.
    Lean4Theorem,
    /// Rust or systems source-code listing.
    CodeBlock,
    /// Symbolic mathematical expression or invariant.
    MathExpr,
}

/// Prosody style hint attached to a translated spoken segment.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProsodyStyle {
    /// Calm, steady pacing for formal proofs and invariants.
    CalmProof,
    /// Measured, deliberate pacing for code listings.
    MeasuredCode,
    /// Slight emphasis for theorem conclusions and key guarantees.
    EmphaticTheorem,
    /// Natural prose cadence.
    ConversationalProse,
}

impl ProsodyStyle {
    /// Speaking rate percentage (`90..=110`, bounded for TTS clarity).
    #[must_use]
    pub const fn pace_pct(self) -> u16 {
        match self {
            Self::CalmProof => 92,
            Self::MeasuredCode => 88,
            Self::EmphaticTheorem => 95,
            Self::ConversationalProse => 100,
        }
    }

    /// Silence before segment in milliseconds.
    #[must_use]
    pub const fn pause_before_ms(self) -> u32 {
        match self {
            Self::CalmProof => 350,
            Self::MeasuredCode => 450,
            Self::EmphaticTheorem => 400,
            Self::ConversationalProse => 180,
        }
    }

    /// Silence after segment in milliseconds.
    #[must_use]
    pub const fn pause_after_ms(self) -> u32 {
        match self {
            Self::CalmProof => 400,
            Self::MeasuredCode => 500,
            Self::EmphaticTheorem => 550,
            Self::ConversationalProse => 220,
        }
    }
}

/// Source technical artifact paired with its exact tooltip anchor ID.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SourceArtifact {
    /// Artifact classification.
    pub kind: ArtifactKind,
    /// Short human-readable label (e.g. lemma or function name).
    pub label: String,
    /// Raw proof, math, or code text.
    pub body: String,
    /// Verbatim tooltip anchor ID from `elysian-book-audiobook` (`tt-<n>`).
    pub tooltip_anchor_id: String,
    /// Optional formal verification badge.
    pub badge: Option<ProofBadge>,
}

/// Translated narration segment preserving verbatim anchor linkage.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DirectedSegment {
    /// Sequential directed segment identifier.
    pub id: String,
    /// Verbatim tooltip anchor ID copied unchanged from [`SourceArtifact`].
    pub tooltip_anchor_id: String,
    /// Associated formal verification badge, if any.
    pub badge: Option<ProofBadge>,
    /// Natural spoken narration text.
    pub spoken_text: String,
    /// Prosody pacing profile.
    pub prosody: ProsodyStyle,
    /// Optional `k2-fsa/OmniVoice` non-verbal prosody cue tag.
    pub omnivoice_tag: Option<String>,
    /// Optional spoken pronunciation override token.
    pub pronunciation_override: Option<String>,
}

/// Pure-byte validation of a tooltip anchor ID (`1..=64` ASCII bytes,
/// strictly `[A-Za-z0-9_-]`).
#[must_use]
pub fn is_valid_anchor_id(id: &str) -> bool {
    let bytes = id.as_bytes();
    if bytes.is_empty() || bytes.len() > MAX_ANCHOR_ID_BYTES {
        return false;
    }
    let mut i = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        let ok = b.is_ascii_alphanumeric() || b == b'-' || b == b'_';
        if !ok {
            return false;
        }
        i += 1;
    }
    true
}

/// Translates formal-proof, math, and code notation into clean spoken prose.
#[must_use]
pub fn verbalize_notation(kind: ArtifactKind, raw: &str) -> String {
    let mut text = raw.replace('\n', " ");
    let replacements: &[(&str, &str)] = match kind {
        ArtifactKind::VerusProof => &[
            ("requires", "under precondition"),
            ("ensures", "guaranteeing"),
            ("==>", "implies"),
            ("<==>", "if and only if"),
            ("forall", "for all"),
            ("exists", "there exists"),
            ("pub proof fn", "proof lemma"),
            ("pub open spec fn", "specification function"),
            ("&&", "and"),
            ("||", "or"),
            ("<=", "less than or equal to"),
            (">=", "greater than or equal to"),
            ("!=", "not equal to"),
            ("==", "equals"),
        ],
        ArtifactKind::KaniHarness => &[
            ("kani::any()", "an arbitrary symbolic value"),
            ("assert!", "asserting"),
            ("assert_eq!", "asserting equality of"),
            ("#[kani::proof]", "bounded model check"),
            ("<=", "less than or equal to"),
            (">=", "greater than or equal to"),
            ("&&", "and"),
            ("||", "or"),
        ],
        ArtifactKind::LoomModel => &[
            ("Ordering::AcqRel", "acquire-release ordering"),
            ("Ordering::Acquire", "acquire ordering"),
            ("Ordering::Release", "release ordering"),
            ("Ordering::Relaxed", "relaxed ordering"),
            ("Ordering::SeqCst", "sequentially consistent ordering"),
            ("loom::model", "exhaustive schedule exploration"),
        ],
        ArtifactKind::MiriCheck => &[
            ("Tree Borrows", "Tree Borrows aliasing model"),
            ("strict provenance", "strict pointer provenance"),
            ("leak-ON", "with leak detection enabled"),
        ],
        ArtifactKind::Lean4Theorem => &[
            (":= by", "proved by"),
            ("theorem", "theorem"),
            ("forall", "for all"),
            ("->", "implies"),
            ("∧", "and"),
            ("∨", "or"),
            ("¬", "not"),
            ("∈", "in"),
        ],
        ArtifactKind::MathExpr => &[
            ("<=", "less than or equal to"),
            (">=", "greater than or equal to"),
            ("!=", "not equal to"),
            ("==>", "implies"),
            ("->", "maps to"),
            ("forall", "for all"),
            ("exists", "there exists"),
            ("∑", "the sum of"),
            ("∧", "and"),
            ("∨", "or"),
            ("¬", "not"),
            ("∈", "in"),
        ],
        ArtifactKind::CodeBlock => &[
            ("pub fn", "public function"),
            ("fn ", "function "),
            ("pub struct", "public structure"),
            ("unsafe", "unsafe"),
            ("->", "returning"),
            ("&&", "and"),
            ("||", "or"),
        ],
    };
    for &(from, to) in replacements {
        text = text.replace(from, to);
    }
    text.split_whitespace().collect::<Vec<_>>().join(" ")
}

/// Translates a [`SourceArtifact`] into a [`DirectedSegment`], preserving
/// `tooltip_anchor_id` verbatim and failing closed on invalid/empty anchors.
pub fn translate_artifact(
    seq: usize,
    artifact: &SourceArtifact,
) -> Result<DirectedSegment, DirectorError> {
    if !is_valid_anchor_id(&artifact.tooltip_anchor_id) {
        return Err(DirectorError::MissingTooltipAnchor);
    }
    let spoken_body = verbalize_notation(artifact.kind, &artifact.body);
    if spoken_body.is_empty() {
        return Err(DirectorError::EmptyNarration);
    }
    let (prefix, prosody) = match artifact.kind {
        ArtifactKind::VerusProof => ("Verus proof", ProsodyStyle::CalmProof),
        ArtifactKind::KaniHarness => ("Kani bounded check", ProsodyStyle::CalmProof),
        ArtifactKind::LoomModel => ("Loom concurrency model", ProsodyStyle::CalmProof),
        ArtifactKind::MiriCheck => ("Miri soundness check", ProsodyStyle::CalmProof),
        ArtifactKind::Lean4Theorem => ("Lean 4 theorem", ProsodyStyle::EmphaticTheorem),
        ArtifactKind::CodeBlock => ("Code listing", ProsodyStyle::MeasuredCode),
        ArtifactKind::MathExpr => ("Invariant", ProsodyStyle::CalmProof),
    };
    let spoken_text = if artifact.label.trim().is_empty() {
        format!("{prefix}: {spoken_body}.")
    } else {
        format!("{prefix} {}: {spoken_body}.", artifact.label.trim())
    };
    Ok(DirectedSegment {
        id: format!("dir-{seq}"),
        tooltip_anchor_id: artifact.tooltip_anchor_id.clone(),
        badge: artifact.badge,
        spoken_text,
        prosody,
        omnivoice_tag: None,
        pronunciation_override: None,
    })
}
