//! `calibre-studio`-compatible `StudioSnapshot` JSON emitter with allowlisted
//! `k2-fsa/OmniVoice` prosody cues (`CC-BY-NC-4.0` gated).

use elysian_book_audiobook::json::push_json_str;

use crate::DirectorError;
use crate::judge::PRIMARY_JUDGE_MODEL;
use crate::translator::{DirectedSegment, is_valid_anchor_id};

/// Minimum speaking pace percentage allowed in a `StudioSnapshot`.
pub const MIN_PACE_PCT: u16 = 50;
/// Maximum speaking pace percentage allowed in a `StudioSnapshot`.
pub const MAX_PACE_PCT: u16 = 150;
/// Maximum pause duration in milliseconds allowed in a `StudioSnapshot`.
pub const MAX_PAUSE_MS: u32 = 5_000;

/// Canonical 13 upstream `k2-fsa/OmniVoice` non-verbal prosody tags.
pub const OMNIVOICE_NONVERBAL_TAGS: [&str; 13] = [
    "[laughter]",
    "[sigh]",
    "[confirmation-en]",
    "[question-en]",
    "[question-ah]",
    "[question-oh]",
    "[question-ei]",
    "[question-yi]",
    "[surprise-ah]",
    "[surprise-oh]",
    "[surprise-wa]",
    "[surprise-yo]",
    "[dissatisfaction-hnn]",
];

/// Returns `true` iff `tag` is one of the 13 allowlisted `OmniVoice` tags.
#[must_use]
pub fn is_valid_omnivoice_tag(tag: &str) -> bool {
    let mut i = 0usize;
    while i < OMNIVOICE_NONVERBAL_TAGS.len() {
        if OMNIVOICE_NONVERBAL_TAGS[i].as_bytes() == tag.as_bytes() {
            return true;
        }
        i += 1;
    }
    false
}

/// Returns `true` iff speaking pace and pause values sit within safe bounds.
#[must_use]
pub const fn is_valid_prosody_timing(
    pace_pct: u16,
    pause_before_ms: u32,
    pause_after_ms: u32,
) -> bool {
    pace_pct >= MIN_PACE_PCT
        && pace_pct <= MAX_PACE_PCT
        && pause_before_ms <= MAX_PAUSE_MS
        && pause_after_ms <= MAX_PAUSE_MS
}

/// One approved cue in a `calibre-studio` `StudioSnapshot`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StudioCue {
    /// Segment identifier.
    pub segment_id: String,
    /// Verbatim tooltip anchor ID preserved from source artifact.
    pub tooltip_anchor_id: String,
    /// Voice/speaker profile name.
    pub speaker: String,
    /// Directed narration text.
    pub text: String,
    /// Speaking rate percentage (`50..=150`).
    pub pace_pct: u16,
    /// Pre-cue silence in milliseconds (`<= 5000`).
    pub pause_before_ms: u32,
    /// Post-cue silence in milliseconds (`<= 5000`).
    pub pause_after_ms: u32,
    /// Optional allowlisted `OmniVoice` non-verbal prosody cue.
    pub omnivoice_tag: Option<String>,
    /// Must be `true` for emission into any `StudioSnapshot`.
    pub judge_approved: bool,
}

/// Complete `calibre-studio`-compatible snapshot payload.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StudioSnapshot {
    /// Snapshot schema identifier.
    pub schema: String,
    /// Book title metadata.
    pub book_title: String,
    /// Primary cross-LLM judge model used to approve cues.
    pub primary_judge: String,
    /// License gating note for `OmniVoice` expressive tags.
    pub omnivoice_license: String,
    /// Ordered approved cues.
    pub cues: Vec<StudioCue>,
    /// Sum of silence padding plus estimated speech duration in milliseconds.
    pub estimated_duration_ms: u64,
}

/// Pure gate proving every cue is approved before a snapshot can be emitted.
#[must_use]
pub fn all_cues_approved(cues: &[StudioCue]) -> bool {
    let mut i = 0usize;
    while i < cues.len() {
        if !cues[i].judge_approved {
            return false;
        }
        i += 1;
    }
    true
}

/// Builds a validated [`StudioSnapshot`] from `(segment, approved)` pairs.
///
/// Fails closed if any segment is unapproved, lacks a valid anchor ID, uses an
/// unknown `OmniVoice` tag, or carries out-of-bounds prosody timings.
pub fn build_studio_snapshot(
    book_title: &str,
    speaker: &str,
    items: &[(DirectedSegment, bool)],
) -> Result<StudioSnapshot, DirectorError> {
    if book_title.trim().is_empty() || speaker.trim().is_empty() {
        return Err(DirectorError::EmptyNarration);
    }
    let mut cues = Vec::with_capacity(items.len());
    let mut total_ms = 0u64;

    for (seg, approved) in items {
        if !*approved {
            return Err(DirectorError::UnapprovedSegment(seg.id.clone()));
        }
        if !is_valid_anchor_id(&seg.tooltip_anchor_id) {
            return Err(DirectorError::MissingTooltipAnchor);
        }
        if let Some(ref tag) = seg.omnivoice_tag
            && !is_valid_omnivoice_tag(tag)
        {
            return Err(DirectorError::InvalidOmnivoiceTag(tag.clone()));
        }
        let pace = seg.prosody.pace_pct();
        let pre = seg.prosody.pause_before_ms();
        let post = seg.prosody.pause_after_ms();
        if !is_valid_prosody_timing(pace, pre, post) {
            return Err(DirectorError::InvalidProsodyTiming);
        }
        let word_count = seg.spoken_text.split_whitespace().count() as u64;
        // ~150 words/min (~400 ms/word) scaled by inverse pace_pct.
        let speech_ms = word_count
            .saturating_mul(400)
            .saturating_mul(100)
            .checked_div(u64::from(pace))
            .unwrap_or(0);
        total_ms = total_ms
            .saturating_add(u64::from(pre))
            .saturating_add(speech_ms)
            .saturating_add(u64::from(post));

        cues.push(StudioCue {
            segment_id: seg.id.clone(),
            tooltip_anchor_id: seg.tooltip_anchor_id.clone(),
            speaker: speaker.to_owned(),
            text: seg.spoken_text.clone(),
            pace_pct: pace,
            pause_before_ms: pre,
            pause_after_ms: post,
            omnivoice_tag: seg.omnivoice_tag.clone(),
            judge_approved: true,
        });
    }

    if !all_cues_approved(&cues) {
        return Err(DirectorError::UnapprovedSegment("gate".to_owned()));
    }

    Ok(StudioSnapshot {
        schema: "calibre-studio.snapshot.v1".to_owned(),
        book_title: book_title.to_owned(),
        primary_judge: PRIMARY_JUDGE_MODEL.to_owned(),
        omnivoice_license: "CC-BY-NC-4.0 (non-commercial expressive prosody opt-in)".to_owned(),
        cues,
        estimated_duration_ms: total_ms,
    })
}

/// Renders a [`StudioSnapshot`] as deterministic JSON.
#[must_use]
pub fn render_studio_snapshot_json(snapshot: &StudioSnapshot) -> String {
    let mut out = String::from("{\n  \"schema\": ");
    push_json_str(&mut out, &snapshot.schema);
    out.push_str(",\n  \"book_title\": ");
    push_json_str(&mut out, &snapshot.book_title);
    out.push_str(",\n  \"primary_judge\": ");
    push_json_str(&mut out, &snapshot.primary_judge);
    out.push_str(",\n  \"omnivoice_license\": ");
    push_json_str(&mut out, &snapshot.omnivoice_license);
    out.push_str(",\n  \"estimated_duration_ms\": ");
    out.push_str(&snapshot.estimated_duration_ms.to_string());
    out.push_str(",\n  \"cues\": [");
    for (idx, cue) in snapshot.cues.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        out.push_str("\n    {\"segment_id\": ");
        push_json_str(&mut out, &cue.segment_id);
        out.push_str(", \"tooltip_anchor_id\": ");
        push_json_str(&mut out, &cue.tooltip_anchor_id);
        out.push_str(", \"speaker\": ");
        push_json_str(&mut out, &cue.speaker);
        out.push_str(", \"text\": ");
        push_json_str(&mut out, &cue.text);
        out.push_str(", \"pace_pct\": ");
        out.push_str(&cue.pace_pct.to_string());
        out.push_str(", \"pause_before_ms\": ");
        out.push_str(&cue.pause_before_ms.to_string());
        out.push_str(", \"pause_after_ms\": ");
        out.push_str(&cue.pause_after_ms.to_string());
        out.push_str(", \"omnivoice_tag\": ");
        match &cue.omnivoice_tag {
            Some(tag) => push_json_str(&mut out, tag),
            None => out.push_str("null"),
        }
        out.push_str(", \"judge_approved\": ");
        out.push_str(if cue.judge_approved { "true" } else { "false" });
        out.push('}');
    }
    if !snapshot.cues.is_empty() {
        out.push_str("\n  ");
    }
    out.push_str("]\n}\n");
    out
}
