//! Chaptered M4B metadata and sealed `ReadAlongBundle` Whispersync DP aligner
//! guaranteeing `<= 150 ms` p95 drift and `O(log n)` anchor seek.

use std::fmt::Write as _;

use elysian_book_director::snapshot::{StudioSnapshot, all_cues_approved};

use crate::RenderError;

/// Maximum permitted p95 Whispersync audio/text drift in milliseconds.
pub const MAX_WHISPERSYNC_DRIFT_MS: u64 = 150;

/// One chapter track span inside a chaptered M4B audiobook.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ChapterTrack {
    /// Stable chapter identifier.
    pub id: String,
    /// Display chapter title.
    pub title: String,
    /// Start timestamp in milliseconds.
    pub start_ms: u64,
    /// Exclusive end timestamp in milliseconds (`end_ms >= start_ms`).
    pub end_ms: u64,
}

/// One aligned tooltip/text anchor timestamp inside a [`ReadAlongBundle`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AnchorTimestamp {
    /// Verbatim tooltip anchor ID preserved from `elysian-book-director`.
    pub anchor_id: String,
    /// Aligned start timestamp in milliseconds (monotonically non-decreasing).
    pub start_ms: u64,
    /// Aligned end timestamp in milliseconds (`end_ms >= start_ms`).
    pub end_ms: u64,
}

/// Sealed Whispersync bundle supporting `O(log n)` binary-search seek and
/// chaptered M4B metadata export.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReadAlongBundle {
    /// Book title.
    pub title: String,
    /// Ordered non-overlapping M4B chapters.
    pub chapters: Vec<ChapterTrack>,
    /// Monotonically sorted anchor timestamps.
    pub anchors: Vec<AnchorTimestamp>,
    /// Nearest-rank p95 absolute alignment drift in milliseconds.
    pub p95_drift_ms: u64,
    /// SHA-256 digest sealing the bundle manifest.
    pub manifest_sha256: [u8; 32],
}

/// Returns `true` iff `p95_drift_ms` satisfies the `<= 150 ms` Whispersync SLA.
#[must_use]
pub const fn verify_drift_sla(p95_drift_ms: u64) -> bool {
    p95_drift_ms <= MAX_WHISPERSYNC_DRIFT_MS
}

/// Validates that a chapter span has non-negative duration (`end_ms >= start_ms`).
#[must_use]
pub const fn is_valid_chapter_span(start_ms: u64, end_ms: u64) -> bool {
    end_ms >= start_ms
}

/// Performs monotonic isotonic/DP alignment of observed anchor start/end times
/// against expected timestamps so anchors are strictly non-decreasing without
/// backwards seeks.
pub fn align_anchors_dp(
    anchor_ids: &[&str],
    expected_starts: &[u64],
    observed_starts: &[u64],
    durations_ms: &[u64],
) -> Result<Vec<AnchorTimestamp>, RenderError> {
    let n = anchor_ids.len();
    if n != expected_starts.len() || n != observed_starts.len() || n != durations_ms.len() {
        return Err(RenderError::AlignmentInputMismatch);
    }
    if n == 0 {
        return Ok(Vec::new());
    }

    // Pool-adjacent-violators style monotonic smoothing toward midpoint of
    // (expected, observed) for minimal L2 drift under monotonicity.
    let mut blocks: Vec<(u128, usize)> = Vec::with_capacity(n);
    for i in 0..n {
        let target = (u128::from(expected_starts[i]) + u128::from(observed_starts[i])) / 2;
        blocks.push((target, 1));
        while blocks.len() >= 2 {
            let len = blocks.len();
            let (sum_b, cnt_b) = blocks[len - 1];
            let (sum_a, cnt_a) = blocks[len - 2];
            if sum_a * (cnt_b as u128) > sum_b * (cnt_a as u128) {
                blocks.pop();
                blocks[len - 2] = (sum_a + sum_b, cnt_a + cnt_b);
            } else {
                break;
            }
        }
    }

    let mut out = Vec::with_capacity(n);
    let mut idx = 0usize;
    let mut prev_start = 0u64;
    for (sum, cnt) in blocks {
        let smoothed = (sum / (cnt as u128)) as u64;
        for _ in 0..cnt {
            let start_ms = smoothed.max(prev_start);
            let end_ms = start_ms.saturating_add(durations_ms[idx]);
            out.push(AnchorTimestamp {
                anchor_id: anchor_ids[idx].to_owned(),
                start_ms,
                end_ms,
            });
            prev_start = start_ms;
            idx += 1;
        }
    }
    Ok(out)
}

/// Computes nearest-rank p95 absolute drift in milliseconds between aligned
/// anchors and expected timestamps.
#[must_use]
pub fn p95_drift_ms(aligned: &[AnchorTimestamp], expected_starts: &[u64]) -> u64 {
    let n = aligned.len().min(expected_starts.len());
    if n == 0 {
        return 0;
    }
    let mut drifts: Vec<u64> = (0..n)
        .map(|i| aligned[i].start_ms.abs_diff(expected_starts[i]))
        .collect();
    drifts.sort_unstable();
    // Nearest-rank ceiling for 95th percentile: ceil(0.95 * n) - 1.
    let rank = (n * 95).div_ceil(100).saturating_sub(1);
    drifts[rank.min(n - 1)]
}

/// Extracted cue timeline produced from an approved [`StudioSnapshot`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SnapshotTimeline {
    /// Verbatim tooltip anchor IDs in snapshot cue order.
    pub anchor_ids: Vec<String>,
    /// Expected cue start timestamps in milliseconds.
    pub start_ms: Vec<u64>,
    /// Estimated cue durations in milliseconds.
    pub duration_ms: Vec<u64>,
}

impl ReadAlongBundle {
    /// Seals a verified [`ReadAlongBundle`], rejecting invalid chapter spans,
    /// non-monotonic anchors, or drift exceeding `150 ms` p95.
    pub fn seal(
        title: impl Into<String>,
        chapters: Vec<ChapterTrack>,
        anchors: Vec<AnchorTimestamp>,
        expected_starts: &[u64],
    ) -> Result<Self, RenderError> {
        let mut prev_end = 0u64;
        for ch in &chapters {
            if !is_valid_chapter_span(ch.start_ms, ch.end_ms) || ch.start_ms < prev_end {
                return Err(RenderError::InvalidChapterSpan);
            }
            prev_end = ch.end_ms;
        }
        let mut prev_anchor_start = 0u64;
        for a in &anchors {
            if a.anchor_id.is_empty() || a.end_ms < a.start_ms || a.start_ms < prev_anchor_start {
                return Err(RenderError::NonMonotonicAnchors);
            }
            prev_anchor_start = a.start_ms;
        }
        let drift = p95_drift_ms(&anchors, expected_starts);
        if !verify_drift_sla(drift) {
            return Err(RenderError::DriftSlaExceeded(drift));
        }

        let title = title.into();
        let mut digest_input = String::new();
        let _ = writeln!(digest_input, "title={title}");
        for ch in &chapters {
            let _ = writeln!(digest_input, "ch={}:{}-{}", ch.id, ch.start_ms, ch.end_ms);
        }
        for a in &anchors {
            let _ = writeln!(
                digest_input,
                "a={}:{}-{}",
                a.anchor_id, a.start_ms, a.end_ms
            );
        }
        let manifest_sha256 = crate::manifest::sha256(digest_input.as_bytes());

        Ok(Self {
            title,
            chapters,
            anchors,
            p95_drift_ms: drift,
            manifest_sha256,
        })
    }

    /// Performs `O(log n)` binary-search lookup returning the active anchor at `time_ms`.
    #[must_use]
    pub fn seek_anchor_ms(&self, time_ms: u64) -> Option<&AnchorTimestamp> {
        if self.anchors.is_empty() {
            return None;
        }
        let idx = self.anchors.partition_point(|a| a.start_ms <= time_ms);
        if idx == 0 {
            return None;
        }
        let cand = &self.anchors[idx - 1];
        if time_ms <= cand.end_ms {
            Some(cand)
        } else {
            None
        }
    }

    /// Emits FFmpeg `;FFMETADATA1` chapter metadata suitable for muxing chaptered M4B.
    #[must_use]
    pub fn emit_m4b_chapters_txt(&self) -> String {
        let mut out = String::from(";FFMETADATA1\n");
        let _ = writeln!(out, "title={}", self.title);
        for ch in &self.chapters {
            out.push_str("\n[CHAPTER]\nTIMEBASE=1/1000\n");
            let _ = writeln!(out, "START={}", ch.start_ms);
            let _ = writeln!(out, "END={}", ch.end_ms);
            let _ = writeln!(out, "title={}", ch.title);
        }
        out
    }

    /// Converts an approved [`StudioSnapshot`] directly into a
    /// [`SnapshotTimeline`] for DP alignment.
    ///
    /// Fails closed if any cue in the snapshot lacks judge approval.
    pub fn timeline_from_snapshot(
        snapshot: &StudioSnapshot,
    ) -> Result<SnapshotTimeline, RenderError> {
        if !all_cues_approved(&snapshot.cues) {
            return Err(RenderError::NonMonotonicAnchors);
        }
        let mut anchor_ids = Vec::with_capacity(snapshot.cues.len());
        let mut start_ms = Vec::with_capacity(snapshot.cues.len());
        let mut duration_ms = Vec::with_capacity(snapshot.cues.len());
        let mut cursor = 0u64;
        for cue in &snapshot.cues {
            cursor = cursor.saturating_add(u64::from(cue.pause_before_ms));
            let words = cue.text.split_whitespace().count() as u64;
            let dur = words
                .saturating_mul(400)
                .saturating_mul(100)
                .checked_div(u64::from(cue.pace_pct.max(1)))
                .unwrap_or(0);
            anchor_ids.push(cue.tooltip_anchor_id.clone());
            start_ms.push(cursor);
            duration_ms.push(dur);
            cursor = cursor
                .saturating_add(dur)
                .saturating_add(u64::from(cue.pause_after_ms));
        }
        Ok(SnapshotTimeline {
            anchor_ids,
            start_ms,
            duration_ms,
        })
    }
}
