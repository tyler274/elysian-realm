//! Whispersync proof-narration timestamp alignment, citation cue ordering, and
//! `ch27`-`ch29` canonical pronunciation expansions (`DAB-1252`, `DAB-586`).

use crate::AudiobookError;
use crate::pronunciation::{PronunciationEntry, validate_pronunciation_token};

/// Maximum number of proof-narration cues accepted in one alignment sequence.
pub const MAX_PROOF_CUES: usize = 512;
/// Maximum permitted timeline duration in milliseconds (24 hours).
pub const MAX_TIMESTAMP_MS: u64 = 86_400_000;

/// One Whispersync proof-narration alignment cue mapped to a chapter and citation key.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WhispersyncCue {
    /// 1-based book chapter number (`1..=999`).
    pub chapter_num: u16,
    /// Monotonic cue identifier within the chapter.
    pub cue_id: u32,
    /// Inclusive cue start offset in milliseconds.
    pub start_ms: u64,
    /// Exclusive cue end offset in milliseconds (`start_ms < end_ms`).
    pub end_ms: u64,
    /// Citation key anchored to this narration segment.
    pub citation_key: String,
}

/// Checks whether a single cue span `[start_ms, end_ms)` is strictly positive and
/// within `total_ms` (which itself must not exceed [`MAX_TIMESTAMP_MS`]).
#[must_use]
pub const fn is_cue_span_valid(start_ms: u64, end_ms: u64, total_ms: u64) -> bool {
    total_ms <= MAX_TIMESTAMP_MS && start_ms < end_ms && end_ms <= total_ms
}

/// Checks that two consecutive cue spans are valid, monotonic, and non-overlapping
/// within `[0, total_ms]`.
#[must_use]
pub const fn is_cue_pair_monotonic_non_overlapping(
    prev_start: u64,
    prev_end: u64,
    next_start: u64,
    next_end: u64,
    total_ms: u64,
) -> bool {
    is_cue_span_valid(prev_start, prev_end, total_ms)
        && is_cue_span_valid(next_start, next_end, total_ms)
        && prev_end <= next_start
}

/// Validates that `key` is a non-empty ASCII-safe citation key without whitespace
/// or control characters.
#[must_use]
pub fn is_safe_citation_key(key: &str) -> bool {
    let bytes = key.as_bytes();
    !bytes.is_empty()
        && bytes.len() <= 128
        && bytes
            .iter()
            .all(|&b| b.is_ascii_alphanumeric() || matches!(b, b':' | b'_' | b'-' | b'.'))
}

/// Validates a complete ordered sequence of Whispersync proof-narration cues.
///
/// Enforces:
/// - `cues.len() <= MAX_PROOF_CUES`
/// - `total_duration_ms <= MAX_TIMESTAMP_MS`
/// - Non-zero valid chapter numbers and safe non-empty citation keys
/// - Strictly positive non-overlapping monotonic spans (`prev.end_ms <= cur.start_ms`)
/// - Non-decreasing chapter numbers and strictly increasing `cue_id` within a chapter
pub fn validate_whispersync_sequence(
    cues: &[WhispersyncCue],
    total_duration_ms: u64,
) -> Result<(), AudiobookError> {
    if cues.len() > MAX_PROOF_CUES {
        return Err(AudiobookError::LimitExceeded("MAX_PROOF_CUES"));
    }
    if total_duration_ms > MAX_TIMESTAMP_MS {
        return Err(AudiobookError::LimitExceeded("MAX_TIMESTAMP_MS"));
    }

    let mut prev: Option<&WhispersyncCue> = None;
    for cue in cues {
        if cue.chapter_num == 0 {
            return Err(AudiobookError::InvalidFormat(
                "chapter_num must be >= 1".to_owned(),
            ));
        }
        if !is_safe_citation_key(&cue.citation_key) {
            return Err(AudiobookError::InvalidFormat(format!(
                "invalid citation_key: {:?}",
                cue.citation_key
            )));
        }
        if !is_cue_span_valid(cue.start_ms, cue.end_ms, total_duration_ms) {
            return Err(AudiobookError::InvalidFormat(format!(
                "cue {} span [{}, {}) outside [0, {})",
                cue.cue_id, cue.start_ms, cue.end_ms, total_duration_ms
            )));
        }
        if let Some(p) = prev {
            if !is_cue_pair_monotonic_non_overlapping(
                p.start_ms,
                p.end_ms,
                cue.start_ms,
                cue.end_ms,
                total_duration_ms,
            ) {
                return Err(AudiobookError::InvalidFormat(format!(
                    "cue {} overlaps or precedes cue {}",
                    cue.cue_id, p.cue_id
                )));
            }
            if cue.chapter_num < p.chapter_num {
                return Err(AudiobookError::InvalidFormat(
                    "chapter_num regressed in alignment sequence".to_owned(),
                ));
            }
            if cue.chapter_num == p.chapter_num && cue.cue_id <= p.cue_id {
                return Err(AudiobookError::InvalidFormat(
                    "cue_id must strictly increase within a chapter".to_owned(),
                ));
            }
        }
        prev = Some(cue);
    }
    Ok(())
}

/// Computes `(covered, total)` expected citation keys present in `cues` for `chapter_num`.
#[must_use]
pub fn compute_chapter_cue_coverage(
    cues: &[WhispersyncCue],
    chapter_num: u16,
    expected_keys: &[&str],
) -> (usize, usize) {
    let mut covered = 0usize;
    for &expected in expected_keys {
        if cues
            .iter()
            .any(|c| c.chapter_num == chapter_num && c.citation_key == expected)
        {
            covered += 1;
        }
    }
    (covered, expected_keys.len())
}

/// Canonical validated pronunciation entries introduced across Chapters 27-29
/// (CUDA-over-Vulkan, ZFS agent sandboxes, Purple-Team, faulty/malicious hardware,
/// and desktop showcase).
pub fn ch27_29_pronunciations() -> Result<Vec<PronunciationEntry>, AudiobookError> {
    let raw: &[(&str, &str, Option<&str>)] = &[
        ("CUDA-VK", "coo-dah vee kay", None),
        ("cuTile", "coo-tile", None),
        ("SPIR-V", "spear vee", None),
        ("Sv39", "ess vee three nine", None),
        ("HVCI", "aitch vee see eye", None),
        ("SKINIT", "ess kay in-it", None),
        ("DMAR", "dee mar", None),
        ("IVRS", "eye vee are ess", None),
        ("MCE", "em see ee", None),
        ("ECC", "ee see see", None),
        ("TOCTOU", "tock too", None),
        ("CWE-367", "see double you ee three six seven", None),
        ("ZFS CoW", "zee eff ess copy on write", None),
        ("Wayland", "way-land", None),
        ("SDDM", "ess dee dee em", None),
        ("VP9", "vee pee nine", None),
        ("Opus", "oh-pus", Some("OH-pus")),
        ("Lavapipe", "lah-vah-pipe", None),
    ];
    let mut out = Vec::with_capacity(raw.len());
    for &(term, spoken, ph) in raw {
        validate_pronunciation_token(spoken)?;
        out.push(PronunciationEntry::new(
            term,
            spoken,
            ph.map(ToOwned::to_owned),
            "ch27-29",
        )?);
    }
    Ok(out)
}

#[cfg(all(test, not(loom)))]
mod tests {
    use super::*;

    fn sample_ch27_29_cues() -> Vec<WhispersyncCue> {
        vec![
            WhispersyncCue {
                chapter_num: 27,
                cue_id: 1,
                start_ms: 0,
                end_ms: 12_500,
                citation_key: "nvidia_ptx_isa".to_owned(),
            },
            WhispersyncCue {
                chapter_num: 27,
                cue_id: 2,
                start_ms: 12_500,
                end_ms: 25_000,
                citation_key: "khronos_spirv_spec".to_owned(),
            },
            WhispersyncCue {
                chapter_num: 28,
                cue_id: 1,
                start_ms: 26_000,
                end_ms: 40_000,
                citation_key: "lattuada2023verus".to_owned(),
            },
            WhispersyncCue {
                chapter_num: 29,
                cue_id: 1,
                start_ms: 40_000,
                end_ms: 55_000,
                citation_key: "amd_iommu_spec".to_owned(),
            },
        ]
    }

    #[test]
    fn validates_ch27_29_whispersync_sequence_and_coverage() {
        let cues = sample_ch27_29_cues();
        assert!(validate_whispersync_sequence(&cues, 60_000).is_ok());
        assert_eq!(
            compute_chapter_cue_coverage(&cues, 27, &["nvidia_ptx_isa", "khronos_spirv_spec"]),
            (2, 2)
        );
        assert_eq!(
            compute_chapter_cue_coverage(&cues, 29, &["amd_iommu_spec", "missing_ref"]),
            (1, 2)
        );
        for entry in ch27_29_pronunciations().unwrap() {
            assert!(validate_pronunciation_token(&entry.spoken).is_ok());
        }
    }

    #[test]
    fn rejects_overlap_regression_bad_keys_and_bounds() {
        let mut overlapping = sample_ch27_29_cues();
        overlapping[1].start_ms = 12_499;
        assert!(validate_whispersync_sequence(&overlapping, 60_000).is_err());

        let mut bad_order = sample_ch27_29_cues();
        bad_order[1].cue_id = 1;
        assert!(validate_whispersync_sequence(&bad_order, 60_000).is_err());

        let mut chapter_regress = sample_ch27_29_cues();
        chapter_regress[3].chapter_num = 27;
        assert!(validate_whispersync_sequence(&chapter_regress, 60_000).is_err());

        let mut bad_key = sample_ch27_29_cues();
        bad_key[0].citation_key = "bad key\n".to_owned();
        assert!(validate_whispersync_sequence(&bad_key, 60_000).is_err());

        let mut zero_len = sample_ch27_29_cues();
        zero_len[0].end_ms = zero_len[0].start_ms;
        assert!(validate_whispersync_sequence(&zero_len, 60_000).is_err());

        assert!(validate_whispersync_sequence(&sample_ch27_29_cues(), 54_999).is_err());
        assert!(validate_whispersync_sequence(&[], MAX_TIMESTAMP_MS + 1).is_err());
    }
}
