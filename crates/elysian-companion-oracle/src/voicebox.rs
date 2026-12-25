//! Integration contract validators for `calibre-voicebox`:
//! Whispersync cue timelines, OmniVoice/Qwen stem mixing, and M4B chapters.

use crate::CompanionError;

/// Maximum number of concurrent audio stems in a single mix.
pub const MAX_STEMS: usize = 8;
/// Unity stem gain in basis points (`10_000 == 1.00x`).
pub const MAX_GAIN_BPS: u16 = 10_000;

/// Single Whispersync text-to-audio alignment cue in milliseconds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WhispersyncCue {
    /// Inclusive cue start timestamp in milliseconds.
    pub start_ms: u64,
    /// Exclusive cue end timestamp in milliseconds (`> start_ms`).
    pub end_ms: u64,
}

/// Validates that cues are non-empty, strictly non-inverted, non-overlapping,
/// and fit within `total_duration_ms`.
pub fn validate_whispersync_cues(
    cues: &[WhispersyncCue],
    total_duration_ms: u64,
) -> Result<(), CompanionError> {
    if cues.is_empty() || total_duration_ms == 0 {
        return Err(CompanionError::InvalidCueTimeline);
    }
    let mut prev_end = 0u64;
    for cue in cues {
        if cue.end_ms <= cue.start_ms || cue.start_ms < prev_end || cue.end_ms > total_duration_ms {
            return Err(CompanionError::InvalidCueTimeline);
        }
        prev_end = cue.end_ms;
    }
    Ok(())
}

/// Returns `true` iff `sample_rate_hz` is one of the canonical Voicebox rates.
#[must_use]
pub const fn is_valid_sample_rate(sample_rate_hz: u32) -> bool {
    matches!(sample_rate_hz, 24_000 | 44_100 | 48_000)
}

/// Stem mixer configuration for OmniVoice / Qwen narration and background stems.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StemMixConfig<'a> {
    /// Audio sample rate (`24000`, `44100`, or `48000` Hz).
    pub sample_rate_hz: u32,
    /// Per-stem gain values in basis points (`0..=10_000`).
    pub stem_gains_bps: &'a [u16],
    /// Whether output loudness normalization is enabled.
    pub normalized: bool,
}

/// Validates stem mixer invariants (sample rate, stem count, gain range, clipping safety).
pub fn validate_stem_mix(cfg: &StemMixConfig<'_>) -> Result<u32, CompanionError> {
    if !is_valid_sample_rate(cfg.sample_rate_hz)
        || cfg.stem_gains_bps.is_empty()
        || cfg.stem_gains_bps.len() > MAX_STEMS
    {
        return Err(CompanionError::InvalidStemMixer);
    }
    let mut total_gain = 0u32;
    for &gain in cfg.stem_gains_bps {
        if gain > MAX_GAIN_BPS {
            return Err(CompanionError::InvalidStemMixer);
        }
        total_gain = total_gain
            .checked_add(gain as u32)
            .ok_or(CompanionError::InvalidStemMixer)?;
    }
    if !cfg.normalized && total_gain > (MAX_GAIN_BPS as u32) {
        return Err(CompanionError::InvalidStemMixer);
    }
    Ok(total_gain)
}

/// M4B chapter marker in milliseconds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct M4bChapter {
    /// Chapter start timestamp in milliseconds.
    pub start_ms: u64,
}

/// Validates M4B chapters: non-empty, strictly increasing start times, and all
/// markers strictly before `total_duration_ms`.
pub fn validate_m4b_chapters(
    chapters: &[M4bChapter],
    total_duration_ms: u64,
) -> Result<(), CompanionError> {
    if chapters.is_empty() || total_duration_ms == 0 {
        return Err(CompanionError::InvalidM4bChapters);
    }
    let mut prev: Option<u64> = None;
    for ch in chapters {
        if ch.start_ms >= total_duration_ms {
            return Err(CompanionError::InvalidM4bChapters);
        }
        if let Some(p) = prev
            && ch.start_ms <= p
        {
            return Err(CompanionError::InvalidM4bChapters);
        }
        prev = Some(ch.start_ms);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn voicebox_cues_mixer_and_m4b_checks() {
        let cues = [
            WhispersyncCue {
                start_ms: 0,
                end_ms: 1_200,
            },
            WhispersyncCue {
                start_ms: 1_200,
                end_ms: 2_500,
            },
        ];
        assert!(validate_whispersync_cues(&cues, 3_000).is_ok());
        let overlap = [
            cues[0],
            WhispersyncCue {
                start_ms: 1_199,
                end_ms: 2_000,
            },
        ];
        assert_eq!(
            validate_whispersync_cues(&overlap, 3_000),
            Err(CompanionError::InvalidCueTimeline)
        );

        let mix = StemMixConfig {
            sample_rate_hz: 48_000,
            stem_gains_bps: &[7_000, 3_000],
            normalized: false,
        };
        assert_eq!(validate_stem_mix(&mix), Ok(10_000));
        let clip = StemMixConfig {
            stem_gains_bps: &[7_000, 4_000],
            ..mix
        };
        assert_eq!(
            validate_stem_mix(&clip),
            Err(CompanionError::InvalidStemMixer)
        );
        assert!(
            validate_stem_mix(&StemMixConfig {
                normalized: true,
                ..clip
            })
            .is_ok()
        );

        let chs = [M4bChapter { start_ms: 0 }, M4bChapter { start_ms: 10_000 }];
        assert!(validate_m4b_chapters(&chs, 20_000).is_ok());
        let dup = [chs[0], M4bChapter { start_ms: 0 }];
        assert_eq!(
            validate_m4b_chapters(&dup, 20_000),
            Err(CompanionError::InvalidM4bChapters)
        );
    }
}
