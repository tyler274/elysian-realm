//! Music cue timing, loop region, and crossfade invariant checker.
//!
//! Ensures every music cue stays strictly inside its parent track duration,
//! uses a valid audio sample rate, avoids overlapping crossfade tails inside
//! loop regions, and rejects duplicate IDs or disallowed overlaps in sequences.

use alloc::collections::BTreeSet;
use alloc::vec::Vec;

/// Minimum supported PCM sample rate (Hz).
pub const MIN_SAMPLE_RATE_HZ: u32 = 8_000;
/// Maximum supported PCM sample rate (Hz).
pub const MAX_SAMPLE_RATE_HZ: u32 = 384_000;
/// Maximum permitted crossfade window (milliseconds).
pub const MAX_CROSSFADE_MS: u64 = 30_000;
/// Maximum permitted track duration (24 hours in milliseconds).
pub const MAX_TRACK_DURATION_MS: u64 = 86_400_000;

/// Single music cue timing specification.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CueSpec {
    /// Positive cue identifier.
    pub id: u32,
    /// Foreign key into the owning track ID.
    pub track_id: u32,
    /// Inclusive cue start offset in milliseconds.
    pub start_ms: u64,
    /// Exclusive cue end offset in milliseconds.
    pub end_ms: u64,
    /// Optional seamless loop start/end window `(loop_start_ms, loop_end_ms)`.
    pub loop_window: Option<(u64, u64)>,
    /// Symmetric crossfade duration in milliseconds.
    pub crossfade_ms: u64,
    /// Target sample rate in Hz.
    pub sample_rate_hz: u32,
}

/// Validated duration summary for a single [`CueSpec`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CueMetrics {
    /// Total cue span (`end_ms - start_ms`).
    pub span_ms: u64,
    /// Validated loop span, if looping is enabled.
    pub loop_span_ms: Option<u64>,
    /// Approximate PCM frame count computed with checked arithmetic.
    pub approx_frames: u64,
}

/// Fail-closed cue validation error.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CueError {
    /// Cue ID or track ID was zero.
    ZeroIdentifier,
    /// Track duration was zero or exceeded [`MAX_TRACK_DURATION_MS`].
    InvalidTrackDuration,
    /// Sample rate fell outside `[MIN_SAMPLE_RATE_HZ, MAX_SAMPLE_RATE_HZ]`.
    InvalidSampleRate,
    /// Cue start/end window was empty or exceeded `track_duration_ms`.
    InvalidSpan,
    /// Loop window fell outside `[start_ms, end_ms]` or had `loop_end <= loop_start`.
    InvalidLoopWindow,
    /// Crossfade exceeded [`MAX_CROSSFADE_MS`], the cue span, or half the loop span.
    CrossfadeCollision,
    /// Integer overflow computing frame counts.
    ArithmeticOverflow,
    /// Duplicate cue identifier inside a cue sequence.
    DuplicateCueId,
    /// Two cues overlapped when `allow_overlap == false`.
    CueOverlap,
}

/// Pure scalar predicate mirroring all timing, loop, and crossfade invariants
/// for bounded Kani and unbounded Verus verification.
#[must_use]
#[allow(clippy::too_many_arguments)]
pub const fn cue_timing_valid_raw(
    start_ms: u64,
    end_ms: u64,
    track_duration_ms: u64,
    loop_enabled: bool,
    loop_start_ms: u64,
    loop_end_ms: u64,
    crossfade_ms: u64,
    sample_rate_hz: u32,
) -> bool {
    if track_duration_ms == 0 || track_duration_ms > MAX_TRACK_DURATION_MS {
        return false;
    }
    if sample_rate_hz < MIN_SAMPLE_RATE_HZ || sample_rate_hz > MAX_SAMPLE_RATE_HZ {
        return false;
    }
    if end_ms <= start_ms || end_ms > track_duration_ms {
        return false;
    }
    let span = end_ms - start_ms;
    if crossfade_ms > MAX_CROSSFADE_MS || crossfade_ms >= span {
        return false;
    }
    if loop_enabled {
        if loop_start_ms < start_ms || loop_end_ms <= loop_start_ms || loop_end_ms > end_ms {
            return false;
        }
        let loop_span = loop_end_ms - loop_start_ms;
        if crossfade_ms > loop_span / 2 {
            return false;
        }
    }
    true
}

/// Validates a single [`CueSpec`] against its parent track duration.
pub fn validate_cue_timing(cue: &CueSpec, track_duration_ms: u64) -> Result<CueMetrics, CueError> {
    if cue.id == 0 || cue.track_id == 0 {
        return Err(CueError::ZeroIdentifier);
    }
    if track_duration_ms == 0 || track_duration_ms > MAX_TRACK_DURATION_MS {
        return Err(CueError::InvalidTrackDuration);
    }
    if cue.sample_rate_hz < MIN_SAMPLE_RATE_HZ || cue.sample_rate_hz > MAX_SAMPLE_RATE_HZ {
        return Err(CueError::InvalidSampleRate);
    }
    if cue.end_ms <= cue.start_ms || cue.end_ms > track_duration_ms {
        return Err(CueError::InvalidSpan);
    }
    let span_ms = cue.end_ms - cue.start_ms;
    if cue.crossfade_ms > MAX_CROSSFADE_MS || cue.crossfade_ms >= span_ms {
        return Err(CueError::CrossfadeCollision);
    }
    let loop_span_ms = match cue.loop_window {
        Some((ls, le)) => {
            if ls < cue.start_ms || le <= ls || le > cue.end_ms {
                return Err(CueError::InvalidLoopWindow);
            }
            let loop_span = le - ls;
            if cue.crossfade_ms > loop_span / 2 {
                return Err(CueError::CrossfadeCollision);
            }
            Some(loop_span)
        }
        None => None,
    };
    let approx_frames = span_ms
        .checked_mul(u64::from(cue.sample_rate_hz))
        .ok_or(CueError::ArithmeticOverflow)?
        / 1_000;

    debug_assert!(cue_timing_valid_raw(
        cue.start_ms,
        cue.end_ms,
        track_duration_ms,
        cue.loop_window.is_some(),
        cue.loop_window.map_or(0, |w| w.0),
        cue.loop_window.map_or(0, |w| w.1),
        cue.crossfade_ms,
        cue.sample_rate_hz,
    ));

    Ok(CueMetrics {
        span_ms,
        loop_span_ms,
        approx_frames,
    })
}

/// Validates a sequence of cues belonging to the same track, checking uniqueness
/// and (when `!allow_overlap`) pairwise non-overlap.
pub fn validate_cue_sequence(
    cues: &[CueSpec],
    track_duration_ms: u64,
    allow_overlap: bool,
) -> Result<(), CueError> {
    let mut ids = BTreeSet::new();
    let mut intervals: Vec<(u64, u64)> = Vec::with_capacity(cues.len());
    for cue in cues {
        validate_cue_timing(cue, track_duration_ms)?;
        if !ids.insert(cue.id) {
            return Err(CueError::DuplicateCueId);
        }
        intervals.push((cue.start_ms, cue.end_ms));
    }
    if !allow_overlap {
        intervals.sort_unstable();
        for pair in intervals.windows(2) {
            if pair[0].1 > pair[1].0 {
                return Err(CueError::CueOverlap);
            }
        }
    }
    Ok(())
}
