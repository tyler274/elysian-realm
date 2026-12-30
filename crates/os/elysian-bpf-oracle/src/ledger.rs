//! Differential verifier soundness ledger and lock-free [`AtomicSoundnessLedger`].

use alloc::format;
use alloc::string::String;

#[cfg(not(all(test, loom)))]
use core::sync::atomic::{AtomicU64, Ordering};
#[cfg(all(test, loom))]
use loom::sync::atomic::{AtomicU64, Ordering};

/// Maximum value representable in each 20-bit counter lane (`1_048_575`).
pub const MAX_LANE_COUNT: u64 = 0x000f_ffff;
/// Shift for the `false_rejects` 20-bit lane.
pub const FALSE_REJECT_SHIFT: u64 = 20;
/// Shift for the `inconclusive` 20-bit lane.
pub const INCONCLUSIVE_SHIFT: u64 = 40;
/// Absorbing bit permanently set on any `Reject -> Accept` unsound false-accept.
pub const UNSOUND_ACCEPT_BIT: u64 = 1u64 << 63;

/// Classification code for [`VerdictComparison::SoundMatch`].
pub const CMP_SOUND_MATCH: u8 = 0;
/// Classification code for [`VerdictComparison::UnsoundFalseAccept`].
pub const CMP_UNSOUND_FALSE_ACCEPT: u8 = 1;
/// Classification code for [`VerdictComparison::FalseReject`].
pub const CMP_FALSE_REJECT: u8 = 2;
/// Classification code for [`VerdictComparison::Inconclusive`].
pub const CMP_INCONCLUSIVE: u8 = 3;

/// Single verifier decision for a candidate program.
#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VerifierVerdict {
    /// Verifier accepted the program as safe.
    Accept = 0,
    /// Verifier rejected the program as unsafe.
    Reject = 1,
    /// Verifier timed out prior to finishing.
    Timeout = 2,
    /// Program uses features unsupported by the verifier.
    Unsupported = 3,
}

/// Differential classification comparing a reference verifier against a candidate.
#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VerdictComparison {
    /// Both verifiers agreed (`Accept/Accept` or `Reject/Reject`).
    SoundMatch = CMP_SOUND_MATCH,
    /// Reference rejected while candidate accepted (critical soundness defect).
    UnsoundFalseAccept = CMP_UNSOUND_FALSE_ACCEPT,
    /// Reference accepted while candidate rejected (compatibility divergence).
    FalseReject = CMP_FALSE_REJECT,
    /// At least one verifier timed out or returned unsupported.
    Inconclusive = CMP_INCONCLUSIVE,
}

/// Pure scalar classifier matching reference vs candidate verdict codes.
#[must_use]
pub const fn classify_verdict_code(ref_code: u8, cand_code: u8) -> u8 {
    match (ref_code, cand_code) {
        (0, 0) | (1, 1) => CMP_SOUND_MATCH,
        (1, 0) => CMP_UNSOUND_FALSE_ACCEPT,
        (0, 1) => CMP_FALSE_REJECT,
        _ => CMP_INCONCLUSIVE,
    }
}

/// Classifies a `(reference, candidate)` verifier verdict pair.
#[must_use]
pub const fn compare_verdicts(
    reference: VerifierVerdict,
    candidate: VerifierVerdict,
) -> VerdictComparison {
    match classify_verdict_code(reference as u8, candidate as u8) {
        CMP_SOUND_MATCH => VerdictComparison::SoundMatch,
        CMP_UNSOUND_FALSE_ACCEPT => VerdictComparison::UnsoundFalseAccept,
        CMP_FALSE_REJECT => VerdictComparison::FalseReject,
        _ => VerdictComparison::Inconclusive,
    }
}

/// Unpacked snapshot of [`AtomicSoundnessLedger`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SoundnessSnapshot {
    /// Count of agreeing `Accept/Accept` and `Reject/Reject` pairs.
    pub matches: u64,
    /// Count of `Accept/Reject` compatibility divergences.
    pub false_rejects: u64,
    /// Count of inconclusive (`Timeout`/`Unsupported`) comparisons.
    pub inconclusive: u64,
    /// Absorbing flag set if any `Reject/Accept` unsound accept was observed.
    pub unsound_accept_seen: bool,
}

impl SoundnessSnapshot {
    /// Returns `true` strictly when at least one match was recorded, zero
    /// unsound false-accepts occurred, zero false-rejects occurred, and zero
    /// inconclusive results occurred.
    #[must_use]
    pub const fn is_release_sound(&self) -> bool {
        !self.unsound_accept_seen
            && self.matches > 0
            && self.false_rejects == 0
            && self.inconclusive == 0
    }
}

/// Packs ledger lanes and the absorbing `unsound` bit into one `u64`.
#[must_use]
pub const fn pack_ledger(
    matches: u64,
    false_rejects: u64,
    inconclusive: u64,
    unsound: bool,
) -> u64 {
    let flag = if unsound { UNSOUND_ACCEPT_BIT } else { 0 };
    flag | (matches & MAX_LANE_COUNT)
        | ((false_rejects & MAX_LANE_COUNT) << FALSE_REJECT_SHIFT)
        | ((inconclusive & MAX_LANE_COUNT) << INCONCLUSIVE_SHIFT)
}

/// Unpacks one `u64` ledger word into a [`SoundnessSnapshot`].
#[must_use]
pub const fn unpack_ledger(raw: u64) -> SoundnessSnapshot {
    SoundnessSnapshot {
        matches: raw & MAX_LANE_COUNT,
        false_rejects: (raw >> FALSE_REJECT_SHIFT) & MAX_LANE_COUNT,
        inconclusive: (raw >> INCONCLUSIVE_SHIFT) & MAX_LANE_COUNT,
        unsound_accept_seen: (raw & UNSOUND_ACCEPT_BIT) != 0,
    }
}

/// Lock-free single-word differential soundness ledger with an absorbing
/// `UNSOUND_ACCEPT_BIT` latch (never clears once set).
pub struct AtomicSoundnessLedger {
    word: AtomicU64,
}

impl Default for AtomicSoundnessLedger {
    fn default() -> Self {
        Self::new()
    }
}

impl AtomicSoundnessLedger {
    /// Creates an empty ledger word.
    #[cfg(not(all(test, loom)))]
    #[must_use]
    pub const fn new() -> Self {
        Self {
            word: AtomicU64::new(0),
        }
    }

    /// Creates an empty ledger word under Loom.
    #[cfg(all(test, loom))]
    #[must_use]
    pub fn new() -> Self {
        Self {
            word: AtomicU64::new(0),
        }
    }

    /// Reads the current snapshot with `Acquire` ordering.
    #[must_use]
    pub fn snapshot(&self) -> SoundnessSnapshot {
        unpack_ledger(self.word.load(Ordering::Acquire))
    }

    /// Atomically records one differential verdict comparison using a
    /// saturating `AcqRel`/`Acquire` CAS loop.
    #[must_use]
    pub fn record(
        &self,
        reference: VerifierVerdict,
        candidate: VerifierVerdict,
    ) -> VerdictComparison {
        let cmp = compare_verdicts(reference, candidate);
        let mut cur = self.word.load(Ordering::Acquire);
        loop {
            let mut snap = unpack_ledger(cur);
            match cmp {
                VerdictComparison::SoundMatch => {
                    snap.matches = snap.matches.saturating_add(1).min(MAX_LANE_COUNT);
                }
                VerdictComparison::UnsoundFalseAccept => {
                    snap.unsound_accept_seen = true;
                }
                VerdictComparison::FalseReject => {
                    snap.false_rejects = snap.false_rejects.saturating_add(1).min(MAX_LANE_COUNT);
                }
                VerdictComparison::Inconclusive => {
                    snap.inconclusive = snap.inconclusive.saturating_add(1).min(MAX_LANE_COUNT);
                }
            }
            let next = pack_ledger(
                snap.matches,
                snap.false_rejects,
                snap.inconclusive,
                snap.unsound_accept_seen,
            );
            match self
                .word
                .compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Acquire)
            {
                Ok(_) => return cmp,
                Err(actual) => cur = actual,
            }
        }
    }
}

/// Renders a deterministic single-line JSON summary of `snap`.
#[must_use]
pub fn render_ledger_json(snap: &SoundnessSnapshot) -> String {
    format!(
        "{{\"matches\":{},\"false_rejects\":{},\"inconclusive\":{},\"unsound_accept_seen\":{},\"release_sound\":{}}}",
        snap.matches,
        snap.false_rejects,
        snap.inconclusive,
        snap.unsound_accept_seen,
        snap.is_release_sound(),
    )
}
