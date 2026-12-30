//! Pure-safe integration contract oracle for `calibre-voicebox`,
//! `elysian-studio`, and `DabneyMoeWebsite` (`DAB-1284`, `DAB-1033`, `DAB-1025`).

#![no_std]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

extern crate alloc;

pub mod studio;
pub mod voicebox;
pub mod website;

#[cfg(kani)]
mod kani_proofs;

/// Unified fail-closed error returned by `elysian-companion-oracle`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CompanionError {
    /// Whispersync cues were empty, inverted, overlapping, or out of duration bounds.
    InvalidCueTimeline,
    /// Stem mixer exceeded `MAX_STEMS`, bad sample rate, or out-of-range gain.
    InvalidStemMixer,
    /// M4B chapter sequence was empty, non-monotonic, or past container duration.
    InvalidM4bChapters,
    /// Studio project schema version or slug failed allowlist validation.
    InvalidStudioProject,
    /// Studio GPU backend policy exposed unsafe host sockets or invalid FPS.
    InvalidStudioBackend,
    /// Static website CSP policy weakened isolation (`unsafe-inline`/`unsafe-eval`/`*`).
    InvalidCsp,
    /// Subresource Integrity attribute missed valid `sha256-`/`sha384-` digest format.
    InvalidSri,
    /// Static bundle contained a forbidden secret marker.
    SecretDetected,
    /// Proof telemetry feed reported errors, escapes, assumptions, or leaks.
    InvalidProofTelemetry,
}
