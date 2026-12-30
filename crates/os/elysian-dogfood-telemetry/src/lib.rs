//! Pure-safe secret- and PII-redacting telemetry log and lock-free counters
//! for Shadow Dogfood dual-protocol runs (`DAB-1484`, `M29.4`).

#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod event;
pub mod redact;

#[cfg(kani)]
mod kani_proofs;

#[cfg(all(test, loom))]
mod loom_tests;

pub use event::{
    AtomicDogfoodCounters, DogfoodCounterSnapshot, DogfoodSummary, DogfoodTelemetryLog,
    MAX_TELEMETRY_EVENTS, ProtocolKind, TelemetryEvent, outbound_write_allowed,
};
pub use redact::{
    MAX_TELEMETRY_TEXT_BYTES, RedactedText, SECRET_PREFIXES, contains_secret_prefix,
    strip_secrets_and_pii, telemetry_text_len_ok,
};
