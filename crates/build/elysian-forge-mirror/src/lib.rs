//! Clean-room, pure-safe multi-forge mirroring daemon library built on
//! [`elysian_forge_schema`] (`DAB-1017`, `DAB-1012`).
//!
//! Provides REST/GraphQL adapters for GitHub, GitLab, Gitea/Codeberg, and
//! AtomCode/GitCode, fail-closed outbound secret and private-snapshot
//! redaction, ETag/watermark deduplication with bounded exponential backoff,
//! and strict [`elysian_forge_schema::untrusted::UntrustedText`] isolation for
//! all inbound payloads.

#![forbid(unsafe_code)]

pub mod adapter;
pub mod engine;
pub mod redact;
pub mod shadow;
pub mod transport;

#[cfg(kani)]
mod kani_proofs;

#[cfg(all(test, loom))]
mod loom_tests;
