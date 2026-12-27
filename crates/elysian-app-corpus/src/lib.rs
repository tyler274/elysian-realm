// SPDX-FileCopyrightText: Copyright 2026 Tyler Port
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Clean-room `#![no_std]` + `alloc`, `#![forbid(unsafe_code)]` external
//! cross-OS release binary corpus manifest validator, sandbox policy, and
//! UX/performance scorecard aggregator (`DAB-1843`).

#![cfg_attr(not(any(test, loom)), no_std)]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

extern crate alloc;

pub mod latch;
pub mod manifest;
pub mod scorecard;

#[cfg(kani)]
mod kani_proofs;
#[cfg(all(test, loom))]
mod loom_tests;

/// Unified error type returned by fail-closed corpus validation checks.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CorpusError {
    /// Manifest schema version does not match `APP_CORPUS_SCHEMA_VERSION`.
    UnsupportedSchemaVersion,
    /// App identifier is empty, oversize, or contains disallowed characters.
    InvalidAppId,
    /// SHA-256 digest is not exactly 64 lowercase ASCII hexadecimal characters.
    InvalidSha256,
    /// Entry license class is disallowed for in-tree or unapproved storage.
    LicenseRejected,
    /// Sandbox path escapes `/agents/elysian/host/cache/app-corpus/` or is malformed.
    UnsafeSandboxPath,
    /// Symlink paths are forbidden inside the external corpus cache.
    SymlinkForbidden,
    /// External corpus runner must stay network-off and read-only.
    SandboxPolicyViolation,
    /// Resource limits are zero or exceed maximum corpus caps.
    InvalidResourceCap,
    /// Corpus manifest exceeds `MAX_CORPUS_APPS`.
    ManifestTooLarge,
    /// Scorecard ordering or basis-point field is invalid (e.g. `p99_9 < p99` or `> 10000`).
    InvalidScorecard,
    /// Candidate scorecard regressed relative to the pinned baseline.
    ScorecardRegression,
}
