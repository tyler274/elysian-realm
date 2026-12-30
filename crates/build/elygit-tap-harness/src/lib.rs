// SPDX-FileCopyrightText: Copyright 2026 Tyler Port
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Strict zero-C TAP 13/14 parser, upstream Git `t/*.sh` conformance catalog
//! and monotonic ratchet, differential runner, and fail-closed ElyOS
//! self-hosting cutover readiness gate (`M17.5`, `DAB-1054`, `DAB-1049`).
//!
//! Zero external runtime dependencies; `loom` is dev-only under `cfg(loom)`.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod catalog;
pub mod cutover;
pub mod runner;
pub mod tap;

use core::fmt;

/// Errors returned by `elygit-tap-harness` parsers, ratchets, and runners.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum HarnessError {
    /// Input violated TAP 13/14 syntax or structural rules.
    InvalidTap(String),
    /// Declared TAP plan bounds conflicted with emitted test points.
    PlanMismatch(String),
    /// Ratchet snapshot had invalid counts or schema fields.
    InvalidRatchet(String),
    /// Observed test results regressed against the monotonic ratchet baseline.
    RatchetRegression(String),
    /// Self-hosting cutover gate refused readiness with one or more blockers.
    CutoverBlocked(Vec<cutover::CutoverBlocker>),
    /// Host filesystem or temp-directory operation failed.
    IoError(String),
    /// Spawning or running an external Git command failed.
    CommandFailed(String),
}

impl fmt::Display for HarnessError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidTap(msg) => write!(f, "invalid TAP stream: {msg}"),
            Self::PlanMismatch(msg) => write!(f, "TAP plan mismatch: {msg}"),
            Self::InvalidRatchet(msg) => write!(f, "invalid ratchet: {msg}"),
            Self::RatchetRegression(msg) => write!(f, "ratchet regression: {msg}"),
            Self::CutoverBlocked(blockers) => {
                write!(f, "cutover blocked ({} blocker(s))", blockers.len())
            }
            Self::IoError(msg) => write!(f, "I/O error: {msg}"),
            Self::CommandFailed(msg) => write!(f, "command failed: {msg}"),
        }
    }
}

impl std::error::Error for HarnessError {}
