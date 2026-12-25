// SPDX-FileCopyrightText: Copyright 2026 Tyler Port
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Pure-Rust, zero-C 3-way ORT merge, rebase, cherry-pick, revert, bisect,
//! patch, blame, notes, bundle, submodule, and Git LFS `filter-process` engine
//! (`M17.3`, `DAB-1052`, `DAB-1049`).
//!
//! Zero external runtime dependencies; `loom` is dev-only under `cfg(loom)`.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod extras;
pub mod ort;
pub mod patch;
pub mod sequencer;

use elygit_core::GitError;

/// Error type returned by `elygit-merge` engines and validators.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum MergeError {
    /// Core invariant violation from [`elygit_core`].
    Core(GitError),
    /// Invalid state transition in merge/rebase/cherry-pick/bisect sequencer.
    InvalidState,
    /// Concurrent sequencer mutation blocked by [`sequencer::SequencerFence`].
    SequencerBusy,
    /// Interactive rebase todo entry or argument was malformed.
    InvalidTodoLine(String),
    /// Bisect received contradictory good/bad marks or had no suspects left.
    InvalidBisect(String),
    /// Unified diff or mbox patch failed to parse or context did not match.
    PatchError(String),
    /// Git bundle header or version was invalid.
    InvalidBundle(String),
    /// `.gitmodules` entry failed path or URL safety validation.
    InvalidSubmodule(String),
    /// Git LFS pointer or `filter-process` pkt-line framing was invalid.
    InvalidLfs(String),
}

impl From<GitError> for MergeError {
    fn from(value: GitError) -> Self {
        Self::Core(value)
    }
}
