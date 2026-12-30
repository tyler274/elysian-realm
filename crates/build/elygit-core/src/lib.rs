// SPDX-FileCopyrightText: Copyright 2026 Tyler Port
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Pure-Rust zero-C `#![no_std]` Git core engine (`M17.1`, `DAB-1050`, `DAB-1049`).
//!
//! Zero external runtime dependencies; `loom` is dev-only under `cfg(loom)`.
//!
//! - [`object`]: SHA-1 (20B) / SHA-256 (32B) [`object::ObjectId`] and overflow-free
//!   object header parsing (`blob`, `tree`, `commit`, `tag`).
//! - [`fsck`]: Strict Git `fsck` tree-entry and path-traversal validator.
//! - [`refs`]: Atomic `.lock` + ref-update transaction engine and lock-free
//!   [`refs::RefTransactionFence`].
//! - [`pack_index`]: Packfile delta-chain acyclicity/depth validator and Git Index
//!   (v2/v3/v4) sorted-path and conflict-stage (`0..=3`) validator.

#![cfg_attr(not(any(test, loom)), no_std)]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

extern crate alloc;

pub mod fsck;
pub mod object;
pub mod pack_index;
pub mod refs;

/// Errors returned by `elygit-core` validators and transaction engines.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GitError {
    /// Invalid or truncated object header, type, or size.
    InvalidObjectHeader,
    /// Object payload length does not match the parsed header size.
    ObjectSizeMismatch,
    /// Invalid hexadecimal object ID or wrong digest length.
    InvalidObjectId,
    /// Integer overflow during size or offset calculation.
    Overflow,
    /// Tree entry name or repository path failed strict `fsck` validation.
    InvalidPath,
    /// Tree entry mode is not a recognized Git octal mode.
    InvalidMode,
    /// Tree entries are unsorted or contain duplicate names.
    UnsortedOrDuplicateTree,
    /// Reference name violates `git-check-ref-format` rules.
    InvalidRefName,
    /// Reference lock is already held by another transaction.
    RefLocked,
    /// Duplicate reference name within a single transaction.
    DuplicateRefUpdate,
    /// Reference compare-and-swap precondition failed.
    RefCasMismatch,
    /// Reference transaction fence is currently busy.
    TransactionBusy,
    /// Packfile delta base index is out of bounds.
    MissingDeltaBase,
    /// Packfile delta chain contains a cycle.
    DeltaCycle,
    /// Packfile delta chain exceeds maximum allowed depth.
    DeltaDepthExceeded,
    /// Packfile delta expanded size exceeds configured bound.
    DeltaSizeExceeded,
    /// Git index header magic or version (must be 2, 3, or 4) is invalid.
    InvalidIndexHeader,
    /// Git index conflict stage is outside `0..=3`.
    InvalidIndexStage,
    /// Git index entries are unsorted or contain duplicate `(path, stage)` pairs.
    UnsortedOrDuplicateIndex,
    /// Git index mixes stage `0` with conflict stages `1..=3` for the same path.
    ConflictingIndexStages,
}
