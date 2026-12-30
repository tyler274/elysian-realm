// SPDX-FileCopyrightText: Copyright 2026 Tyler Port
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Pure-Rust, zero-C Git Smart HTTP/2 (`rustls` contract) and SSH (`russh`
//! contract) transport and Wire Protocol v2 crate (`M17.4`, `DAB-1053`,
//! `DAB-1049`).
//!
//! Enforces `#![forbid(unsafe_code)]`, `#![warn(missing_docs)]`, and zero
//! external runtime dependencies (`scripts/check-zero-c-deps.py`:
//! `violations=0`).

#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod pktline;
pub mod proto_v2;
pub mod session;
pub mod url;

use elygit_core::GitError;
use elygit_merge::MergeError;

/// Error type returned by `elygit-transport` codecs, validators, and sessions.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TransportError {
    /// Core invariant violation from [`elygit_core`].
    Core(GitError),
    /// Merge/pkt-line error from [`elygit_merge`].
    Merge(MergeError),
    /// Malformed pkt-line or sideband-64k framing.
    PktLine(String),
    /// Wire Protocol v2 capability or command error.
    Protocol(String),
    /// Unsafe or malformed remote URL / repository slug / SSH command.
    InvalidUrl(String),
    /// TLS policy or certificate verification failure (`rustls` contract).
    TlsRejected(String),
    /// SSH host key algorithm or pinned fingerprint failure (`russh` contract).
    HostKeyRejected(String),
    /// Invalid transport session state transition.
    InvalidState,
    /// Concurrent transport mutation blocked by [`session::TransportFence`].
    Busy,
    /// Outbound write rejected because `shadow_mode` is enabled.
    ShadowWriteBlocked,
}

impl From<GitError> for TransportError {
    fn from(value: GitError) -> Self {
        Self::Core(value)
    }
}

impl From<MergeError> for TransportError {
    fn from(value: MergeError) -> Self {
        Self::Merge(value)
    }
}
