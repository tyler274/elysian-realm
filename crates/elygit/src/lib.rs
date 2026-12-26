// SPDX-FileCopyrightText: Copyright 2026 Tyler Port
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Pure-Rust, zero-C drop-in Git CLI (`M17.2`, `DAB-1051`, `DAB-1049`) built on
//! [`elygit_core`].
//!
//! Enforces `#![forbid(unsafe_code)]`, `#![warn(missing_docs)]`, and zero
//! C / `*-sys` / `cc` runtime dependencies (`scripts/check-zero-c-deps.py`).
//!
//! - [`zlib`]: Pure-Rust RFC 1950 zlib + RFC 1951 DEFLATE codec (stored, fixed,
//!   and dynamic Huffman) with Adler-32 and output-size enforcement.
//! - [`signing`]: DCO 1.1 `Signed-off-by` management and pure-Rust OpenSSH
//!   ED25519 commit signing/verification (`ssh-key`).
//! - [`repo`]: Loose object store, tree/commit codecs, atomic `.lock` ref
//!   transactions, Git Index v2 read/write, config INI store, and lock-free
//!   [`repo::IndexLockFence`].
//! - [`cli`]: Drop-in Git CLI parser, subcommand dispatcher, and exit-code
//!   mapping (`0`, `1`, `128`, `129`).

#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod cli;
pub mod porcelain;
pub mod repo;
pub mod shadow;
pub mod signing;
pub mod zlib;

use core::fmt;
use elygit_core::GitError;

/// Exit code for successful command completion.
pub const EXIT_OK: i32 = 0;
/// Exit code for non-fatal command failure or verification rejection.
pub const EXIT_FAILURE: i32 = 1;
/// Exit code for fatal repository, object, or I/O errors.
pub const EXIT_FATAL: i32 = 128;
/// Exit code for invalid CLI syntax or unknown flags.
pub const EXIT_USAGE: i32 = 129;

/// Error type returned by `elygit` storage, codec, signing, and CLI operations.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CliError {
    /// Wrapper around an invariant failure from [`elygit_core`].
    Core(GitError),
    /// Invalid CLI arguments or missing required option.
    Usage(String),
    /// Repository root or `.git` directory could not be found.
    NotARepository,
    /// Object ID or revision could not be resolved.
    NotFound(String),
    /// Corrupted zlib stream, bad checksum, or size bound exceeded.
    Zlib(String),
    /// Malformed tree, commit, index, or config data.
    Format(String),
    /// Signature creation or verification failed.
    Signing(String),
    /// Command returned a non-fatal failure (exit code `1`).
    CheckFailed(String),
    /// Outbound write rejected because `shadow_mode` is enabled.
    ShadowWriteBlocked(String),
    /// Filesystem or standard stream I/O failure.
    Io(String),
}

impl CliError {
    /// Maps this error to its Git-compatible process exit code.
    #[must_use]
    pub const fn exit_code(&self) -> i32 {
        match self {
            Self::Usage(_) => EXIT_USAGE,
            Self::CheckFailed(_) => EXIT_FAILURE,
            Self::Core(_)
            | Self::NotARepository
            | Self::NotFound(_)
            | Self::Zlib(_)
            | Self::Format(_)
            | Self::Signing(_)
            | Self::ShadowWriteBlocked(_)
            | Self::Io(_) => EXIT_FATAL,
        }
    }
}

impl From<GitError> for CliError {
    fn from(value: GitError) -> Self {
        Self::Core(value)
    }
}

impl From<std::io::Error> for CliError {
    fn from(value: std::io::Error) -> Self {
        Self::Io(value.to_string())
    }
}

impl fmt::Display for CliError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Core(err) => write!(f, "fatal: core invariant error: {err:?}"),
            Self::Usage(msg) => write!(f, "usage: {msg}"),
            Self::NotARepository => write!(f, "fatal: not a git repository"),
            Self::NotFound(msg) => write!(f, "fatal: {msg}"),
            Self::Zlib(msg) => write!(f, "fatal: zlib error: {msg}"),
            Self::Format(msg) => write!(f, "fatal: {msg}"),
            Self::Signing(msg) => write!(f, "error: signing failed: {msg}"),
            Self::CheckFailed(msg) => write!(f, "{msg}"),
            Self::ShadowWriteBlocked(msg) => write!(f, "fatal: shadow mode write blocked: {msg}"),
            Self::Io(msg) => write!(f, "fatal: io error: {msg}"),
        }
    }
}
