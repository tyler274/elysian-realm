//! Pure-safe `#![no_std]` (`+ alloc`) L1 sub-host dogfood harness
//! (`DAB-1478`, `M28.4`), composing with `elysian-nested-virt-oracle`.
//!
//! Enforces:
//! - [`policy`]: strict `/agents/elysian/{host,vms}` storage placement,
//!   forbidden host/secret path rejection, and `L1`/`L2` DMA/capability checks.
//! - [`components`]: Antigravity CLI/IDE, Zed ACP, local swarm, `cargo`,
//!   `verus`, and `kani` readiness summarization with honest blocked states.
//! - [`session`]: lock-free single-word epoch-tagged dogfood session FSM.

#![cfg_attr(not(any(test, loom)), no_std)]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

extern crate alloc;

pub mod components;
pub mod policy;
pub mod session;

#[cfg(kani)]
mod kani_proofs;

#[cfg(all(test, loom))]
mod loom_tests;

pub use components::{
    ComponentProbe, ComponentStatus, DogfoodComponent, DogfoodReport, summarize_report,
};
pub use policy::{
    AGENTS_CACHE_PREFIX, AGENTS_HOST_PREFIX, AGENTS_TMP_PREFIX, AGENTS_VMS_PREFIX,
    AGENTS_WORK_PREFIX, DogfoodEnvConfig, MAX_PATH_LEN, validate_dogfood_env,
    validate_storage_path,
};
pub use session::{AtomicDogfoodSession, DogfoodPhase, MAX_SESSION_EPOCH};

/// Fail-closed error returned by `elysian-dogfood-harness`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DogfoodError {
    /// Input path or probe slice is empty.
    EmptyInput,
    /// Path exceeds [`MAX_PATH_LEN`].
    PathTooLong,
    /// Path contains control bytes, whitespace, backslashes, or shell metacharacters.
    InvalidPathChars,
    /// Path contains `.` or `..` traversal or empty segments.
    PathTraversal,
    /// Path falls outside the required `/agents/elysian/...` prefix boundary.
    OutsideAllowedPrefix,
    /// Path targets a forbidden host root (`/tmp`, `/rpool`, `/etc/nixos`, `/boot`, `/efi`, `/var/lib/sbctl`, `/dev/sdd`).
    ForbiddenHostPath,
    /// Path references an ambient credential or key material.
    SecretPathForbidden,
    /// Nested virtualization capability or DMA isolation check failed.
    NestedIsolationViolation,
    /// Session FSM transition rejected (invalid phase or exhausted epoch).
    InvalidTransition,
}
