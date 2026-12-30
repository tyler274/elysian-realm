//! Pure-safe `#![no_std]` (`+ alloc`) scoped host-to-VM ZFS `agents/`
//! delegation policy (`DAB-1488`, `M30.2`, `DAB-1213`).
//!
//! Enforces allowlisted `agents/elysian/{cache,src,ci,forge,vms}` datasets,
//! read-only base CAS vs read-write CoW clones, `virtiofs` and `NFSv4.2`
//! transport rules, and a fail-closed denylist blocking `rpool`, `/boot`,
//! `/efi`, `/etc/nixos`, `/var/lib/sbctl`, `.zfs/..`, and encryption keys.

#![cfg_attr(not(any(test, loom)), no_std)]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

extern crate alloc;

pub mod policy;
pub mod session;

#[cfg(kani)]
mod kani_proofs;

#[cfg(all(test, loom))]
mod loom_tests;

pub use policy::{
    AccessMode, DatasetScope, DelegateError, MAX_VIRTIOFS_TAG_LEN, TransportKind,
    validate_dataset_name, validate_host_path, validate_transport,
};
pub use session::{
    AtomicSessionGate, MAX_CONCURRENT_SESSIONS, MAX_SESSION_EPOCH, MAX_SESSION_NAME_LEN,
    SessionPhase, validate_session_name,
};
