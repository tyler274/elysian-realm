//! Pure-Rust Git server contracts, Smart HTTP (`axum`) and ED25519 SSH
//! (`russh`) transports, fail-closed pre-receive verification (`gitoxide` +
//! `ssh-key`), and ZFS snapshot-on-push hooks (`DAB-1014`, `DAB-1012`).

#![forbid(unsafe_code)]

pub mod policy;
pub mod pre_receive;
pub mod snapshot;

#[cfg(feature = "transport-http")]
pub mod smart_http;

#[cfg(feature = "transport-ssh")]
pub mod ssh_contract;

#[cfg(kani)]
mod kani_proofs;

#[cfg(all(test, loom))]
mod loom_tests;
