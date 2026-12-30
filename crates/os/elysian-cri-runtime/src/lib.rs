//! Pure-safe Kubernetes CRI v1 runtime FSM, BuildKit DAG and OCI manifest
//! validator, rootless netns port-forward policy, and lock-free epoch-tagged
//! [`fsm::AtomicSandboxLatch`] (`DAB-601`).

#![no_std]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

extern crate alloc;

pub mod buildkit;
pub mod fsm;
pub mod net_policy;

#[cfg(kani)]
mod kani_proofs;

#[cfg(all(test, loom))]
mod loom_tests;

/// Unified fail-closed error returned by `elysian-cri-runtime`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CriError {
    /// Invalid PodSandbox or Container lifecycle state transition.
    InvalidTransition {
        /// Current state tag.
        from: u8,
        /// Target state tag.
        to: u8,
    },
    /// Monotonic 61-bit sandbox latch epoch would overflow.
    EpochOverflow,
    /// OCI archive/layer path violated zip-slip, `.zfs`, or canonical path rules.
    InvalidOciPath,
    /// OCI digest did not match strict `sha256:<64 lowercase hex>`.
    InvalidOciDigest,
    /// OCI manifest was empty, exceeded capacity, or contained duplicate layers.
    InvalidManifest,
    /// BuildKit DAG exceeded bounds, referenced an invalid node, or contained a cycle.
    InvalidDag,
    /// Rootless network policy violated isolation, privilege, or SSRF rules.
    NetPolicyDenied,
}
