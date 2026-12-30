//! Pure-safe `#![no_std]` (`+ alloc`) stdio/vsock/UDS MCP bridge for Host
//! Antigravity and Cyrene CI runners targeting the L1 Elysian sub-host
//! (`DAB-1477`, `M28.3`).
//!
//! Composes directly with [`elysian_nested_virt_oracle`] for nested
//! virtualization capability negotiation and MMIO poison rejection.

#![cfg_attr(not(any(test, loom)), no_std)]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

extern crate alloc;

pub mod auth;
pub mod capability;
pub mod protocol;
pub mod transport;

#[cfg(kani)]
mod kani_proofs;

#[cfg(all(test, loom))]
mod loom_tests;

pub use auth::{
    AuthSession, BridgeKillSwitch, KILL_BIT, MAX_CONCURRENT_SESSIONS, MAX_TOKEN_LEN, MIN_TOKEN_LEN,
    ct_eq_bytes,
};
pub use capability::{
    ALLOWED_CAP_MASK, BridgePrincipal, CAP_BUILD_EXEC, CAP_CONSOLE_READ, CAP_FAULT_INJECT,
    CAP_FILE_READ, CAP_FILE_WRITE, CAP_HOST_STORAGE_MUTATE, CAP_QMP_QUERY, CAP_SNAPSHOT_MANAGE,
    CAP_STATUS_READ, CAP_VM_LIFECYCLE, MAX_PATH_LEN, ROLE_MASK_CI_RUNNER,
    ROLE_MASK_HOST_ANTIGRAVITY, ROLE_MASK_SUBHOST_AGENT, authorize_tool_call, validate_guest_path,
};
pub use protocol::{BridgeError, McpErrorCode, McpRequest, McpResponse, McpTool, SubhostBridge};
pub use transport::{
    ALLOWED_UDS_PREFIX, MAX_FRAME_BYTES, MAX_UDS_PATH_LEN, TransportKind, VSOCK_CID_ANY,
    VSOCK_CID_HOST, VSOCK_CID_HYPERVISOR, VSOCK_CID_LOCAL, VSOCK_MIN_GUEST_CID, VSOCK_PORT_MAX,
    VSOCK_PORT_MIN, decode_frame, encode_frame, validate_transport,
};
