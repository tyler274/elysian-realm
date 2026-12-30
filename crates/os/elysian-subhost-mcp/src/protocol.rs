//! MCP JSON-RPC 2.0 dispatch for the L1 Elysian sub-host bridge, composing
//! with [`elysian_nested_virt_oracle`] for capability negotiation and MMIO
//! poison rejection (`DAB-1477`).

use alloc::string::String;
use elysian_nested_virt_oracle::{
    MAX_NESTED_DEPTH, NestedCaps, OracleError, check_nested_mmio_read_u64, negotiate_l2_caps,
};

use crate::auth::{AuthSession, BridgeKillSwitch};
use crate::capability::{
    BridgePrincipal, CAP_BUILD_EXEC, CAP_CONSOLE_READ, CAP_FAULT_INJECT, CAP_FILE_READ,
    CAP_FILE_WRITE, CAP_QMP_QUERY, CAP_SNAPSHOT_MANAGE, CAP_STATUS_READ, CAP_VM_LIFECYCLE,
    authorize_tool_call, validate_guest_path,
};
use crate::transport::{TransportKind, validate_transport};

/// Fail-closed error returned by bridge validation and dispatch operations.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BridgeError {
    /// Caller lacks valid authentication credentials.
    Unauthorized,
    /// Caller principal or granted capability bitmask is insufficient or forbidden.
    ForbiddenCapability,
    /// Requested path points outside allowed workspace directories or contains traversal.
    ForbiddenPath,
    /// Requested path is empty, oversized, or contains invalid bytes.
    InvalidPath,
    /// Transport type, vsock CID/port, or UDS path failed validation.
    InvalidTransport,
    /// Serialized frame exceeded `MAX_FRAME_BYTES` or was zero-length.
    FrameTooLarge,
    /// Frame buffer ended before the declared payload length arrived.
    TruncatedFrame,
    /// Supplied bearer token violated `MIN_TOKEN_LEN..=MAX_TOKEN_LEN`.
    InvalidToken,
    /// Nonce was zero, `u64::MAX`, replayed, or regressed below `last_nonce`.
    ReplayRejected,
    /// Absorbing bridge kill-switch has been permanently tripped.
    KillSwitchTripped,
    /// Concurrent active sessions reached `MAX_CONCURRENT_SESSIONS`.
    SessionLimitExceeded,
    /// Nested virtualization oracle rejected the capability vector or MMIO sample.
    OracleRejected(OracleError),
}

/// JSON-RPC 2.0 / MCP bridge error codes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(i32)]
pub enum McpErrorCode {
    /// Authentication failed or principal was anonymous.
    Unauthorized = -32001,
    /// Capability ceiling, forbidden bit, or forbidden host path violation.
    Forbidden = -32002,
    /// Replayed, zero, or poisoned nonce.
    Replay = -32003,
    /// Absorbing kill-switch tripped.
    KillSwitch = -32004,
    /// Invalid transport, frame, path, or oracle parameter.
    InvalidParams = -32602,
    /// Session capacity exhausted.
    SessionLimit = -32005,
}

impl From<BridgeError> for McpErrorCode {
    fn from(err: BridgeError) -> Self {
        match err {
            BridgeError::Unauthorized | BridgeError::InvalidToken => Self::Unauthorized,
            BridgeError::ForbiddenCapability | BridgeError::ForbiddenPath => Self::Forbidden,
            BridgeError::ReplayRejected => Self::Replay,
            BridgeError::KillSwitchTripped => Self::KillSwitch,
            BridgeError::SessionLimitExceeded => Self::SessionLimit,
            BridgeError::InvalidPath
            | BridgeError::InvalidTransport
            | BridgeError::FrameTooLarge
            | BridgeError::TruncatedFrame
            | BridgeError::OracleRejected(_) => Self::InvalidParams,
        }
    }
}

/// Supported MCP tool operations across the host-to-L1 bridge.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum McpTool {
    /// Read L1 sub-host status and health summary.
    SubhostStatus,
    /// Tail serial/UART console output.
    ConsoleTail,
    /// Run a read-only QMP query against the L1 QEMU process.
    QmpQuery,
    /// Negotiate effective L2 nested virtualization caps via the oracle.
    NestedCapsQuery,
    /// Create a ZFS CoW snapshot under `agents/elysian/vms`.
    SnapshotCreate,
    /// Roll back a ZFS CoW snapshot under `agents/elysian/vms`.
    SnapshotRollback,
    /// Read a file inside the allowed workspace.
    WorkspaceRead,
    /// Write a file inside the allowed workspace.
    WorkspaceWrite,
    /// Run a build, test, or formal verification command inside L1.
    RunCargoCheck,
    /// Start, stop, or reset the L1 sub-host VM.
    SubhostLifecycle,
    /// Inject a controlled fault into the lab VM.
    FaultInject,
}

impl McpTool {
    /// Returns the single capability bit required to invoke this tool.
    #[must_use]
    pub const fn required_cap(self) -> u64 {
        match self {
            Self::SubhostStatus | Self::NestedCapsQuery => CAP_STATUS_READ,
            Self::ConsoleTail => CAP_CONSOLE_READ,
            Self::QmpQuery => CAP_QMP_QUERY,
            Self::SnapshotCreate | Self::SnapshotRollback => CAP_SNAPSHOT_MANAGE,
            Self::WorkspaceRead => CAP_FILE_READ,
            Self::WorkspaceWrite => CAP_FILE_WRITE,
            Self::RunCargoCheck => CAP_BUILD_EXEC,
            Self::SubhostLifecycle => CAP_VM_LIFECYCLE,
            Self::FaultInject => CAP_FAULT_INJECT,
        }
    }

    /// Returns `true` when this tool requires a validated path parameter.
    #[must_use]
    pub const fn requires_path(self) -> bool {
        matches!(self, Self::WorkspaceRead | Self::WorkspaceWrite)
    }

    /// Returns the canonical MCP tool name.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::SubhostStatus => "subhost.status",
            Self::ConsoleTail => "subhost.console_tail",
            Self::QmpQuery => "subhost.qmp_query",
            Self::NestedCapsQuery => "subhost.nested_caps",
            Self::SnapshotCreate => "subhost.snapshot_create",
            Self::SnapshotRollback => "subhost.snapshot_rollback",
            Self::WorkspaceRead => "subhost.workspace_read",
            Self::WorkspaceWrite => "subhost.workspace_write",
            Self::RunCargoCheck => "subhost.run_cargo_check",
            Self::SubhostLifecycle => "subhost.lifecycle",
            Self::FaultInject => "subhost.fault_inject",
        }
    }
}

/// Incoming MCP bridge tool invocation request.
#[derive(Debug, Clone)]
pub struct McpRequest {
    /// JSON-RPC request correlation identifier.
    pub id: u64,
    /// Caller principal role.
    pub principal: BridgePrincipal,
    /// Capability bitmask claimed by the caller token.
    pub granted_caps: u64,
    /// Bearer token bytes verified in constant time.
    pub token: alloc::vec::Vec<u8>,
    /// Strict monotonic request nonce.
    pub nonce: u64,
    /// Transport over which the request arrived.
    pub transport: TransportKind,
    /// Unix domain socket path when `transport == TransportKind::UnixSocket`.
    pub uds_path: Option<String>,
    /// Requested MCP tool.
    pub tool: McpTool,
    /// Optional workspace path argument (required for read/write tools).
    pub path: Option<String>,
    /// Optional sampled MMIO word from the L1/L2 nested bus (checked for poison).
    pub mmio_sample: Option<u64>,
}

/// Outgoing MCP bridge response.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum McpResponse {
    /// Successful tool execution with concise result summary and optional caps.
    Ok {
        /// Matching JSON-RPC request id.
        id: u64,
        /// Canonical tool name that succeeded.
        tool: &'static str,
        /// Negotiated L2 capabilities when `tool == McpTool::NestedCapsQuery`.
        negotiated_caps: Option<NestedCaps>,
    },
    /// Fail-closed error response.
    Err {
        /// Matching JSON-RPC request id.
        id: u64,
        /// JSON-RPC error code.
        code: McpErrorCode,
        /// Exact typed bridge error.
        error: BridgeError,
    },
}

/// Stateful host-to-L1 sub-host MCP bridge enforcing auth, kill-switch,
/// transport confinement, capability scoping, and oracle checks.
pub struct SubhostBridge {
    auth: AuthSession,
    kill_switch: BridgeKillSwitch,
    l0_caps: NestedCaps,
    l1_caps: NestedCaps,
}

impl SubhostBridge {
    /// Constructs a new bridge over the supplied bearer token and nested caps.
    pub fn new(
        expected_token: &[u8],
        l0_caps: NestedCaps,
        l1_caps: NestedCaps,
    ) -> Result<Self, BridgeError> {
        Ok(Self {
            auth: AuthSession::new(expected_token)?,
            kill_switch: BridgeKillSwitch::new(),
            l0_caps,
            l1_caps,
        })
    }

    /// Permanently trips the bridge kill-switch.
    pub fn trip_kill_switch(&self) {
        self.kill_switch.trip();
    }

    /// Returns `true` when the kill-switch is permanently tripped.
    #[must_use]
    pub fn is_killed(&self) -> bool {
        self.kill_switch.is_tripped()
    }

    /// Dispatches a single MCP request with full fail-closed validation.
    pub fn handle_request(&mut self, req: &McpRequest) -> McpResponse {
        match self.dispatch_inner(req) {
            Ok(negotiated_caps) => McpResponse::Ok {
                id: req.id,
                tool: req.tool.name(),
                negotiated_caps,
            },
            Err(err) => McpResponse::Err {
                id: req.id,
                code: err.into(),
                error: err,
            },
        }
    }

    fn dispatch_inner(&mut self, req: &McpRequest) -> Result<Option<NestedCaps>, BridgeError> {
        self.kill_switch.try_begin_session()?;
        let result = self.validate_and_execute(req);
        self.kill_switch.end_session();
        result
    }

    fn validate_and_execute(
        &mut self,
        req: &McpRequest,
    ) -> Result<Option<NestedCaps>, BridgeError> {
        validate_transport(&req.transport, req.uds_path.as_deref())?;
        self.auth.verify_and_advance(&req.token, req.nonce)?;
        authorize_tool_call(req.principal, req.granted_caps, req.tool, true)?;

        if req.tool.requires_path() {
            let path = req.path.as_deref().ok_or(BridgeError::InvalidPath)?;
            validate_guest_path(path)?;
        } else if let Some(path) = req.path.as_deref() {
            validate_guest_path(path)?;
        }

        if let Some(sample) = req.mmio_sample {
            check_nested_mmio_read_u64(sample).map_err(BridgeError::OracleRejected)?;
        }

        if req.tool == McpTool::NestedCapsQuery {
            let caps = negotiate_l2_caps(self.l0_caps, self.l1_caps, MAX_NESTED_DEPTH)
                .map_err(BridgeError::OracleRejected)?;
            return Ok(Some(caps));
        }

        Ok(None)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::capability::{ROLE_MASK_CI_RUNNER, ROLE_MASK_HOST_ANTIGRAVITY};
    use alloc::vec;
    use elysian_nested_virt_oracle::{HypervisorBackend, MMIO_POISON_64};

    fn amd_caps(max_depth: u8) -> NestedCaps {
        NestedCaps {
            backend: HypervisorBackend::AmdSvm,
            nested_paging: true,
            iommu_passthrough: true,
            virtual_irq_accel: true,
            tso_mode: false,
            cet_shadow_stack_virt: true,
            confidential_vm: false,
            max_depth,
        }
    }

    fn base_req(token: &[u8], nonce: u64, tool: McpTool) -> McpRequest {
        McpRequest {
            id: nonce,
            principal: BridgePrincipal::HostAntigravity,
            granted_caps: ROLE_MASK_HOST_ANTIGRAVITY,
            token: token.to_vec(),
            nonce,
            transport: TransportKind::UnixSocket,
            uds_path: Some(String::from("/run/elysian-subhost/mcp.sock")),
            tool,
            path: None,
            mmio_sample: None,
        }
    }

    #[test]
    fn bridge_dispatches_nested_caps_and_rejects_poison_and_replay() {
        let token = vec![0x42u8; 32];
        let mut bridge = SubhostBridge::new(&token, amd_caps(2), amd_caps(2)).unwrap();

        let resp = bridge.handle_request(&base_req(&token, 1, McpTool::NestedCapsQuery));
        assert!(matches!(
            resp,
            McpResponse::Ok {
                id: 1,
                tool: "subhost.nested_caps",
                negotiated_caps: Some(c),
            } if c.max_depth == 2 && c.nested_paging
        ));

        // Replay must fail closed.
        let replay = bridge.handle_request(&base_req(&token, 1, McpTool::SubhostStatus));
        assert_eq!(
            replay,
            McpResponse::Err {
                id: 1,
                code: McpErrorCode::Replay,
                error: BridgeError::ReplayRejected,
            }
        );

        // MMIO all-ones poison must be rejected via elysian-nested-virt-oracle.
        let mut poisoned = base_req(&token, 2, McpTool::SubhostStatus);
        poisoned.mmio_sample = Some(MMIO_POISON_64);
        assert_eq!(
            bridge.handle_request(&poisoned),
            McpResponse::Err {
                id: 2,
                code: McpErrorCode::InvalidParams,
                error: BridgeError::OracleRejected(OracleError::MmioPoison),
            }
        );

        // CI runner cannot invoke FaultInject.
        let mut ci_fault = base_req(&token, 3, McpTool::FaultInject);
        ci_fault.principal = BridgePrincipal::CyreneCiRunner;
        ci_fault.granted_caps = ROLE_MASK_CI_RUNNER;
        assert_eq!(
            bridge.handle_request(&ci_fault),
            McpResponse::Err {
                id: 3,
                code: McpErrorCode::Forbidden,
                error: BridgeError::ForbiddenCapability,
            }
        );

        // Workspace read requires valid safe path.
        let mut bad_path = base_req(&token, 4, McpTool::WorkspaceRead);
        bad_path.path = Some(String::from("/etc/nixos/flake.nix"));
        assert_eq!(
            bridge.handle_request(&bad_path),
            McpResponse::Err {
                id: 4,
                code: McpErrorCode::Forbidden,
                error: BridgeError::ForbiddenPath,
            }
        );

        // Absorbing kill-switch blocks all subsequent calls.
        bridge.trip_kill_switch();
        assert!(bridge.is_killed());
        assert_eq!(
            bridge.handle_request(&base_req(&token, 5, McpTool::SubhostStatus)),
            McpResponse::Err {
                id: 5,
                code: McpErrorCode::KillSwitch,
                error: BridgeError::KillSwitchTripped,
            }
        );
    }
}
