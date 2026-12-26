//! Dual-protocol MCP wiring hosting `irontomb-mcp` alongside authoritative
//! `linear-mcp` with fail-closed policy AND transport hard-blocking of outbound
//! writes while `shadow_mode = true` (`DAB-1484`, `M29.4`).

use elysian_agent_guardrails::capability::Capability;
use elysian_agent_guardrails::{ApprovalToken, CapSet, TokenLedger, UntrustedSource};

use crate::AcpError;
use crate::mcp::{ForwardedToolCall, McpToolRegistry, McpToolSpec};

/// Server identifier for authoritative Linear MCP.
pub const LINEAR_MCP_SERVER_ID: &str = "linear-mcp";
/// Server identifier for shadow IronTomb MCP.
pub const IRONTOMB_MCP_SERVER_ID: &str = "irontomb-mcp";

/// Authoritative vs shadow backend hosting an MCP tool.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum McpBackend {
    /// Authoritative Linear MCP backend.
    Linear = 0,
    /// Shadow IronTomb MCP backend.
    Irontomb = 1,
}

/// Operation class determining policy and transport outbound-write gating.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum McpOpClass {
    /// Read-only query (allowed on both `linear-mcp` and `irontomb-mcp`).
    Read = 0,
    /// Local shadow-state mutation (allowed only on `irontomb-mcp`).
    ShadowWrite = 1,
    /// Outbound mutation against an authoritative upstream system.
    AuthoritativeOutboundWrite = 2,
}

/// Policy and transport configuration for dual-protocol MCP forwarding.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DualMcpConfig {
    /// When `true`, outbound writes to authoritative systems are hard-blocked
    /// at both policy and transport layers regardless of `transport_outbound_enabled`.
    pub shadow_mode: bool,
    /// True when Linear remains the 100% authoritative issue tracker.
    pub linear_authoritative: bool,
    /// Explicit transport-layer gate for outbound authoritative writes.
    pub transport_outbound_enabled: bool,
}

impl Default for DualMcpConfig {
    fn default() -> Self {
        Self::shadow()
    }
}

impl DualMcpConfig {
    /// Safe default Shadow Dogfood configuration: Linear authoritative,
    /// `shadow_mode = true`, outbound transport writes disabled.
    #[must_use]
    pub const fn shadow() -> Self {
        Self {
            shadow_mode: true,
            linear_authoritative: true,
            transport_outbound_enabled: false,
        }
    }
}

/// Fail-closed error returned by [`DualMcpRouter::authorize_dual_call`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DualMcpError {
    /// Outbound write denied because `shadow_mode` is active (policy layer).
    ShadowOutboundBlocked,
    /// Outbound write denied because the transport outbound gate is closed.
    TransportOutboundDisabled,
    /// A `ShadowWrite` targeted authoritative `linear-mcp` instead of `irontomb-mcp`.
    ShadowWriteTargetForbidden,
    /// Underlying ACP/MCP/guardrail error.
    Acp(AcpError),
}

impl From<AcpError> for DualMcpError {
    fn from(err: AcpError) -> Self {
        Self::Acp(err)
    }
}

/// Authorized dual-MCP forwarding envelope carrying backend and op-class tags.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DualMcpEnvelope {
    /// Guardrail-checked forwarded MCP tool call.
    pub call: ForwardedToolCall,
    /// Selected backend (`Linear` or `Irontomb`).
    pub backend: McpBackend,
    /// Operation class authorized for this call.
    pub op_class: McpOpClass,
    /// Snapshot of `shadow_mode` when the call was authorized.
    pub shadow_mode: bool,
}

/// Pure scalar policy check matching `formal/verus/dogfood_dual_protocol.rs`.
///
/// - `Read` (`0`): permitted on both `Linear` (`0`) and `Irontomb` (`1`).
/// - `ShadowWrite` (`1`): permitted **only** on `Irontomb` (`1`).
/// - `AuthoritativeOutboundWrite` (`2`): hard-blocked when `shadow_mode` is `true`
///   or `transport_outbound_enabled` is `false`.
#[must_use]
pub const fn dual_mcp_op_permitted(
    shadow_mode: bool,
    transport_outbound_enabled: bool,
    backend: u8,
    op_class: u8,
) -> bool {
    if backend > 1 {
        return false;
    }
    match op_class {
        0 => true,
        1 => backend == 1,
        2 => !shadow_mode && transport_outbound_enabled,
        _ => false,
    }
}

/// Registers the standard dual-protocol tool set (`linear-mcp` read/write and
/// `irontomb-mcp` read/shadow_write) into `registry`.
pub fn register_dual_mcp_tools(registry: &mut McpToolRegistry) -> Result<(), AcpError> {
    let ro = CapSet::singleton(Capability::ReadOnly);
    let rw = CapSet::singleton(Capability::WorkspaceWrite);
    for spec in [
        McpToolSpec {
            name: "linear.issue.get".to_owned(),
            server_id: LINEAR_MCP_SERVER_ID.to_owned(),
            required_caps: ro,
            high_stakes: false,
        },
        McpToolSpec {
            name: "linear.issue.update".to_owned(),
            server_id: LINEAR_MCP_SERVER_ID.to_owned(),
            required_caps: rw,
            high_stakes: true,
        },
        McpToolSpec {
            name: "irontomb.issue.get".to_owned(),
            server_id: IRONTOMB_MCP_SERVER_ID.to_owned(),
            required_caps: ro,
            high_stakes: false,
        },
        McpToolSpec {
            name: "irontomb.shadow.upsert".to_owned(),
            server_id: IRONTOMB_MCP_SERVER_ID.to_owned(),
            required_caps: rw,
            high_stakes: false,
        },
    ] {
        registry.register(spec)?;
    }
    Ok(())
}

/// Dual-protocol router enforcing `shadow_mode` outbound write isolation at
/// both policy and transport layers before delegating to [`McpToolRegistry`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DualMcpRouter {
    config: DualMcpConfig,
}

impl DualMcpRouter {
    /// Creates a new router from `config`.
    #[must_use]
    pub const fn new(config: DualMcpConfig) -> Self {
        Self { config }
    }

    /// Returns the active [`DualMcpConfig`].
    #[must_use]
    pub const fn config(&self) -> DualMcpConfig {
        self.config
    }

    /// Authorizes one dual-protocol tool invocation.
    #[allow(clippy::too_many_arguments)]
    pub fn authorize_dual_call(
        &self,
        registry: &McpToolRegistry,
        backend: McpBackend,
        op_class: McpOpClass,
        tool_name: &str,
        raw_args: &str,
        source: UntrustedSource,
        granted_caps: CapSet,
        approval: Option<ApprovalToken>,
        ledger: &mut TokenLedger,
        now_tick: u64,
    ) -> Result<DualMcpEnvelope, DualMcpError> {
        // Layer 1 (policy): hard-block shadow writes targeting Linear and any
        // outbound authoritative write while shadow_mode is active.
        if op_class == McpOpClass::ShadowWrite && backend != McpBackend::Irontomb {
            return Err(DualMcpError::ShadowWriteTargetForbidden);
        }
        if op_class == McpOpClass::AuthoritativeOutboundWrite && self.config.shadow_mode {
            return Err(DualMcpError::ShadowOutboundBlocked);
        }

        // Layer 2 (transport): refuse outbound authoritative writes unless the
        // transport gate is explicitly open and shadow_mode is false.
        if !dual_mcp_op_permitted(
            self.config.shadow_mode,
            self.config.transport_outbound_enabled,
            backend as u8,
            op_class as u8,
        ) {
            return Err(DualMcpError::TransportOutboundDisabled);
        }

        let expected_server = match backend {
            McpBackend::Linear => LINEAR_MCP_SERVER_ID,
            McpBackend::Irontomb => IRONTOMB_MCP_SERVER_ID,
        };
        let spec = registry.get(tool_name).ok_or(AcpError::UnknownTool)?;
        if spec.server_id != expected_server {
            return Err(DualMcpError::ShadowWriteTargetForbidden);
        }

        let call = registry.authorize_forward(
            tool_name,
            raw_args,
            source,
            granted_caps,
            approval,
            ledger,
            now_tick,
        )?;
        Ok(DualMcpEnvelope {
            call,
            backend,
            op_class,
            shadow_mode: self.config.shadow_mode,
        })
    }
}

#[cfg(all(test, not(loom)))]
mod tests {
    use super::*;
    use crate::approval::compute_diff_digest;
    use elysian_agent_guardrails::GuardrailError;

    #[test]
    fn shadow_mode_hard_blocks_outbound_even_with_valid_token_and_transport_on() {
        let mut reg = McpToolRegistry::new();
        register_dual_mcp_tools(&mut reg).unwrap();
        let ro = CapSet::singleton(Capability::ReadOnly);
        let rw = CapSet::singleton(Capability::WorkspaceWrite);
        let mut ledger = TokenLedger::new();

        // Misconfigured transport_outbound_enabled = true must STILL be blocked in shadow_mode.
        let router = DualMcpRouter::new(DualMcpConfig {
            shadow_mode: true,
            linear_authoritative: true,
            transport_outbound_enabled: true,
        });

        let digest = compute_diff_digest("linear.issue.update", "id=DAB-1484", rw);
        let tok = ApprovalToken {
            token_id: 7,
            action_digest: digest,
            approved_caps: rw,
            expires_at_tick: 100,
        };

        assert_eq!(
            router.authorize_dual_call(
                &reg,
                McpBackend::Linear,
                McpOpClass::AuthoritativeOutboundWrite,
                "linear.issue.update",
                "id=DAB-1484",
                UntrustedSource::ExternalData,
                rw,
                Some(tok),
                &mut ledger,
                1,
            ),
            Err(DualMcpError::ShadowOutboundBlocked)
        );

        // ShadowWrite targeting authoritative Linear is forbidden.
        assert_eq!(
            router.authorize_dual_call(
                &reg,
                McpBackend::Linear,
                McpOpClass::ShadowWrite,
                "linear.issue.update",
                "id=DAB-1484",
                UntrustedSource::ExternalData,
                rw,
                None,
                &mut ledger,
                1,
            ),
            Err(DualMcpError::ShadowWriteTargetForbidden)
        );

        // Reads on both Linear and IronTomb plus ShadowWrite on IronTomb succeed.
        assert!(
            router
                .authorize_dual_call(
                    &reg,
                    McpBackend::Linear,
                    McpOpClass::Read,
                    "linear.issue.get",
                    "id=DAB-1484",
                    UntrustedSource::ExternalData,
                    ro,
                    None,
                    &mut ledger,
                    1,
                )
                .is_ok()
        );
        assert!(
            router
                .authorize_dual_call(
                    &reg,
                    McpBackend::Irontomb,
                    McpOpClass::Read,
                    "irontomb.issue.get",
                    "id=DAB-1484",
                    UntrustedSource::ExternalData,
                    ro,
                    None,
                    &mut ledger,
                    1,
                )
                .is_ok()
        );
        assert!(
            router
                .authorize_dual_call(
                    &reg,
                    McpBackend::Irontomb,
                    McpOpClass::ShadowWrite,
                    "irontomb.shadow.upsert",
                    "id=DAB-1484",
                    UntrustedSource::ExternalData,
                    rw,
                    None,
                    &mut ledger,
                    1,
                )
                .is_ok()
        );

        // Cross-server tool spoofing rejected.
        assert_eq!(
            router.authorize_dual_call(
                &reg,
                McpBackend::Irontomb,
                McpOpClass::Read,
                "linear.issue.get",
                "id=DAB-1484",
                UntrustedSource::ExternalData,
                ro,
                None,
                &mut ledger,
                1,
            ),
            Err(DualMcpError::ShadowWriteTargetForbidden)
        );

        // With shadow_mode disabled and transport open, HITL token is still enforced.
        let live = DualMcpRouter::new(DualMcpConfig {
            shadow_mode: false,
            linear_authoritative: true,
            transport_outbound_enabled: true,
        });
        assert_eq!(
            live.authorize_dual_call(
                &reg,
                McpBackend::Linear,
                McpOpClass::AuthoritativeOutboundWrite,
                "linear.issue.update",
                "id=DAB-1484",
                UntrustedSource::ExternalData,
                rw,
                None,
                &mut ledger,
                1,
            ),
            Err(DualMcpError::Acp(AcpError::Guardrail(
                GuardrailError::HitlApprovalRequired
            )))
        );
        assert!(
            live.authorize_dual_call(
                &reg,
                McpBackend::Linear,
                McpOpClass::AuthoritativeOutboundWrite,
                "linear.issue.update",
                "id=DAB-1484",
                UntrustedSource::ExternalData,
                rw,
                Some(tok),
                &mut ledger,
                1,
            )
            .is_ok()
        );
    }
}
