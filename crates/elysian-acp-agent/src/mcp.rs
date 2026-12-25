//! Bounded MCP tool forwarding registry enforcing capability subsets,
//! mandatory HITL approval on high-stakes tools, and [`UntrustedText`] taint
//! isolation on arguments (`DAB-1058`, `DAB-1055`).

use elysian_agent_guardrails::{
    ApprovalToken, CapSet, GuardrailError, TokenLedger, UntrustedSource, UntrustedText,
};

use crate::AcpError;
use crate::approval::compute_diff_digest;

/// Maximum MCP tools permitted in a single [`McpToolRegistry`].
pub const MAX_MCP_TOOLS: usize = 32;

/// Descriptor for one registered MCP tool eligible for ACP forwarding.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct McpToolSpec {
    /// Tool name (unique inside the registry).
    pub name: String,
    /// Originating MCP server identifier.
    pub server_id: String,
    /// Minimum capabilities required to invoke this tool.
    pub required_caps: CapSet,
    /// True if execution requires a single-use HITL approval token.
    pub high_stakes: bool,
}

/// Authorized tool-forwarding envelope emitted after policy checks pass.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ForwardedToolCall {
    /// Target MCP server identifier.
    pub server_id: String,
    /// Target tool name.
    pub tool_name: String,
    /// Taint-isolated argument payload.
    pub args: UntrustedText,
    /// Digest bound to this tool invocation.
    pub action_digest: u64,
}

/// Pure scalar authorization check matching the formal model.
#[must_use]
pub const fn mcp_tool_call_permitted(
    granted_bits: u8,
    required_bits: u8,
    high_stakes: bool,
    has_valid_token: bool,
) -> bool {
    if (granted_bits & required_bits) != required_bits {
        return false;
    }
    if high_stakes && !has_valid_token {
        return false;
    }
    true
}

/// Bounded registry mediating MCP tool forwarding requests from an ACP session.
#[derive(Clone, Debug, Default)]
pub struct McpToolRegistry {
    tools: Vec<McpToolSpec>,
}

impl McpToolRegistry {
    /// Creates an empty MCP tool registry.
    #[must_use]
    pub const fn new() -> Self {
        Self { tools: Vec::new() }
    }

    /// Number of currently registered tools.
    #[must_use]
    pub fn len(&self) -> usize {
        self.tools.len()
    }

    /// True if no tools are registered.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.tools.is_empty()
    }

    /// Registers one MCP tool specification.
    pub fn register(&mut self, spec: McpToolSpec) -> Result<(), AcpError> {
        if self.tools.len() >= MAX_MCP_TOOLS {
            return Err(AcpError::ToolRegistryFull);
        }
        if self.tools.iter().any(|t| t.name == spec.name) {
            return Err(AcpError::DuplicateTool);
        }
        self.tools.push(spec);
        Ok(())
    }

    /// Looks up a registered tool by name.
    #[must_use]
    pub fn get(&self, name: &str) -> Option<&McpToolSpec> {
        self.tools.iter().find(|t| t.name == name)
    }

    /// Authorizes and wraps a tool invocation for forwarding to its MCP server.
    ///
    /// Arguments are validated through [`UntrustedText::sanitize`]. High-stakes
    /// tools (or tools with any high-stakes capability bit) require a valid,
    /// non-replayable [`ApprovalToken`] bound to the exact `(tool, args, caps)`
    /// digest.
    #[allow(clippy::too_many_arguments)]
    pub fn authorize_forward(
        &self,
        tool_name: &str,
        raw_args: &str,
        source: UntrustedSource,
        granted_caps: CapSet,
        approval: Option<ApprovalToken>,
        ledger: &mut TokenLedger,
        now_tick: u64,
    ) -> Result<ForwardedToolCall, AcpError> {
        let spec = self.get(tool_name).ok_or(AcpError::UnknownTool)?;
        if !granted_caps.contains(spec.required_caps) {
            let missing_bits = spec.required_caps.bits() & !granted_caps.bits();
            return Err(GuardrailError::MissingCapability { missing_bits }.into());
        }
        let tainted_args = UntrustedText::sanitize(source, raw_args)?;
        let digest = compute_diff_digest(&spec.name, tainted_args.as_str(), spec.required_caps);
        let requires_hitl = spec.high_stakes || spec.required_caps.is_high_stakes();
        if requires_hitl {
            let token = approval.ok_or(GuardrailError::HitlApprovalRequired)?;
            ledger.consume(token, digest, spec.required_caps, now_tick)?;
        }
        Ok(ForwardedToolCall {
            server_id: spec.server_id.clone(),
            tool_name: spec.name.clone(),
            args: tainted_args,
            action_digest: digest,
        })
    }
}

#[cfg(all(test, not(loom)))]
mod tests {
    use super::*;
    use elysian_agent_guardrails::capability::Capability;

    #[test]
    fn mcp_registry_enforces_hitl_caps_and_bounds() {
        let mut reg = McpToolRegistry::new();
        let ro = CapSet::singleton(Capability::ReadOnly);
        let disk = CapSet::singleton(Capability::DiskPartition);

        reg.register(McpToolSpec {
            name: "fs.read".to_owned(),
            server_id: "local-fs".to_owned(),
            required_caps: ro,
            high_stakes: false,
        })
        .unwrap();
        reg.register(McpToolSpec {
            name: "zfs.partition".to_owned(),
            server_id: "elysian-ctl".to_owned(),
            required_caps: disk,
            high_stakes: true,
        })
        .unwrap();

        let mut ledger = TokenLedger::new();
        let ok = reg.authorize_forward(
            "fs.read",
            "path=/etc/hostname",
            UntrustedSource::ExternalData,
            ro,
            None,
            &mut ledger,
            1,
        );
        assert!(ok.is_ok());

        // High-stakes tool fails closed without HITL token.
        assert_eq!(
            reg.authorize_forward(
                "zfs.partition",
                "dev=/dev/vda",
                UntrustedSource::ExternalData,
                disk,
                None,
                &mut ledger,
                1,
            ),
            Err(AcpError::Guardrail(GuardrailError::HitlApprovalRequired))
        );

        let digest = compute_diff_digest("zfs.partition", "dev=/dev/vda", disk);
        let tok = ApprovalToken {
            token_id: 99,
            action_digest: digest,
            approved_caps: disk,
            expires_at_tick: 10,
        };
        assert!(
            reg.authorize_forward(
                "zfs.partition",
                "dev=/dev/vda",
                UntrustedSource::ExternalData,
                disk,
                Some(tok),
                &mut ledger,
                5,
            )
            .is_ok()
        );
        assert_eq!(
            reg.authorize_forward(
                "zfs.partition",
                "dev=/dev/vda",
                UntrustedSource::ExternalData,
                disk,
                Some(tok),
                &mut ledger,
                5,
            ),
            Err(AcpError::Guardrail(GuardrailError::TokenReplayed))
        );
    }
}
