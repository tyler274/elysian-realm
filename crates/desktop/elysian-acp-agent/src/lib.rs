//! Pure-safe Zed Agent Client Protocol (ACP) JSON-RPC 2.0 agent runtime
//! integrating [`elysian_agent_guardrails`] and [`elysian_llm_router`]
//! (`DAB-1058`, `DAB-1055`).

#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod approval;
pub mod dual_mcp;
pub mod mcp;
pub mod protocol;
pub mod runtime;
pub mod skydive_harness;

#[cfg(kani)]
mod kani_proofs;

#[cfg(all(test, loom))]
mod loom_tests;

use elysian_agent_guardrails::GuardrailError;
use elysian_llm_router::RouterError;

/// Unified fail-closed error returned by `elysian-acp-agent`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AcpError {
    /// Invalid ACP session lifecycle transition.
    InvalidSessionTransition {
        /// Current session state tag.
        from: u8,
        /// Requested target session state tag.
        to: u8,
    },
    /// Unsupported ACP JSON-RPC 2.0 method name.
    MethodNotFound,
    /// Protocol version mismatch during `initialize`.
    UnsupportedProtocolVersion,
    /// Streaming chunk sequence number was not strictly monotonic.
    NonMonotonicChunkSeq,
    /// Underlying guardrail violation (capability, HITL token, kill switch, taint).
    Guardrail(GuardrailError),
    /// Underlying LLM router error (unknown/disabled provider, policy denial).
    Router(RouterError),
    /// MCP tool registry reached bounded capacity.
    ToolRegistryFull,
    /// Duplicate MCP tool registration attempted.
    DuplicateTool,
    /// Requested MCP tool is not registered.
    UnknownTool,
}

impl From<GuardrailError> for AcpError {
    fn from(err: GuardrailError) -> Self {
        Self::Guardrail(err)
    }
}

impl From<RouterError> for AcpError {
    fn from(err: RouterError) -> Self {
        Self::Router(err)
    }
}
